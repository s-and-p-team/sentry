"""Store, then publish: a write reaches OPA in the same step it is kept, or not at all.

Publishing is not the stores': a store keeps writes, OPA serves the compiled policy.
These helpers join them as dg's ``written.write`` and ``publish_stored`` do:

- :func:`write_and_publish` replaces one scope's write and PUTs the policy it composes
  to, inside the store's transaction. If the PUT fails, :class:`PublishFailed` is raised
  and nothing is stored. A clear refusal (a 4xx, :attr:`PublishFailed.refused`) leaves
  OPA with what it had; any other failure (a timeout, a transport error, a 5xx) may have
  reached OPA, so what is stored is PUT again, under the store's write lock (best effort,
  logged), before :class:`PublishFailed` is raised. If OPA took it but the store then
  fails to keep it (Postgres's COMMIT), what is stored then is PUT again the same way and
  the store's error raised.
- :func:`publish_stored` composes, compiles and PUTs what is stored, under the store's
  write lock: at start, so OPA serves the written rules after either side restarts, and
  never over a write kept while it runs.
- :func:`republish_if_stale` asks OPA for the policy it serves and publishes what is stored
  when OPA has none (it restarted) or serves another policy (a write the store reported as
  failed, whose put back failed too; any other policy put there), so a caller that checks it
  periodically brings OPA back to what is stored.

How often to publish, and whether to retry, is the caller's (dg retries at start in the
background). *opa* is an :class:`~sentry.data_rules.opa.OpaClient` or OPA's base URL.
"""

from __future__ import annotations

from typing import Any

import httpx

from sentry.data_rules.opa import (
    DEFAULT_DECISION_PATH,
    DEFAULT_POLICY_ID,
    DEFAULT_TIMEOUT_SECONDS,
    OpaClient,
    OpaError,
    OpaPolicyRefused,
)
from sentry.data_rules.written import ComposedPolicy
from sentry.store.interfaces import MayReplace, RuleStore

__all__ = ["PublishFailed", "publish", "publish_stored", "republish_if_stale", "served_policy", "write_and_publish"]


class PublishFailed(RuntimeError):
    """The compiled policy's PUT failed. :attr:`refused` is true when OPA refused it (a 4xx:
    it serves what it had); false when it is not known whether OPA took it (a timeout, a
    transport error, a 5xx), and a store puts the stored policy back
    (:func:`sentry.store.interfaces.clear_refusal`). Its message never quotes what OPA
    answered; :attr:`detail` is the OPA client's (:attr:`sentry.data_rules.opa.OpaError.detail`:
    OPA's compile error, say), for the caller to log where it chooses."""

    def __init__(self, message: str, *, refused: bool = False, detail: str | None = None) -> None:
        super().__init__(message)
        self.refused = refused
        self.detail = detail


def publish(
    rego: str,
    opa: OpaClient | str,
    *,
    policy_id: str = DEFAULT_POLICY_ID,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> None:
    """PUT *rego* to OPA as *policy_id*; :class:`PublishFailed` when OPA does not take
    it. *timeout_seconds* applies to a base URL (a client carries its own)."""
    try:
        if isinstance(opa, OpaClient):
            opa.put_policy(rego, policy_id=policy_id)
            return
        with httpx.Client(base_url=opa.rstrip("/"), timeout=timeout_seconds) as http:
            OpaClient(http_client=http, decision_path=DEFAULT_DECISION_PATH, max_retries=0).put_policy(
                rego, policy_id=policy_id
            )
    except OpaError as exc:
        raise PublishFailed(str(exc), refused=isinstance(exc, OpaPolicyRefused), detail=exc.detail) from exc


def write_and_publish(
    store: RuleStore,
    body: Any,
    *,
    scope_kind: str,
    agent_name: str = "",
    opa: OpaClient | str,
    policy_id: str = DEFAULT_POLICY_ID,
    may_replace: MayReplace | None = None,
) -> ComposedPolicy:
    """Check, compose, compile, publish and store one write. Raises
    :class:`~sentry.data_rules.written.WriteRefused` or :class:`PublishFailed` (or what
    *may_replace* raised, :meth:`~sentry.store.RuleStore.replace`), and then nothing has
    changed. Returns the policy now served, for the verdict path to hold
    (:meth:`~sentry.data_rules.written.ComposedPolicy.sentences`).

    *may_replace* is passed to the store only when given: a :class:`~sentry.store.RuleStore`
    written before it (a consumer's own store, or its test double) takes the write as before."""
    extra = {} if may_replace is None else {"may_replace": may_replace}
    return store.replace(
        body,
        scope_kind=scope_kind,
        agent_name=agent_name,
        before_commit=lambda composed: publish(composed.rego, opa, policy_id=policy_id),
        **extra,
    )


def publish_stored(store: RuleStore, opa: OpaClient | str, *, policy_id: str = DEFAULT_POLICY_ID) -> ComposedPolicy:
    """Compose, compile and publish what *store* holds; the policy published. Under the
    store's write lock (:meth:`~sentry.store.RuleStore.publish_composed`), so a write kept
    while it runs is never overwritten in OPA by the policy stored before it.

    A caller must not hold :data:`~sentry.store.postgres.LOCK_KEY` itself when it calls this: the
    Postgres store takes the advisory lock on a connection of its own, so it would wait on the
    caller's lock forever."""
    return store.publish_composed(lambda composed: publish(composed.rego, opa, policy_id=policy_id))


def _with_client(opa: OpaClient | str, timeout_seconds: float, call):
    if isinstance(opa, OpaClient):
        return call(opa)
    with httpx.Client(base_url=opa.rstrip("/"), timeout=timeout_seconds) as http:
        return call(OpaClient(http_client=http, decision_path=DEFAULT_DECISION_PATH, max_retries=0))


def served_policy(
    opa: OpaClient | str, *, policy_id: str = DEFAULT_POLICY_ID, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
) -> str | None:
    """The text of the policy OPA serves as *policy_id*, or ``None`` when it has none;
    :class:`PublishFailed` when OPA cannot be asked (:meth:`OpaClient.get_policy`)."""
    try:
        return _with_client(opa, timeout_seconds, lambda client: client.get_policy(policy_id=policy_id))
    except OpaError as exc:
        raise PublishFailed(str(exc), detail=exc.detail) from exc


def republish_if_stale(
    store: RuleStore,
    opa: OpaClient | str,
    *,
    policy_id: str = DEFAULT_POLICY_ID,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> bool:
    """Publish what *store* holds (:func:`publish_stored`) unless OPA already serves exactly
    its compiled policy; whether it published. OPA's policy is compared by its text (``raw``,
    surrounding whitespace aside) with the policy composed from the store now: a 404 (OPA
    restarted with no policy) and any other text (a write the store reported as failed while
    OPA kept it, whose put back failed too) both publish. Any answer but a 200 or a 404 raises
    :class:`PublishFailed`, as a failed publish does: the caller asks again later.

    The check holds no lock: a write that commits between the compose and OPA's answer makes
    them differ, and the publish then composes again under the store's write lock, so it puts
    what is stored, never an older policy over a newer write."""
    composed = store.composed()
    served = served_policy(opa, policy_id=policy_id, timeout_seconds=timeout_seconds)
    if served is not None and served.strip() == composed.rego.strip():
        return False
    _with_client(opa, timeout_seconds, lambda client: publish_stored(store, client, policy_id=policy_id))
    return True
