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
from sentry.store.interfaces import RuleStore

__all__ = ["PublishFailed", "publish", "publish_stored", "write_and_publish"]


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
) -> ComposedPolicy:
    """Check, compose, compile, publish and store one write. Raises
    :class:`~sentry.data_rules.written.WriteRefused` or :class:`PublishFailed`, and
    then nothing has changed. Returns the policy now served, for the verdict path to
    hold (:meth:`~sentry.data_rules.written.ComposedPolicy.sentences`)."""
    return store.replace(
        body,
        scope_kind=scope_kind,
        agent_name=agent_name,
        before_commit=lambda composed: publish(composed.rego, opa, policy_id=policy_id),
    )


def publish_stored(store: RuleStore, opa: OpaClient | str, *, policy_id: str = DEFAULT_POLICY_ID) -> ComposedPolicy:
    """Compose, compile and publish what *store* holds; the policy published. Under the
    store's write lock (:meth:`~sentry.store.RuleStore.publish_composed`), so a write kept
    while it runs is never overwritten in OPA by the policy stored before it.

    A caller must not hold :data:`~sentry.store.postgres.LOCK_KEY` itself when it calls this: the
    Postgres store takes the advisory lock on a connection of its own, so it would wait on the
    caller's lock forever."""
    return store.publish_composed(lambda composed: publish(composed.rego, opa, policy_id=policy_id))
