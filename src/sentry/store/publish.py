"""Store, then publish: a write reaches OPA in the same step it is kept, or not at all.

Publishing is not the stores': a store keeps writes, OPA serves the compiled policy.
These helpers join them as dg's ``written.write`` and ``publish_stored`` do:

- :func:`write_and_publish` replaces one scope's write and PUTs the policy it composes
  to, inside the store's transaction. If OPA does not take it (unreachable, or any
  answer but 200), :class:`PublishFailed` is raised and nothing is stored; OPA keeps
  what it had. If OPA took it but the store then fails to keep it (Postgres's COMMIT),
  the policy stored before is PUT again (best effort, logged) and the store's error
  raised.
- :func:`publish_stored` composes, compiles and PUTs what is stored: at start, so OPA
  serves the written rules after either side restarts.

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
)
from sentry.data_rules.written import ComposedPolicy
from sentry.store.interfaces import RuleStore

__all__ = ["PublishFailed", "publish", "publish_stored", "write_and_publish"]


class PublishFailed(RuntimeError):
    """OPA did not take the compiled policy."""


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
        raise PublishFailed(str(exc)) from exc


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
    """Compose, compile and publish what *store* holds; the policy published."""
    composed = store.composed()
    publish(composed.rego, opa, policy_id=policy_id)
    return composed
