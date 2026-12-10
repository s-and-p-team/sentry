"""The rule store on Postgres: dg's ``written.py`` storage (``_load``, ``stored``, the
upsert and the advisory lock), table ``written_rules``.

A replace runs in one transaction under a transaction-level advisory lock
(:data:`LOCK_KEY`, dg's key), so two writers compose from what the other kept:
lock, load every write, put the new one in its scope, compose and compile, upsert, run
*before_commit*, commit. Any error rolls the transaction back.

*before_commit* (OPA's PUT) runs before the COMMIT, so its failure rolls the write back.
OPA may still serve the new policy: when the COMMIT fails after *before_commit* returned,
or when *before_commit* failed other than by a clear refusal
(:func:`~sentry.store.interfaces.clear_refusal`: a timeout or a transport error, after
which OPA may have taken the PUT). Either way *before_commit* is called once more, under
the advisory lock again, with the policy composed from what is stored then (a writer that
committed in between included; best effort: a failure of that call is logged), and the
first error is raised. After a clear refusal (OPA answered 4xx) nothing is put back.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import psycopg
import psycopg_pool

from sentry.data_rules import catalog
from sentry.data_rules.written import (
    ORGANISATION,
    ComposedPolicy,
    Write,
    check_write,
    compose_policy,
    read_stored,
    replace_scope,
)
from sentry.store.interfaces import BeforeCommit, clear_refusal

__all__ = ["LOCK_KEY", "PostgresRuleStore"]

log = logging.getLogger(__name__)

#: dg's key (``written._LOCK_KEY``), so dg and sentry writing one database serialise.
LOCK_KEY = 394_0001

_SELECT_SQL = (
    "SELECT scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear "
    "FROM written_rules ORDER BY scope_kind DESC, agent_name"
)
_UPSERT_SQL = (
    "INSERT INTO written_rules (scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear) "
    "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb) "
    "ON CONFLICT (scope_kind, agent_name) DO UPDATE SET policy_name = EXCLUDED.policy_name, "
    "policy_version = EXCLUDED.policy_version, writer = EXCLUDED.writer, rules = EXCLUDED.rules, "
    "unclear = EXCLUDED.unclear, written_at = now()"
)


def _load(conn: psycopg.Connection[Any]) -> tuple[Write | None, list[Write]]:
    """Every stored write, each held to the write check when read
    (:func:`~sentry.data_rules.written.read_stored`): a row that fails it is skipped
    with a warning, never enforced."""
    org, agents = None, []
    for kind, agent, name, version, writer, rules, unclear in conn.execute(_SELECT_SQL).fetchall():
        w = read_stored(kind, agent, {"name": name, "version": version}, writer, rules, unclear)
        if w is None:
            continue
        if kind == ORGANISATION:
            org = w
        else:
            agents.append(w)
    return org, agents


class PostgresRuleStore:
    """A :class:`~sentry.store.RuleStore` on the ``written_rules`` table
    (:func:`sentry.store.postgres.migrate` makes it). *pool* hands out connections
    (``pool.connection()``); *rules_source* is the catalogue the policy is composed
    with (the shipped one by default)."""

    def __init__(self, pool: psycopg_pool.ConnectionPool, *, rules_source: catalog.Source = None) -> None:
        self._pool = pool
        self._rules_source = rules_source

    def _stored_writes(self) -> tuple[Write | None, list[Write]]:
        with self._pool.connection() as conn, conn.transaction():
            return _load(conn)

    def composed(self) -> ComposedPolicy:
        org, agents = self._stored_writes()
        return compose_policy(org, agents, source=self._rules_source)

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        org, agents = self._stored_writes()
        if scope_kind == ORGANISATION:
            return org
        return next((a for a in agents if a.agent_name == agent_name), None)

    def replace(
        self,
        body: Any,
        *,
        scope_kind: str,
        agent_name: str = "",
        before_commit: BeforeCommit | None = None,
    ) -> ComposedPolicy:
        new = check_write(body, scope_kind=scope_kind, agent_name=agent_name)
        # Whether OPA may hold the new policy, and why: before_commit returned (and the
        # COMMIT then failed), or it failed other than by a clear refusal. Either way the
        # stored policy is published again.
        reached: str | None = None
        try:
            with self._pool.connection() as conn, conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
                org, agents = replace_scope(*_load(conn), new)
                composed = compose_policy(org, agents, source=self._rules_source)
                conn.execute(
                    _UPSERT_SQL,
                    (
                        new.scope_kind,
                        new.agent_name,
                        new.policy["name"],
                        new.policy["version"],
                        new.writer,
                        json.dumps(new.rules),
                        json.dumps(new.unclear),
                    ),
                )
                if before_commit is not None:
                    try:
                        before_commit(composed)
                    except BaseException as exc:
                        if not clear_refusal(exc):
                            reached = "the policy's publish failed"
                        raise
                    reached = "the commit failed"
        except BaseException as exc:
            if reached is not None and before_commit is not None:
                self._put_back(before_commit, exc, reached)
            raise
        return composed

    def _put_back(self, before_commit: BeforeCommit, exc: BaseException, what: str) -> None:
        """OPA may hold the new policy, which is not stored (*what*: the COMMIT failed after
        *before_commit* took it, or *before_commit* failed with OPA perhaps holding it):
        publish what is stored, as :func:`~sentry.store.publish_stored` does, but as a
        writer does, under the advisory lock (on a connection of its own: the failed one
        may be broken). The lock is taken again, the store read again and composed, and
        *before_commit* called with that, before the lock is let go: a writer that
        committed in between is kept, never overwritten by the policy stored before it.
        Best effort: its failure is logged, never raised over the first error."""
        log.warning(
            "written rules: %s (%s) after the policy may have reached OPA; publishing the stored policy again",
            what,
            type(exc).__name__,
        )
        try:
            with self._pool.connection() as conn, conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
                before_commit(compose_policy(*_load(conn), source=self._rules_source))
        except Exception as again:
            log.error(
                "written rules: publishing the stored policy again failed (%s); "
                "OPA may serve a policy that is not stored until it is published again",
                type(again).__name__,
            )
