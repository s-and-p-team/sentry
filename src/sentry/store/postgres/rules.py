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

Each stored row is held to the write check when read
(:func:`~sentry.data_rules.written.read_stored`: the write check, and a compile of the row
on its own), once per row content: the store keeps each row's result by the SHA-256 of the
row, so a row unchanged since the last read is not checked again. ``stored()`` reads, and
checks, the one scope it returns.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import threading
from collections.abc import Callable, Iterable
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
    stored_write,
)
from sentry.store.interfaces import BeforeCommit, clear_refusal, put_back

__all__ = ["LOCK_KEY", "PostgresRuleStore"]

log = logging.getLogger(__name__)

#: dg's key (``written._LOCK_KEY``), so dg and sentry writing one database serialise.
LOCK_KEY = 394_0001

_COLUMNS = "SELECT scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear FROM written_rules"
_ORDER = " ORDER BY scope_kind DESC, agent_name"
_SELECT_SQL = _COLUMNS + _ORDER
# One scope's row: the organisation's, or an agent's by name (every row that is not the
# organisation's is an agent's, as _load reads them).
_SELECT_ORGANISATION_SQL = _COLUMNS + " WHERE scope_kind = 'organisation'" + _ORDER
_SELECT_AGENT_SQL = _COLUMNS + " WHERE scope_kind <> 'organisation' AND agent_name = %s" + _ORDER
_UPSERT_SQL = (
    "INSERT INTO written_rules (scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear) "
    "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb) "
    "ON CONFLICT (scope_kind, agent_name) DO UPDATE SET policy_name = EXCLUDED.policy_name, "
    "policy_version = EXCLUDED.policy_version, writer = EXCLUDED.writer, rules = EXCLUDED.rules, "
    "unclear = EXCLUDED.unclear, written_at = now()"
)


Row = tuple[Any, ...]  # scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear


def _check_row(row: Row, source: catalog.Source) -> Write | None:
    """One row held to the write check (:func:`~sentry.data_rules.written.read_stored`), compiled
    in the envelope of the catalogue at *source*, the store's."""
    kind, agent, name, version, writer, rules, unclear = row
    return read_stored(kind, agent, {"name": name, "version": version}, writer, rules, unclear, source=source)


def _row_hash(row: Row) -> str | None:
    """The SHA-256 of *row*'s content (compact JSON, keys sorted), or ``None`` for a row JSON
    cannot state (never cached: checked on every read, as before)."""
    try:
        text = json.dumps(list(row), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _writes(rows: Iterable[Row], check: Callable[[Row], Write | None]) -> tuple[Write | None, list[Write]]:
    """The writes of *rows*, each through *check*: a row that fails the write check is
    skipped with a warning, never enforced."""
    org, agents = None, []
    for row in rows:
        w = check(row)
        if w is None:
            continue
        if row[0] == ORGANISATION:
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
        # Each row's write check (read_stored's result, a refusal included) by the row's
        # content hash; pruned to the rows stored at each full read.
        self._checks: dict[str, Write | None] = {}
        self._checks_lock = threading.Lock()

    def _check(self, row: Row, seen: set[str] | None = None) -> Write | None:
        """:func:`_check_row` of *row*, once per row content: a row unchanged since it was
        checked is not checked again. A copy is returned, so no caller changes the one kept.
        The row's hash is added to *seen*."""
        key = _row_hash(row)
        if key is not None and seen is not None:
            seen.add(key)
        if key is not None:
            with self._checks_lock:
                if key in self._checks:
                    return copy.deepcopy(self._checks[key])
        checked = _check_row(row, self._rules_source)
        if key is not None:
            with self._checks_lock:
                self._checks[key] = checked
        return copy.deepcopy(checked)

    def _load(self, conn: psycopg.Connection[Any]) -> tuple[Write | None, list[Write]]:
        """Every stored write, each held to the write check when read (:meth:`_check`)."""
        seen: set[str] = set()
        writes = _writes(conn.execute(_SELECT_SQL).fetchall(), lambda row: self._check(row, seen))
        with self._checks_lock:  # only the rows stored now are kept
            self._checks = {key: w for key, w in self._checks.items() if key in seen}
        return writes

    def _stored_writes(self) -> tuple[Write | None, list[Write]]:
        with self._pool.connection() as conn, conn.transaction():
            return self._load(conn)

    def composed(self) -> ComposedPolicy:
        org, agents = self._stored_writes()
        return compose_policy(org, agents, source=self._rules_source)

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        """The write of one scope (:func:`~sentry.data_rules.written.stored_write`), read and
        checked alone: no other scope's row is read."""
        if scope_kind == ORGANISATION:
            sql, params = _SELECT_ORGANISATION_SQL, ()
        elif isinstance(agent_name, str):
            sql, params = _SELECT_AGENT_SQL, (agent_name,)
        else:
            return None  # no agent is named so
        with self._pool.connection() as conn, conn.transaction():
            rows = conn.execute(sql, params).fetchall()
        return stored_write(*_writes(rows, self._check), scope_kind, agent_name)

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
                org, agents = replace_scope(*self._load(conn), new)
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

        def publish() -> None:
            with self._pool.connection() as conn, conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
                before_commit(compose_policy(*self._load(conn), source=self._rules_source))

        put_back(log, what, exc, publish)
