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
(:func:`~sentry.data_rules.written.check_stored`: the write check, and a compile of the row
on its own; a rule that fails is skipped, the others kept), once per row content and
envelope: the store keeps each row's read (:class:`~sentry.data_rules.written.StoredRead`),
whole or with rules skipped, by the SHA-256 of the row and of the envelope of its
``rules_source`` (the one the row is compiled in), so a row unchanged since the last read,
in an unchanged envelope, is not checked again, and a skip is logged once per distinct row
and envelope, not on every read. A refusal of the whole row, or a read whose skip may have
been transient (not :attr:`~sentry.data_rules.written.StoredRead.settled`), is never kept:
the row is checked (and logged) again on the next read.
A ``rules_source`` that cannot be read
(:class:`~sentry.data_rules.catalog.CatalogUnavailable`, say) fails the read: it is
raised, never taken as a row's refusal. ``stored()`` reads, and checks, the one scope it
returns.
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
    StoredRead,
    Write,
    WriteRefused,
    check_scope,
    check_stored,
    check_write,
    compose_policy,
    replace_scope,
    stored_write,
    write_refusals,
)
from sentry.store.interfaces import BeforeCommit, MayReplace, clear_refusal, put_back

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
# The writer of one scope's stored row, as stored (whatever the write check makes of the row).
_SCOPE_WRITER_SQL = "SELECT writer FROM written_rules WHERE scope_kind = %s AND agent_name = %s"
_UPSERT_SQL = (
    "INSERT INTO written_rules (scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear) "
    "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb) "
    "ON CONFLICT (scope_kind, agent_name) DO UPDATE SET policy_name = EXCLUDED.policy_name, "
    "policy_version = EXCLUDED.policy_version, writer = EXCLUDED.writer, rules = EXCLUDED.rules, "
    "unclear = EXCLUDED.unclear, written_at = now()"
)


Row = tuple[Any, ...]  # scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear


def _check_row(row: Row, source: catalog.Source, catalogue: dict[str, Any]) -> StoredRead:
    """One row held to the write check (:func:`~sentry.data_rules.written.check_stored`), compiled
    in the envelope of *catalogue*, the one loaded from *source*, the store's."""
    kind, agent, name, version, writer, rules, unclear = row
    return check_stored(
        kind, agent, {"name": name, "version": version}, writer, rules, unclear, source=source, catalogue=catalogue
    )


def _envelope_hash(catalogue: dict[str, Any]) -> str:
    """The SHA-256 of *catalogue*'s envelope (every field but its rules, compact JSON, keys
    sorted): what a row is compiled in alone."""
    envelope = {key: value for key, value in catalogue.items() if key != "rules"}
    text = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=repr)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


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
    skipped (logged at error), never enforced."""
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
        # Each row's read, when it is keepable (a write, whole or with rules skipped, every
        # skip settled: StoredRead.keepable; a refusal of the whole row is never kept), by
        # the hash of its envelope and of the row's content; pruned to the rows stored at
        # each full read.
        self._checks: dict[str, StoredRead] = {}
        self._checks_lock = threading.Lock()
        # The catalogue last loaded from rules_source and its envelope's hash.
        self._envelope: tuple[dict[str, Any], str] | None = None

    def _catalogue(self) -> tuple[dict[str, Any], str]:
        """The catalogue at ``rules_source`` and its envelope's hash, hashed again only when
        the catalogue loaded is another one. A catalogue that cannot be read now
        (:class:`~sentry.data_rules.catalog.CatalogUnavailable`, an ``OSError``, a file
        caught mid-rewrite) is raised: the read fails, never a row is refused for it."""
        catalogue = catalog.load_rules_source(self._rules_source)
        known = self._envelope
        if known is None or known[0] is not catalogue:
            known = self._envelope = (catalogue, _envelope_hash(catalogue))
        return known

    def _checker(self, seen: set[str] | None = None) -> Callable[[Row], Write | None]:
        """:func:`_check_row` of each row, once per row content and envelope: a row unchanged
        since its keepable read (whole, or with rules skipped, each skip settled), in the
        same envelope, is not checked again, nor its skip logged again; a refused row, or
        one whose skip may have been transient, is checked on every read. The write kept
        is returned, not a copy: compose reads it and never changes it (``keyed_rules``
        copies each rule it keys), and :meth:`stored` copies the one it hands out. Each
        row's content hash is computed once per read of the row; its key is added to
        *seen*."""
        catalogue, envelope = self._catalogue()

        def check(row: Row) -> Write | None:
            content = _row_hash(row)
            key = None if content is None else f"{envelope}:{content}"
            if key is not None:
                if seen is not None:
                    seen.add(key)
                with self._checks_lock:
                    kept = self._checks.get(key)
                if kept is not None:
                    return kept.write
            checked = _check_row(row, self._rules_source, catalogue)
            if key is not None and checked.keepable:
                with self._checks_lock:
                    self._checks[key] = checked
            return checked.write

        return check

    def _load(self, conn: psycopg.Connection[Any]) -> tuple[Write | None, list[Write]]:
        """Every stored write, each held to the write check when read (:meth:`_checker`)."""
        seen: set[str] = set()
        check = self._checker(seen)
        writes = _writes(conn.execute(_SELECT_SQL).fetchall(), check)
        with self._checks_lock:  # only the rows stored now, in this envelope, are kept
            self._checks = {key: w for key, w in self._checks.items() if key in seen}
        return writes

    def _stored_writes(self) -> tuple[Write | None, list[Write]]:
        with self._pool.connection() as conn, conn.transaction():
            return self._load(conn)

    def composed(self, conn: psycopg.Connection[Any] | None = None) -> ComposedPolicy:
        """The policy composed from every stored write. Its writes (``organisation``,
        ``agents``) are the ones the store keeps, not copies: read them, never change them
        (:meth:`stored` hands out a copy).

        *conn*, when given, is a connection of the caller's, inside its own transaction: the
        rows are read on it, and no connection of the pool's is taken (a caller inside a
        transaction of the same pool would otherwise hold two)."""
        org, agents = self._stored_writes() if conn is None else self._load(conn)
        return compose_policy(org, agents, source=self._rules_source)

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        """The write of one scope (:func:`~sentry.data_rules.written.stored_write`), read and
        checked alone: no other scope's row is read. A scope :func:`check_scope` refuses
        is :class:`WriteRefused` before any row is read, as in :meth:`replace`."""
        check_scope(scope_kind, agent_name)
        if scope_kind == ORGANISATION:
            sql, params = _SELECT_ORGANISATION_SQL, ()
        else:
            sql, params = _SELECT_AGENT_SQL, (agent_name,)
        with self._pool.connection() as conn, conn.transaction():
            rows = conn.execute(sql, params).fetchall()
        # A copy: the write kept is the store's, and the caller may change what it is given.
        return copy.deepcopy(stored_write(*_writes(rows, self._checker()), scope_kind, agent_name))

    def refusals(self, body: Any, *, scope_kind: str, agent_name: str = "", scope_known: bool = True) -> list[str]:
        """Every reason :meth:`replace` refuses *body* as its scope's write, nothing kept
        (:func:`~sentry.data_rules.written.write_refusals`): the write check's, and the compile
        stage's for the rules that pass it, composed with what is stored. Empty when it would be
        taken (OPA's answer and *may_replace* aside). *scope_known*: :func:`write_refusals`'s."""
        return write_refusals(
            body,
            scope_kind=scope_kind,
            agent_name=agent_name,
            stored=self._stored_writes,
            source=self._rules_source,
            scope_known=scope_known,
        )

    def replace(
        self,
        body: Any,
        *,
        scope_kind: str,
        agent_name: str = "",
        before_commit: BeforeCommit | None = None,
        may_replace: MayReplace | None = None,
    ) -> ComposedPolicy:
        try:
            new = check_write(body, scope_kind=scope_kind, agent_name=agent_name)
        except WriteRefused:
            # Every reason in one refusal (dg overnight r3, 2): the compile stage's too, for the
            # rules that pass the check (read with no lock: nothing is kept).
            raise WriteRefused(self.refusals(body, scope_kind=scope_kind, agent_name=agent_name)) from None
        # Whether OPA may hold the new policy, and why: before_commit returned (and the
        # COMMIT then failed), or it failed other than by a clear refusal. Either way the
        # stored policy is published again.
        reached: str | None = None
        try:
            with self._pool.connection() as conn, conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
                if may_replace is not None:
                    row = conn.execute(_SCOPE_WRITER_SQL, (new.scope_kind, new.agent_name)).fetchone()
                    may_replace(None if row is None else row[0])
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

    def publish_composed(self, publish: BeforeCommit) -> ComposedPolicy:
        """What is stored, composed and passed to *publish* in one transaction under the
        advisory lock a replace holds (:data:`LOCK_KEY`): a writer waits until it is published,
        and one that committed before is in it. The lock is taken on a connection of the pool's,
        so a caller that holds :data:`LOCK_KEY` on its own connection must not call this (nor
        :func:`~sentry.store.publish_stored`): it would wait on itself forever."""
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
            composed = compose_policy(*self._load(conn), source=self._rules_source)
            publish(composed)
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

        put_back(log, what, exc, lambda: self.publish_composed(before_commit))
