"""In-memory stores: the same behaviour as the Postgres ones, kept in this process.

For tests, and for a caller that needs no durability (what it writes is gone when the
process ends). Thread-safe: a replace is one critical section, as a Postgres
transaction under the advisory lock is.
"""

from __future__ import annotations

import copy
import logging
import threading
from typing import Any

from sentry.data_rules import catalog
from sentry.data_rules.destinations import Entry, read_written
from sentry.data_rules.written import (
    ComposedPolicy,
    Write,
    WriteRefused,
    check_write,
    compose_policy,
    replace_scope,
    stored_write,
    write_refusals,
)
from sentry.store.interfaces import BeforeCommit, MayReplace, check_entries, check_writer, clear_refusal, put_back

log = logging.getLogger(__name__)

__all__ = ["MemoryDestinationStore", "MemoryRuleStore"]


class MemoryRuleStore:
    """A :class:`~sentry.store.RuleStore` in memory. *rules_source* is the catalogue the
    policy is composed with (:func:`sentry.data_rules.catalog.load_rules_source`; the
    shipped one by default)."""

    def __init__(self, *, rules_source: catalog.Source = None) -> None:
        self._rules_source = rules_source
        # Re-entrant: a before_commit callback may read the store.
        self._lock = threading.RLock()
        self._org: Write | None = None
        self._agents: list[Write] = []

    def _load(self) -> tuple[Write | None, list[Write]]:
        """The writes kept, not copies: compose reads them and never changes them
        (``keyed_rules`` copies each rule it keys), and a replace puts a new list in place,
        never changes the one kept. Only :meth:`stored` copies, the write it hands out."""
        with self._lock:
            return self._org, list(self._agents)

    def composed(self) -> ComposedPolicy:
        """The policy composed from the writes kept. Its writes (``organisation``,
        ``agents``) are the ones the store keeps, not copies, as the Postgres store's are:
        read them, never change them (:meth:`stored` hands out a copy)."""
        org, agents = self._load()
        return compose_policy(org, agents, source=self._rules_source)

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        # A copy: the write kept is the store's, and the caller may change what it is given.
        return copy.deepcopy(stored_write(*self._load(), scope_kind, agent_name))

    def refusals(self, body: Any, *, scope_kind: str, agent_name: str = "", scope_known: bool = True) -> list[str]:
        """Every reason :meth:`replace` refuses *body* as its scope's write, nothing kept
        (:func:`~sentry.data_rules.written.write_refusals`): the write check's, and the compile
        stage's for the rules that pass it, composed with what is stored. Empty when it would be
        taken (OPA's answer and *may_replace* aside). *scope_known*: :func:`write_refusals`'s."""
        return write_refusals(
            body,
            scope_kind=scope_kind,
            agent_name=agent_name,
            stored=self._load,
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
        # The write check's Write owns what it holds (its rules, policy and unclear
        # sentences are its own, never the caller's body), so nothing is copied to keep it.
        try:
            new = check_write(body, scope_kind=scope_kind, agent_name=agent_name)
        except WriteRefused:
            # Every reason in one refusal, the compile stage's too (dg overnight r3, 2).
            raise WriteRefused(self.refusals(body, scope_kind=scope_kind, agent_name=agent_name)) from None
        with self._lock:
            if may_replace is not None:
                previous = stored_write(*self._load(), new.scope_kind, new.agent_name)
                may_replace(None if previous is None else previous.writer)
            org, agents = replace_scope(*self._load(), new)
            composed = compose_policy(org, agents, source=self._rules_source)
            # Once before_commit has published, the keep is an assignment, which cannot
            # fail, so OPA never serves a policy that is not kept.
            kept = org, agents
            if before_commit is not None:
                try:
                    before_commit(composed)
                except BaseException as exc:
                    if not clear_refusal(exc):
                        self._put_back(before_commit, exc)
                    raise
            self._org, self._agents = kept
        return composed

    def publish_composed(self, publish: BeforeCommit) -> ComposedPolicy:
        """What is kept, composed and passed to *publish* under the lock a replace holds."""
        with self._lock:
            composed = compose_policy(*self._load(), source=self._rules_source)
            publish(composed)
            return composed

    def _put_back(self, before_commit: BeforeCommit, exc: BaseException) -> None:
        """*before_commit* failed other than by a clear refusal (a timeout, say): OPA may
        hold the new policy, which is not kept. Publish what is kept, still under the lock,
        as the Postgres store does under its advisory lock. Best effort: its failure is
        logged, never raised over *exc*."""
        put_back(log, "the policy's publish failed", exc, lambda: self.publish_composed(before_commit))


class MemoryDestinationStore:
    """A :class:`~sentry.store.DestinationStore` in memory."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, list[Entry]] = {}

    def written_entries(self) -> list[Entry]:
        with self._lock:
            entries = [e for source in self._entries.values() for e in source]
        return read_written(sorted(entries, key=lambda e: (e.source, e.host_pattern)))

    def replace_written(self, source: str, raw_entries: Any) -> list[Entry]:
        entries = check_entries(source, raw_entries)
        with self._lock:
            if entries:
                self._entries[source] = list(entries)
            else:
                self._entries.pop(source, None)
        return entries

    def remove_written(self, source: str) -> int:
        check_writer(source)
        with self._lock:
            return len(self._entries.pop(source, []))
