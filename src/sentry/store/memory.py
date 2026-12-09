"""In-memory stores: the same behaviour as the Postgres ones, kept in this process.

For tests, and for a caller that needs no durability (what it writes is gone when the
process ends). Thread-safe: a replace is one critical section, as a Postgres
transaction under the advisory lock is.
"""

from __future__ import annotations

import copy
import threading
from typing import Any

from sentry.data_rules import catalog
from sentry.data_rules.destinations import Entry, read_written
from sentry.data_rules.written import (
    ORGANISATION,
    ComposedPolicy,
    Write,
    check_scope,
    check_write,
    compose_policy,
    replace_scope,
)
from sentry.store.interfaces import BeforeCommit, check_entries, check_writer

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
        with self._lock:
            return copy.deepcopy(self._org), copy.deepcopy(self._agents)

    def composed(self) -> ComposedPolicy:
        org, agents = self._load()
        return compose_policy(org, agents, source=self._rules_source)

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        org, agents = self._load()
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
        # The row the Postgres table's CHECKs would refuse is refused here too.
        check_scope(new.scope_kind, new.agent_name)
        with self._lock:
            org, agents = replace_scope(*self._load(), new)
            composed = compose_policy(org, agents, source=self._rules_source)
            # The copies kept are made before before_commit: once it has published, the
            # keep is an assignment, which cannot fail, so OPA never serves a policy that
            # is not kept.
            kept = copy.deepcopy(org), copy.deepcopy(agents)
            if before_commit is not None:
                before_commit(composed)
            self._org, self._agents = kept
        return composed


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
