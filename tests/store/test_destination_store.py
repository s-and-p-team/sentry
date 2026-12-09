"""The destination store and the live catalogue (dg's ``test_destination_routes.py``,
its store behaviour): operator entries win, a writer changes only its own entries, a
written entry is never trusted nor internal, and a refused write changes nothing.

Every store test runs on the in-memory store and, with ``-m postgres``, on Postgres.
"""

from __future__ import annotations

import json

import pytest

from sentry.data_rules.destinations import OPERATOR, EntryRefused
from sentry.store import CachedCatalogue, DestinationStore, MemoryDestinationStore, live_catalogue
from tests.store._writes import entry


def _source(catalogue, host):
    resolved = catalogue.resolve(host)
    return resolved.entry.source if resolved.entry else None


def test_both_stores_are_destination_stores(destination_store):
    assert isinstance(destination_store, DestinationStore)
    assert destination_store.written_entries() == []


def test_the_catalogue_lists_the_operators_entries(destination_store):
    entries = live_catalogue(destination_store).entries
    github = next(e for e in entries if e.host_pattern == "*.github.com")
    assert github.as_dict() == {**entry("*.github.com", ("github",)), "source": "operator"}


def test_a_written_entry_decides_a_host(destination_store):
    kept = destination_store.replace_written("writer-a", [entry()])
    assert [e.as_dict() for e in kept] == [{**entry(), "source": "writer-a"}]
    assert [e.as_dict() for e in destination_store.written_entries()] == [{**entry(), "source": "writer-a"}]
    resolved = live_catalogue(destination_store).resolve("tool.example:443")
    assert resolved.types == ("external_api",) and resolved.entry.source == "writer-a"


def test_an_operator_entry_wins_over_a_written_one(destination_store):
    destination_store.replace_written(
        "writer-a", [entry("api.github.com", ("public_endpoint",), "public", "UNTRUSTED_PUBLIC")]
    )
    resolved = live_catalogue(destination_store).resolve("api.github.com")
    assert resolved.entry.source == OPERATOR and resolved.types == ("github",)


def test_internal_patterns_are_operator_entries(destination_store):
    destination_store.replace_written("writer-a", [entry("*.svc.cluster.local")])
    catalogue = live_catalogue(destination_store, internal_patterns=["*.svc.cluster.local"])
    assert catalogue.resolve("db.ns.svc.cluster.local").category == "internal"


def test_a_writer_replaces_and_removes_only_its_own_entries(destination_store):
    destination_store.replace_written("writer-a", [entry("a.example"), entry("b.example")])
    destination_store.replace_written("writer-b", [entry("c.example")])
    destination_store.replace_written("writer-a", [entry("b.example")])
    assert {(e.source, e.host_pattern) for e in destination_store.written_entries()} == {
        ("writer-a", "b.example"),
        ("writer-b", "c.example"),
    }
    assert destination_store.remove_written("writer-b") == 1
    assert destination_store.remove_written("writer-b") == 0
    catalogue = live_catalogue(destination_store)
    assert _source(catalogue, "b.example") == "writer-a"
    assert _source(catalogue, "c.example") is None


def test_written_entries_are_listed_by_source_then_pattern(destination_store):
    destination_store.replace_written("writer-b", [entry("z.example"), entry("a.example")])
    destination_store.replace_written("writer-a", [entry("m.example")])
    assert [(e.source, e.host_pattern) for e in destination_store.written_entries()] == [
        ("writer-a", "m.example"),
        ("writer-b", "a.example"),
        ("writer-b", "z.example"),
    ]


def test_an_empty_replace_removes_a_sources_entries(destination_store):
    destination_store.replace_written("writer-a", [entry()])
    assert destination_store.replace_written("writer-a", []) == []
    assert destination_store.written_entries() == []


@pytest.mark.parametrize(
    "bad,reason",
    [
        (entry(trust="TRUSTED_PARTNER"), "never trusted"),
        (entry(trust="TRUSTED_INTERNAL"), "never trusted"),
        (entry(category="internal", trust="UNKNOWN"), "external or public"),
        (entry(types=("competitor",)), "unknown destination type"),
    ],
)
def test_a_bad_entry_refuses_the_whole_write(destination_store, bad, reason):
    destination_store.replace_written("writer-a", [entry("keep.example")])
    with pytest.raises(EntryRefused, match=reason):
        destination_store.replace_written("writer-a", [entry("new.example"), bad])
    assert [e.host_pattern for e in destination_store.written_entries()] == ["keep.example"]


def test_the_operator_is_not_written_through_a_store(destination_store):
    with pytest.raises(EntryRefused, match="operator"):
        destination_store.replace_written(OPERATOR, [entry()])
    with pytest.raises(EntryRefused, match="operator"):
        destination_store.remove_written(OPERATOR)
    assert destination_store.written_entries() == []


@pytest.mark.parametrize("raw", [{}, "entries", [entry(), entry()], [entry("A.example"), entry("a.example")]])
def test_a_malformed_write_is_refused(destination_store, raw):
    with pytest.raises(EntryRefused):
        destination_store.replace_written("writer-a", raw)
    assert destination_store.written_entries() == []


@pytest.mark.parametrize("source", ["Writer-A", "", "a b", 7])
def test_a_source_that_is_not_a_name_is_refused(destination_store, source):
    with pytest.raises(EntryRefused, match="is not a name"):
        destination_store.replace_written(source, [])
    with pytest.raises(EntryRefused, match="is not a name"):
        destination_store.remove_written(source)


def test_an_entry_naming_another_source_is_refused(destination_store):
    with pytest.raises(EntryRefused, match="names source"):
        destination_store.replace_written("writer-a", [{**entry(), "source": "writer-b"}])


# --- the cached catalogue (offline) -----------------------------------------------


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_the_cached_catalogue_rereads_after_its_ttl():
    store, clock = MemoryDestinationStore(), _Clock()
    cache = CachedCatalogue(store, ttl=5, clock=clock)
    assert _source(cache.get(), "tool.example") is None
    store.replace_written("writer-a", [entry()])
    clock.now = 4.9
    assert _source(cache.get(), "tool.example") is None
    clock.now = 5.0
    assert _source(cache.get(), "tool.example") == "writer-a"


def test_clearing_the_cached_catalogue_rereads_now():
    store, clock = MemoryDestinationStore(), _Clock()
    cache = CachedCatalogue(store, ttl=60, clock=clock, internal_patterns=["*.svc"])
    first = cache.get()
    assert cache.get() is first
    store.replace_written("writer-a", [entry()])
    cache.clear()
    assert _source(cache.get(), "tool.example") == "writer-a"
    assert cache.get().resolve("x.svc").category == "internal"


def test_the_cached_catalogue_reads_the_operators_file(tmp_path):
    path = tmp_path / "destinations.json"
    path.write_text(json.dumps({"entries": [entry("only.example")]}))
    catalogue = CachedCatalogue(MemoryDestinationStore(), path=path).get()
    assert [e.host_pattern for e in catalogue.entries] == ["only.example"]
