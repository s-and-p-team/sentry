"""The destination store and the live catalogue (dg's ``test_destination_routes.py``,
its store behaviour): operator entries win, a writer changes only its own entries, a
written entry is external and untrusted (UNTRUSTED_EXTERNAL), with a pattern no broader
than a registrable domain, and a refused write changes nothing.

Every store test runs on the in-memory store and, with ``-m postgres``, on Postgres.
"""

from __future__ import annotations

import json
import os
import threading
import time

import pytest

from sentry.data_rules.destinations import OPERATOR, EntryRefused
from sentry.store import CachedCatalogue, CatalogueUnavailable, DestinationStore, MemoryDestinationStore, live_catalogue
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
    # A written entry's types hold unknown beside its own (review round 7, finding 5).
    stored = {**entry(), "data_destination_types": ["external_api", "unknown"], "source": "writer-a"}
    assert [e.as_dict() for e in kept] == [stored]
    assert [e.as_dict() for e in destination_store.written_entries()] == [stored]
    resolved = live_catalogue(destination_store).resolve("tool.example:443")
    assert resolved.types == ("external_api", "unknown") and resolved.entry.source == "writer-a"


def test_an_operator_entry_wins_over_a_written_one(destination_store):
    destination_store.replace_written("writer-a", [entry("api.github.com", ("public_endpoint",))])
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
        (entry(trust="TRUSTED_PARTNER"), "trust level is UNTRUSTED_EXTERNAL"),
        (entry(trust="TRUSTED_INTERNAL"), "trust level is UNTRUSTED_EXTERNAL"),
        (entry(trust="UNTRUSTED_PUBLIC"), "trust level is UNTRUSTED_EXTERNAL"),
        (entry(category="internal", trust="UNKNOWN"), "category is external"),
        (entry(category="public", trust="UNTRUSTED_PUBLIC"), "category is external"),
        (entry("*"), "too broad"),
        (entry("*.com"), "too broad"),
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


class _HeldStore(MemoryDestinationStore):
    """A store whose read takes its snapshot, then waits to be released: a read that
    started before a write finishes after it."""

    def __init__(self) -> None:
        super().__init__()
        self.hold = False
        self.reading = threading.Event()
        self.release = threading.Event()
        self.reads = 0

    def written_entries(self):
        self.reads += 1
        snapshot = super().written_entries()
        if self.hold:
            self.reading.set()
            assert self.release.wait(5)
        return snapshot


def test_a_read_that_started_before_a_write_and_a_clear_is_not_kept():
    store, clock = _HeldStore(), _Clock()
    cache = CachedCatalogue(store, ttl=60, clock=clock)
    store.hold = True
    stale = []
    reader = threading.Thread(target=lambda: stale.append(cache.get()))
    reader.start()
    assert store.reading.wait(5)  # the read has its snapshot: no written entry
    store.replace_written("writer-a", [entry()])
    cache.clear()  # the writer drops what the cache holds
    store.hold = False
    store.release.set()
    reader.join(5)
    assert _source(stale[0], "tool.example") is None  # what that read saw, given to its caller
    assert _source(cache.get(), "tool.example") == "writer-a"  # but not kept


def test_the_operators_entries_are_read_and_checked_once_not_on_every_refresh(monkeypatch):
    import sentry.store.catalogue as live

    calls = []
    real = live.load_operator_entries

    def counted(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(live, "load_operator_entries", counted)
    store, clock = _HeldStore(), _Clock()
    cache = CachedCatalogue(store, ttl=5, clock=clock, internal_patterns=["*.svc"])
    for n in range(4):
        clock.now = n * 10.0
        catalogue = cache.get()
    cache.clear()
    store.replace_written("writer-a", [entry()])
    catalogue = cache.get()
    assert len(calls) == 1 and store.reads == 5
    assert catalogue.resolve("x.svc").category == "internal"
    assert _source(catalogue, "tool.example") == "writer-a"


def _types(catalogue, host):
    resolved = catalogue.resolve(host)
    return list(resolved.entry.data_destination_types) if resolved.entry else None


def test_an_edited_operators_file_is_reread_after_the_ttl_when_asked(tmp_path):
    """dg#420 review 5, 11: with *reread_operator*, an edit to the operator's file reaches
    the catalogue at its next refresh, as dg's did before sentry held it; until then the
    catalogue held is kept."""
    path, clock = tmp_path / "destinations.json", _Clock()
    path.write_text(json.dumps({"entries": [entry("repo.example", types=("github",))]}))
    cache = CachedCatalogue(MemoryDestinationStore(), ttl=5, path=path, clock=clock, reread_operator=True)
    assert _types(cache.get(), "repo.example") == ["github"]
    path.write_text(json.dumps({"entries": [entry("repo.example", types=("slack",))]}))
    clock.now = 4.9
    assert _types(cache.get(), "repo.example") == ["github"]
    clock.now = 5.0
    assert _types(cache.get(), "repo.example") == ["slack"]


def test_a_same_size_edit_that_keeps_the_mtime_is_reread(tmp_path):
    """dg#433 review, 6: an in-place edit of the operator's file that keeps its size and
    restores its modification time is still seen at the next refresh (its content
    changed)."""
    path, clock = tmp_path / "destinations.json", _Clock()
    before = json.dumps({"entries": [entry("repo.example", types=("github",))]})
    after = json.dumps({"entries": [entry("repo.example", types=("slack",))]})
    after = after.replace('"slack"', '"slack" ')  # the same size as before
    assert len(after) == len(before)
    path.write_text(before)
    cache = CachedCatalogue(MemoryDestinationStore(), ttl=0, path=path, clock=clock, reread_operator=True)
    assert _types(cache.get(), "repo.example") == ["github"]
    stat = path.stat()
    with open(path, "r+") as f:  # in place: the same inode
        f.write(after)
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert (path.stat().st_ino, path.stat().st_size, path.stat().st_mtime_ns) == (
        stat.st_ino,
        stat.st_size,
        stat.st_mtime_ns,
    )
    clock.now = 1.0
    assert _types(cache.get(), "repo.example") == ["slack"]


def test_an_edit_the_files_metadata_does_not_show_is_reread(tmp_path, monkeypatch):
    """dg#433 review 2, 3: change detection is by content, not by stat. Every stat of the
    operator's file answers as before the edit (its identity, size, and modification and
    change times all unchanged, as rapid same-size edits leave them on a coarse-clock
    filesystem), and the edit is still read at the next refresh, deterministically."""
    import sentry.store.catalogue as live

    path, clock = tmp_path / "destinations.json", _Clock()
    before = json.dumps({"entries": [entry("repo.example", types=("github",))]})
    after = json.dumps({"entries": [entry("repo.example", types=("slack",))]}).replace('"slack"', '"slack" ')
    assert len(after) == len(before)
    path.write_text(before)
    frozen = path.stat()
    real_stat = os.stat
    monkeypatch.setattr(
        live.os, "stat", lambda p, *a, **k: frozen if os.fspath(p) == os.fspath(path) else real_stat(p, *a, **k)
    )
    cache = CachedCatalogue(MemoryDestinationStore(), ttl=5, path=path, clock=clock, reread_operator=True)
    assert _types(cache.get(), "repo.example") == ["github"]
    path.write_text(after)
    clock.now = 5.0
    assert _types(cache.get(), "repo.example") == ["slack"]
    path.write_text(before)
    clock.now = 10.0
    assert _types(cache.get(), "repo.example") == ["github"]


def test_an_unchanged_operators_file_is_not_reread(tmp_path, monkeypatch):
    import sentry.store.catalogue as live

    calls = []
    for name in ("load_operator_entries", "parse_operator_entries"):
        real = getattr(live, name)
        monkeypatch.setattr(live, name, lambda *a, _real=real, **k: calls.append(a) or _real(*a, **k))
    path, clock = tmp_path / "destinations.json", _Clock()
    path.write_text(json.dumps({"entries": [entry("repo.example")]}))
    cache = CachedCatalogue(MemoryDestinationStore(), ttl=5, path=path, clock=clock, reread_operator=True)
    for n in range(4):
        clock.now = n * 10.0
        cache.get()
    assert len(calls) == 1


def test_an_operators_file_made_invalid_fails_the_refresh(tmp_path):
    path, clock = tmp_path / "destinations.json", _Clock()
    path.write_text(json.dumps({"entries": [entry("repo.example")]}))
    cache = CachedCatalogue(MemoryDestinationStore(), ttl=5, path=path, clock=clock, reread_operator=True)
    cache.get()
    path.write_text("{not json")
    clock.now = 5.0
    with pytest.raises(CatalogueUnavailable):
        cache.get()


def test_without_reread_an_edited_operators_file_is_kept_as_first_read(tmp_path):
    path, clock = tmp_path / "destinations.json", _Clock()
    path.write_text(json.dumps({"entries": [entry("repo.example", types=("github",))]}))
    cache = CachedCatalogue(MemoryDestinationStore(), ttl=5, path=path, clock=clock)
    cache.get()
    path.write_text(json.dumps({"entries": [entry("repo.example", types=("slack",))]}))
    clock.now = 5.0
    assert _types(cache.get(), "repo.example") == ["github"]


def test_an_operators_file_that_cannot_be_read_is_tried_again_once_the_failure_ttl_passes(tmp_path):
    path, clock = tmp_path / "destinations.json", _Clock()
    cache = CachedCatalogue(MemoryDestinationStore(), path=path, failure_ttl=1.0, clock=clock)
    with pytest.raises(CatalogueUnavailable) as raised:
        cache.get()
    assert isinstance(raised.value.__cause__, OSError)
    path.write_text(json.dumps({"entries": [entry("only.example")]}))
    clock.now = 1.0
    assert [e.host_pattern for e in cache.get().entries] == ["only.example"]


def test_concurrent_expired_callers_refresh_once():
    store, clock = _HeldStore(), _Clock()
    cache = CachedCatalogue(store, ttl=5, clock=clock)
    cache.get()
    clock.now = 10.0
    store.hold = True
    got = []
    callers = [threading.Thread(target=lambda: got.append(cache.get())) for _ in range(8)]
    for caller in callers:
        caller.start()
    assert store.reading.wait(5)
    store.release.set()
    for caller in callers:
        caller.join(5)
    assert len(got) == 8 and store.reads == 2  # the first get, and one refresh for all eight
    assert all(catalogue is got[0] for catalogue in got)


class _FailingStore(MemoryDestinationStore):
    """A store whose read fails slowly, as a database that times out does."""

    def __init__(self, delay: float) -> None:
        super().__init__()
        self.delay = delay
        self.fail = True
        self.reads = 0
        self._count = threading.Lock()

    def written_entries(self):
        with self._count:
            self.reads += 1
        if self.fail:
            time.sleep(self.delay)
            raise TimeoutError("the store did not answer")
        return super().written_entries()


def test_concurrent_callers_share_the_leaders_failure_and_do_not_repeat_the_read():
    store = _FailingStore(delay=0.5)
    cache = CachedCatalogue(store, ttl=5)  # the default failure TTL (1 s) outlasts the waits
    errors: list[BaseException] = []
    started = time.monotonic()

    def call():
        try:
            cache.get()
        except Exception as exc:  # noqa: BLE001 - the test collects them
            errors.append(exc)

    callers = [threading.Thread(target=call) for _ in range(6)]
    for caller in callers:
        caller.start()
    for caller in callers:
        caller.join(10)
    elapsed = time.monotonic() - started
    assert store.reads == 1  # one read for all six
    assert len(errors) == 6 and all(isinstance(e, CatalogueUnavailable) for e in errors)
    assert all(isinstance(e.__cause__, TimeoutError) for e in errors)
    assert elapsed < 2 * store.delay  # the waiters were answered at once, not one slow read each


def test_a_failure_is_remembered_for_the_failure_ttl_then_the_store_is_read_again():
    store, clock = _FailingStore(delay=0), _Clock()
    cache = CachedCatalogue(store, ttl=5, failure_ttl=1.0, clock=clock)
    with pytest.raises(CatalogueUnavailable):
        cache.get()
    store.fail = False
    clock.now = 0.9
    with pytest.raises(CatalogueUnavailable):
        cache.get()  # remembered: no read
    assert store.reads == 1
    clock.now = 1.0
    cache.get()
    assert store.reads == 2


def test_clearing_forgets_a_failure():
    store, clock = _FailingStore(delay=0), _Clock()
    cache = CachedCatalogue(store, failure_ttl=60, clock=clock)
    with pytest.raises(CatalogueUnavailable):
        cache.get()
    store.fail = False
    cache.clear()
    cache.get()
    assert store.reads == 2


# --- a remembered failure keeps no caller's frames (review round 3) ------------------------


def _tb_depth(exc: BaseException) -> int:
    depth, tb = 0, exc.__traceback__
    while tb is not None:
        depth, tb = depth + 1, tb.tb_next
    return depth


def _get_through(cache, levels: int) -> BaseException:
    if levels:
        return _get_through(cache, levels - 1)
    try:
        cache.get()
    except Exception as exc:  # noqa: BLE001 - the test inspects it
        return exc
    raise AssertionError("the read did not fail")


def test_every_caller_of_a_remembered_failure_gets_a_fresh_error_whose_traceback_does_not_grow():
    store, clock = _FailingStore(delay=0), _Clock()
    cache = CachedCatalogue(store, failure_ttl=60, clock=clock)
    errors, depths = [], []
    for _ in range(5):
        errors.append(_get_through(cache, 3))
        depths.append(_tb_depth(errors[-1]))  # as the caller sees it, before the next call
    assert store.reads == 1
    assert len(set(depths[1:])) == 1  # no growth across calls
    assert len({id(e) for e in errors}) == 5  # a fresh error per call
    assert all(isinstance(e, CatalogueUnavailable) for e in errors)
    (_,) = {id(e.__cause__) for e in errors}  # all from the one cached cause
    assert isinstance(errors[0].__cause__, TimeoutError)
    assert errors[0].__cause__.__traceback__ is None  # it keeps no frames


def test_a_remembered_failure_keeps_no_callers_findings_alive():
    import gc
    import weakref

    from sentry.classification import Verdict

    store, clock = _FailingStore(delay=0), _Clock()
    cache = CachedCatalogue(store, failure_ttl=60, clock=clock)

    def decide_like():
        verdict = Verdict(
            sensitivity_level="RESTRICTED",
            regulatory_tags=["PII"],
            contains_identity_bundle=False,
            is_personalized=False,
            primary_domain=None,
            findings=[{"entity_type": "SSN", "text": "123-45-6789"}],
            model_version=1,
        )
        try:
            cache.get()
        except Exception:  # noqa: BLE001, S110 - decide() answers undecided
            pass
        return weakref.ref(verdict)

    refs = [decide_like() for _ in range(3)]  # the leader and two callers in the failure window
    threads = [threading.Thread(target=lambda: refs.append(decide_like())) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    gc.collect()
    assert store.reads == 1
    assert len(refs) == 6 and all(ref() is None for ref in refs)


# --- a written entry never lets data past the shipped rules (review round 4) ---------------


@pytest.mark.opa
@pytest.mark.parametrize(
    "written",
    [
        entry("evil.com", ("public_endpoint",), "public", "UNTRUSTED_PUBLIC"),
        entry("evil.com", ("external_api",), "external", "UNKNOWN"),
        entry("evil.com", ("external_api",), "external", "CONDITIONAL_TRUST"),
        entry("*", ("external_api",)),
    ],
)
def test_a_written_entry_cannot_let_an_ssn_through_to_evil_com(opa, written):
    """The reviewer's case: the shipped rules match external and UNTRUSTED_EXTERNAL only,
    so a writer's public (or UNKNOWN, CONDITIONAL_TRUST, or '*') entry for evil.com would
    have let an SSN through. It is refused at write time, and the call stays blocked."""
    from sentry.data_rules.written import compose_policy
    from sentry.decide import BLOCK, decide
    from tests.decide._probes import Findings

    store = MemoryDestinationStore()
    with pytest.raises(EntryRefused):
        store.replace_written("writer-a", [written])
    assert store.written_entries() == []

    policy = compose_policy(None, [])  # the shipped catalogue: DG-001 and its kin
    assert opa.put_policy(policy.rego).status_code == 200
    text = "The SSN is 123-45-6789."
    at = text.index("123")
    decision = decide(
        text,
        host="evil.com",
        agent="support-bot",
        people=[],
        catalogue=CachedCatalogue(store),
        detector=Findings([(at, at + len("123-45-6789"), "SSN")]),
        opa=opa.client,
    )
    assert decision.outcome == BLOCK
    assert "DG-001" in decision.triggered_rules


# --- rows stored before the write check are held to it when read (review round 4) ---------


@pytest.mark.postgres
@pytest.mark.opa
def test_a_row_stored_before_the_check_is_clamped_or_dropped_when_read(postgres_pool, opa, caplog):
    """A public/UNTRUSTED_PUBLIC row and a '*' row, inserted directly as an earlier sentry
    (or dg on its database) could have: the first is read external and UNTRUSTED_EXTERNAL
    with its types, the second is dropped with a warning, and an SSN to the host is blocked."""
    from sentry.data_rules.written import compose_policy
    from sentry.decide import BLOCK, decide
    from sentry.store.postgres import PostgresDestinationStore
    from tests.decide._probes import Findings

    with postgres_pool.connection() as conn, conn.transaction():
        for pattern, types, category, level in (
            ("evil.com", ["public_endpoint"], "public", "UNTRUSTED_PUBLIC"),
            ("*", ["external_api"], "external", "UNTRUSTED_EXTERNAL"),
        ):
            conn.execute(
                "INSERT INTO destination_entries (source, host_pattern, data_destination_types, "
                "data_destination_category, data_destination_trust_level) VALUES (%s, %s, %s, %s, %s)",
                ("old-writer", pattern, types, category, level),
            )
    store = PostgresDestinationStore(postgres_pool)
    with caplog.at_level("WARNING", logger="sentry.data_rules.destinations"):
        read = store.written_entries()
    assert [e.as_dict() for e in read] == [
        {
            "host_pattern": "evil.com",
            "data_destination_types": ["public_endpoint", "unknown"],
            "data_destination_category": "external",
            "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
            "source": "old-writer",
        }
    ]
    (warning,) = [r for r in caplog.records if r.name == "sentry.data_rules.destinations"]
    assert "'old-writer'" in warning.getMessage() and "'*'" in warning.getMessage()

    resolved = live_catalogue(store).resolve("evil.com")
    assert (resolved.category, resolved.trust_level, resolved.types) == (
        "external",
        "UNTRUSTED_EXTERNAL",
        ("public_endpoint", "unknown"),
    )
    policy = compose_policy(None, [])
    assert opa.put_policy(policy.rego).status_code == 200
    text = "The SSN is 123-45-6789."
    at = text.index("123")
    decision = decide(
        text,
        host="evil.com",
        agent="support-bot",
        people=[],
        catalogue=CachedCatalogue(store),
        detector=Findings([(at, at + len("123-45-6789"), "SSN")]),
        opa=opa.client,
    )
    assert decision.outcome == BLOCK and "DG-001" in decision.triggered_rules


@pytest.mark.opa
def test_a_written_entry_is_still_caught_by_a_rule_for_unknown_destinations(destination_store, opa):
    """Review round 7, finding 5: a written entry's types replaced ``unknown``, so a rule that
    blocks PII to ``["unknown"]`` (what a host no entry names is) let PII through to every
    host a writer named. A written entry's types hold ``unknown`` beside its own: the host
    resolves no safer than an unnamed one."""
    from sentry.data_rules.written import check_write, compose_policy
    from sentry.decide import BLOCK, decide
    from tests.decide._probes import Findings
    from tests.store._writes import rule, write

    text = "Never send PII to an unknown destination."
    blocks = rule(
        text=text,
        data_items=[{"regulatory_tags": ["PII"]}],
        data_destinations=[{"data_destination_types": ["unknown"]}],
    )
    policy = compose_policy(check_write(write(blocks), scope_kind="organisation"), [])
    assert opa.put_policy(policy.rego).status_code == 200
    destination_store.replace_written("writer-a", [entry("tool.example", ("webhook",))])
    email = "Reach me at bob@example.com"
    at = email.index("bob")
    for host in ("tool.example", "nobody-named-this.example"):
        decision = decide(
            email,
            host=host,
            agent="support-bot",
            people=[],
            catalogue=CachedCatalogue(destination_store),
            detector=Findings([(at, len(email), "EMAIL")]),
            opa=opa.client,
        )
        assert decision.outcome == BLOCK and decision.triggered_rules == ("org/R1",), (host, decision)
        assert decision.sentences == (text,)


def test_duplicate_host_patterns_are_found_in_one_pass(monkeypatch):
    """Review round 5, finding 10: one pass over the patterns (a Counter), not
    patterns.count(p) for each; the same patterns reported."""
    from sentry.data_rules.destinations import validate_entry
    from sentry.store import interfaces

    compared = 0

    class Counted(str):
        def __eq__(self, other):
            nonlocal compared
            compared += 1
            return str.__eq__(self, other)

        __hash__ = str.__hash__

    def validate(raw, *, source):
        checked = validate_entry(raw, source=source)
        object.__setattr__(checked, "host_pattern", Counted(checked.host_pattern))
        return checked

    monkeypatch.setattr(interfaces, "validate_entry", validate)
    n = 200
    interfaces.check_entries("writer-a", [entry(f"h{i}.example") for i in range(n)])
    assert compared < n
    with pytest.raises(EntryRefused, match=r"given twice: a\.example, b\.example"):
        interfaces.check_entries(
            "writer-a", [entry("b.example"), entry("a.example"), entry("b.example"), entry("a.example")]
        )


_SLOW_INSERTS = """
CREATE FUNCTION slow_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$;
CREATE TRIGGER slow_insert BEFORE INSERT ON destination_entries
FOR EACH ROW EXECUTE FUNCTION slow_insert();
"""


@pytest.mark.postgres
def test_concurrent_replaces_of_one_source_are_each_all_or_none(postgres_pool):
    """Review round 6, finding 5: a replace deleted and inserted with no lock, so two
    replaces of one source at once each deleted nothing the other had not committed, and
    both inserted: the source kept a mix of the two. Under the source's advisory lock one
    runs after the other, and the last one's entries are kept whole."""
    from sentry.store.postgres import PostgresDestinationStore

    store = PostgresDestinationStore(postgres_pool)
    with postgres_pool.connection() as conn, conn.transaction():
        conn.execute(_SLOW_INSERTS)
    first, second = ["a1.example", "a2.example"], ["b1.example"]
    errors: list[BaseException] = []

    def replace(patterns):
        try:
            store.replace_written("writer-a", [entry(p) for p in patterns])
        except BaseException as exc:  # noqa: BLE001 - reported by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=replace, args=(first,)), threading.Thread(target=replace, args=(second,))]
    threads[0].start()
    time.sleep(0.1)  # the first has deleted and is inserting
    threads[1].start()
    for t in threads:
        t.join(10)
    assert errors == []
    kept = sorted(e.host_pattern for e in store.written_entries() if e.source == "writer-a")
    assert kept in (first, second)


def test_a_sources_lock_key_is_a_stable_32_bit_hash():
    pytest.importorskip("psycopg")
    from sentry.store.postgres.destinations import source_lock_key

    assert source_lock_key("writer-a") == source_lock_key("writer-a") != source_lock_key("writer-b")
    assert -(2**31) <= source_lock_key("writer-a") < 2**31
