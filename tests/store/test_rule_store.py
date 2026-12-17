"""The rule store (dg's ``test_written_rules_api.py``, its storage half): a write is
checked and compiled before it is kept, all or none; the organisation's write and each
agent's are kept apart; the stored policy answers the fired rules' sentences.

Every test runs on the in-memory store and, with ``-m postgres``, on Postgres.
"""

from __future__ import annotations

import json
import threading
import types

import pytest

from sentry.data_rules import catalog
from sentry.data_rules.written import ORGANISATION, ComposedPolicy, WriteRefused
from sentry.store import MemoryRuleStore, RuleStore
from tests.store._writes import agent_scope, rule, write

AGENT = "agent"


def test_both_stores_are_rule_stores(rule_store):
    assert isinstance(rule_store, RuleStore)


def test_nothing_written_is_the_shipped_catalogue(rule_store):
    composed = rule_store.composed()
    assert composed.organisation is None and composed.agents == ()
    assert composed.policy["rules"] == catalog.load_rules_source()["rules"]
    assert "package data_governance" in composed.rego
    assert rule_store.stored(ORGANISATION) is None
    assert rule_store.stored(AGENT, "nobody") is None


def test_a_write_is_compiled_and_stored(rule_store):
    composed = rule_store.replace(
        write(rule(), unclear=[{"text": "Be careful.", "reason": "no outcome"}]), scope_kind=ORGANISATION
    )
    assert isinstance(composed, ComposedPolicy)
    assert [r["rule_id"] for r in composed.policy["rules"]] == ["org/R1"]
    assert "org/R1" in composed.rego
    stored = rule_store.stored(ORGANISATION)
    assert stored.answer() == {
        "policy": {"name": "Security policy", "version": "v1"},
        "scope": {"kind": "organisation"},
        "writer": "sentry",
        "rules": ["org/R1"],
        "unclear": [{"text": "Be careful.", "reason": "no outcome"}],
    }
    assert stored.stored_form()["rules"][0]["rule_id"] == "R1"
    assert composed.stored(ORGANISATION) == stored
    assert rule_store.composed().policy == composed.policy


def test_a_write_replaces_its_scopes_rules(rule_store):
    rule_store.replace(
        write(rule("R1"), rule("R2", data_items=[{"list_of_entities": ["SSN"]}])), scope_kind=ORGANISATION
    )
    rule_store.replace(
        write(rule("R3", data_items=[{"list_of_entities": ["SSN"]}]), version="v2"), scope_kind=ORGANISATION
    )
    assert [r["rule_id"] for r in rule_store.composed().policy["rules"]] == ["org/R3"]
    assert rule_store.stored(ORGANISATION).policy["version"] == "v2"
    rule_store.replace(write(version="v3"), scope_kind=ORGANISATION)
    assert rule_store.composed().policy["rules"] == []


def test_until_the_organisation_writes_the_shipped_rules_apply_with_the_agents(rule_store):
    composed = rule_store.replace(
        write(rule(), scope=agent_scope("qa-signoff")), scope_kind=AGENT, agent_name="qa-signoff"
    )
    ids = [r["rule_id"] for r in composed.policy["rules"]]
    shipped = [r["rule_id"] for r in catalog.load_rules_source()["rules"]]
    assert ids == [*shipped, "agent/qa-signoff/R1"]
    assert composed.stored(AGENT, "qa-signoff").answer()["rules"] == ["agent/qa-signoff/R1"]


def test_the_organisation_and_each_agent_are_kept_apart(rule_store):
    rule_store.replace(write(rule(), scope=agent_scope("support-bot")), scope_kind=AGENT, agent_name="support-bot")
    rule_store.replace(write(rule(), scope=agent_scope("qa-signoff")), scope_kind=AGENT, agent_name="qa-signoff")
    rule_store.replace(write(), scope_kind=ORGANISATION)
    rule_store.replace(
        write(rule("R2"), scope=agent_scope("qa-signoff"), version="v2"), scope_kind=AGENT, agent_name="qa-signoff"
    )
    composed = rule_store.composed()
    assert [a.agent_name for a in composed.agents] == ["qa-signoff", "support-bot"]
    assert [r["rule_id"] for r in composed.policy["rules"]] == ["agent/qa-signoff/R2", "agent/support-bot/R1"]
    assert composed.policy["rules"][0]["processing_agents"] == [{"agent_name": "qa-signoff"}]
    assert rule_store.stored(AGENT, "qa-signoff").scope == agent_scope("qa-signoff")
    assert rule_store.stored(AGENT, "support-bot").policy["version"] == "v1"
    assert rule_store.stored(ORGANISATION).rules == []


@pytest.mark.parametrize(
    "bad,reason",
    [
        ({"data_items": [{"list_of_entities": ["NOT_AN_ENTITY"]}]}, "NOT_AN_ENTITY"),
        ({"rule_decision": {"enforcement_type": "warn", "explanation": "x", "confidence": 1}}, "enforcement_type"),
        ({"source_text": ""}, "source_text"),
        ({"scope": [{"action_type": "send", "count": 1, "time_span": 1}]}, "does not use scope"),
        ({"processing_agents": [{"agent_name": "qa-signoff"}]}, "processing_agents"),
        (
            {"data_destinations": [{"data_destination_types": ["github"]}, {"data_destination_types": ["slack"]}]},
            "at most one",
        ),
    ],
)
def test_a_bad_rule_refuses_the_whole_write(rule_store, bad, reason):
    rule_store.replace(write(rule()), scope_kind=ORGANISATION)
    before = rule_store.composed()
    with pytest.raises(WriteRefused) as refused:
        rule_store.replace(
            write(rule("R9", data_items=[{"list_of_entities": ["SSN"]}]), rule("R10", **bad), version="v2"),
            scope_kind=ORGANISATION,
        )
    assert reason in str(refused.value) and refused.value.errors
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"
    assert rule_store.composed().policy == before.policy


@pytest.mark.parametrize(
    "body",
    [
        write(rule(), scope={"kind": "agent", "processing_agents": ["qa-signoff"]}),
        {**write(rule()), "policy": {"name": "p"}},
        {**write(rule()), "unclear": [{"text": "x"}]},
        {**write(rule()), "extra": 1},
        write(rule("R1"), rule("R1")),
        "not a write",
    ],
)
def test_a_malformed_write_is_refused(rule_store, body):
    with pytest.raises(WriteRefused):
        rule_store.replace(body, scope_kind=ORGANISATION)
    assert rule_store.stored(ORGANISATION) is None


def test_an_agent_that_is_not_a_name_is_refused(rule_store):
    with pytest.raises(WriteRefused, match="is not a name"):
        rule_store.replace(write(rule(), scope=agent_scope("a b")), scope_kind=AGENT, agent_name="a b")


def test_a_failing_before_commit_keeps_nothing(rule_store):
    rule_store.replace(write(rule()), scope_kind=ORGANISATION)
    seen = []

    def refuse(composed):
        seen.append(composed)
        raise RuntimeError("OPA said no")

    with pytest.raises(RuntimeError, match="OPA said no"):
        rule_store.replace(write(rule("R2"), version="v2"), scope_kind=ORGANISATION, before_commit=refuse)
    with pytest.raises(RuntimeError):
        rule_store.replace(
            write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot", before_commit=refuse
        )
    assert [r["rule_id"] for r in seen[0].policy["rules"]] == ["org/R2"]
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"
    assert rule_store.stored(AGENT, "bot") is None
    assert [r["rule_id"] for r in rule_store.composed().policy["rules"]] == ["org/R1"]


def test_before_commit_sees_the_policy_it_keeps(rule_store):
    seen = []
    kept = rule_store.replace(write(rule()), scope_kind=ORGANISATION, before_commit=seen.append)
    assert seen == [kept]


def test_the_sentences_of_fired_rules_come_from_the_composed_policy(rule_store):
    rule_store.replace(write(rule(), rule("R2", text="SSNs stay inside.")), scope_kind=ORGANISATION)
    rule_store.replace(
        write(rule(text="Bots post nothing."), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot"
    )
    composed = rule_store.composed()
    assert composed.sentences(["org/R2", "DG-001", "org/R1", "org/R2", "agent/bot/R1"]) == [
        "SSNs stay inside.",
        "Email addresses must never be posted to GitHub.",
        "Bots post nothing.",
    ]
    assert composed.sentences(["DG-001"]) == []


def test_shipped_rules_have_no_sentences(rule_store):
    composed = rule_store.composed()
    shipped = [r["rule_id"] for r in composed.policy["rules"]]
    assert shipped and composed.sentences(shipped) == []


def test_a_catalogue_of_ones_own_composes_the_policy(tmp_path):
    source = catalog.load_rules_source()
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({**source, "rules": source["rules"][:1]}))
    store = MemoryRuleStore(rules_source=path)
    assert [r["rule_id"] for r in store.composed().policy["rules"]] == [source["rules"][0]["rule_id"]]


def test_a_write_waits_for_the_one_in_progress_and_composes_with_it(rule_store):
    """dg's advisory lock: two agents written at once both end up in the policy."""
    entered, release = threading.Event(), threading.Event()

    def hold(_composed):
        entered.set()
        assert release.wait(10)

    def write_agent(name, out, before_commit=None):
        out.append(
            rule_store.replace(
                write(rule(), scope=agent_scope(name)), scope_kind=AGENT, agent_name=name, before_commit=before_commit
            )
        )

    first, second = [], []
    t1 = threading.Thread(target=write_agent, args=("a", first, hold))
    t1.start()
    assert entered.wait(10)
    t2 = threading.Thread(target=write_agent, args=("b", second))
    t2.start()
    t2.join(0.5)
    assert t2.is_alive(), "the second write did not wait"
    release.set()
    t1.join(10)
    t2.join(10)
    assert [a.agent_name for a in first[0].agents] == ["a"]
    assert [a.agent_name for a in second[0].agents] == ["a", "b"]


# --- the scope is the organisation or an agent (review round 4) -----------------------------


def test_a_scope_kind_that_is_neither_is_refused_and_nothing_is_kept(rule_store):
    # Postgres refused it with its CHECK (a psycopg error, not a WriteRefused); the memory
    # store kept it, as an agent's write of kind 'bogus'.
    body = write(rule(), scope={"kind": "agent", "processing_agents": [""]})
    with pytest.raises(WriteRefused, match="scope_kind"):
        rule_store.replace(body, scope_kind="bogus")
    composed = rule_store.composed()
    assert composed.organisation is None and composed.agents == ()


# --- rows stored before the write check are held to it when read (review round 5) ---------


def _insert_row(pool, kind, agent, rules):
    with pool.connection() as conn, conn.transaction():
        conn.execute(
            "INSERT INTO written_rules (scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear) "
            "VALUES (%s, %s, 'Old policy', 'v0', 'old-writer', %s::jsonb, '[]'::jsonb)",
            (kind, agent, json.dumps(rules)),
        )


@pytest.mark.postgres
def test_a_stored_row_that_fails_the_write_check_is_skipped_when_read(postgres_pool, caplog):
    """An organisation row asking for allow (a rule from text never may) and an agent row
    whose enforcement type does not compile, inserted directly as an earlier writer of the
    table could have: neither rule is enforced, each is skipped, logged at error naming its
    scope and rule ids only (its every rule failing, the organisation's write counts as absent,
    so the shipped catalogue applies; the agent has no rules of its own: round 10), and
    another scope's replace still composes and keeps."""
    from sentry.store.postgres import PostgresRuleStore

    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    teleport = rule("OLD-TELEPORT", rule_decision={"enforcement_type": "teleport"})
    _insert_row(postgres_pool, ORGANISATION, "", [allow])
    _insert_row(postgres_pool, AGENT, "old-bot", [teleport])
    store = PostgresRuleStore(postgres_pool)

    with caplog.at_level("ERROR", logger="sentry.data_rules.written"):
        composed = store.composed()
    assert composed.organisation is None and [a.rules for a in composed.agents] == [[]]
    assert composed.policy["rules"] == catalog.load_rules_source()["rules"]
    assert "OLD-ALLOW" not in composed.rego and "OLD-TELEPORT" not in composed.rego
    assert store.stored(ORGANISATION) is None and store.stored(AGENT, "old-bot").rules == []
    messages = [r.getMessage() for r in caplog.records if r.name == "sentry.data_rules.written"]
    assert {r.levelname for r in caplog.records if r.name == "sentry.data_rules.written"} == {"ERROR"}
    assert any("'organisation'" in m and "'OLD-ALLOW'" in m for m in messages)
    assert any("'agent'" in m and "'old-bot'" in m and "'OLD-TELEPORT'" in m for m in messages)
    assert not any("Email addresses" in m or "old-writer" in m for m in messages)

    kept = store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    assert [a.agent_name for a in kept.agents] == ["bot", "old-bot"]
    assert store.stored(AGENT, "bot") is not None


def test_the_memory_store_checks_a_writes_scope_once_through_check_write(monkeypatch):
    """Review round 5, finding 9: check_write already holds the scope to check_scope; the
    memory store's second call of it was dead. One replace, one scope check."""
    from sentry.data_rules import written
    from sentry.store import memory

    calls: list[tuple[str, str]] = []
    real = written.check_scope

    def counted(scope_kind, agent_name=""):
        calls.append((scope_kind, agent_name))
        return real(scope_kind, agent_name)

    monkeypatch.setattr(written, "check_scope", counted)
    monkeypatch.setattr(memory, "check_scope", counted, raising=False)
    MemoryRuleStore().replace(write(rule()), scope_kind=ORGANISATION)
    assert calls == [(ORGANISATION, "")]


# --- a stored row that passes the write check but not the schema (review round 8) ---------

_ROW_A = {  # unless.accessing_user_roles is a string, not a list
    "rule_id": "R1",
    "source_text": "Block SSN.",
    "data_items": [{"regulatory_tags": ["PII"]}],
    "unless": {"accessing_user_roles": "admin"},
    "rule_decision": {"enforcement_type": "block"},
}
_ROW_B = {  # a data_items entry that is not an object
    "rule_id": "R1",
    "source_text": "Block SSN.",
    "data_items": ["x"],
    "unless": {"accessing_user_roles": ["admin"]},
    "rule_decision": {"enforcement_type": "block"},
}


@pytest.mark.postgres
@pytest.mark.parametrize("bad", [_ROW_A, _ROW_B], ids=["unless-not-a-list", "item-not-an-object"])
def test_a_stored_row_that_fails_the_schema_is_skipped_and_blocks_no_scope(postgres_pool, caplog, bad):
    """Review round 8, finding 1: check_write held the row, the whole policy's compile then
    refused it, and composed() and every scope's replace raised WriteRefused. Each write is
    compiled on its own when read: the bad rule is skipped, logged at error (scope and rule
    ids only), the organisation's write, its only rule failing, counts as absent and the
    shipped rules apply (round 10), and another scope still writes."""
    from sentry.store.postgres import PostgresRuleStore

    with postgres_pool.connection() as conn, conn.transaction():
        conn.execute(
            "INSERT INTO written_rules (scope_kind, agent_name, policy_name, policy_version, writer, rules, unclear) "
            "VALUES ('organisation', '', 'p', '1', 'x', %s::jsonb, '[]'::jsonb)",
            (json.dumps([bad]),),
        )
    store = PostgresRuleStore(postgres_pool)

    with caplog.at_level("ERROR", logger="sentry.data_rules.written"):
        composed = store.composed()
    assert composed.organisation is None
    assert composed.policy["rules"] == catalog.load_rules_source()["rules"]
    assert store.stored(ORGANISATION) is None
    messages = [r.getMessage() for r in caplog.records if r.name == "sentry.data_rules.written"]
    assert any("'organisation'" in m and "'R1'" in m for m in messages)
    assert not any("Block SSN" in m or "admin" in m or "'x'" in m for m in messages)

    kept = store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    assert [a.agent_name for a in kept.agents] == ["bot"]
    assert store.stored(AGENT, "bot") is not None


@pytest.mark.parametrize("bad", [_ROW_A, _ROW_B], ids=["unless-not-a-list", "item-not-an-object"])
def test_read_stored_compiles_each_write_on_its_own(bad):
    from sentry.data_rules.written import read_stored

    assert read_stored(ORGANISATION, "", {"name": "p", "version": "1"}, "x", [bad], []) is None
    assert read_stored(AGENT, "bot", {"name": "p", "version": "1"}, "x", [bad], []).rules == []
    good = read_stored(ORGANISATION, "", {"name": "p", "version": "1"}, "x", [rule()], [])
    assert good is not None and good.rules[0]["rule_id"] == "R1"


# --- one lookup and one put-back log for every store (review round 8, finding 10) -----------


def test_every_stores_scope_lookup_is_written_stored_write(rule_store, monkeypatch):
    """The organisation's write, or the agent's by name, was written three times: each store's
    stored() and ComposedPolicy.stored. All three read written.stored_write."""
    import sys

    from sentry.data_rules import written

    calls: list[tuple[str, str]] = []
    real = written.stored_write

    def spy(org, agents, scope_kind, agent_name=""):
        calls.append((scope_kind, agent_name))
        return real(org, agents, scope_kind, agent_name)

    monkeypatch.setattr(written, "stored_write", spy)
    monkeypatch.setattr(sys.modules[type(rule_store).__module__], "stored_write", spy)
    composed = rule_store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    assert rule_store.stored(AGENT, "bot").agent_name == "bot"
    assert rule_store.stored(AGENT, "other") is None
    assert rule_store.stored(ORGANISATION) is None
    assert composed.stored(AGENT, "bot").agent_name == "bot"
    assert calls == [(AGENT, "bot"), (AGENT, "other"), (ORGANISATION, ""), (AGENT, "bot")]


def test_stored_write_is_the_organisations_or_the_agents_by_name():
    from sentry.data_rules.written import check_write, stored_write

    org = check_write(write(rule()), scope_kind=ORGANISATION)
    bot = check_write(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    assert stored_write(org, [bot], ORGANISATION) is org
    assert stored_write(None, [bot], ORGANISATION) is None
    assert stored_write(org, [bot], AGENT, "bot") is bot
    assert stored_write(org, (bot,), AGENT, "nobody") is None


def test_both_stores_log_a_put_back_through_one_helper(rule_store, monkeypatch, caplog):
    """The put-back's log text was written in each store; both read interfaces.put_back, on the
    store's own logger, and log the same lines."""
    import sys

    from sentry.store import PublishFailed, interfaces

    module = sys.modules[type(rule_store).__module__]
    seen: list[tuple[str, str, str]] = []
    real = interfaces.put_back

    def spy(log, what, exc, publish):
        seen.append((log.name, what, type(exc).__name__))
        return real(log, what, exc, publish)

    monkeypatch.setattr(module, "put_back", spy)

    def before_commit(composed):
        raise PublishFailed("OPA did not respond to the policy PUT")

    with caplog.at_level("WARNING", logger=module.__name__):
        with pytest.raises(PublishFailed):
            rule_store.replace(write(rule()), scope_kind=ORGANISATION, before_commit=before_commit)
    assert seen == [(module.__name__, "the policy's publish failed", "PublishFailed")]
    lines = [(r.levelname, r.msg) for r in caplog.records if r.name == module.__name__]
    assert lines == [
        (
            "WARNING",
            "written rules: %s (%s) after the policy may have reached OPA; publishing the stored policy again",
        ),
        (
            "ERROR",
            "written rules: publishing the stored policy again failed (%s); "
            "OPA may serve a policy that is not stored until it is published again",
        ),
    ]


# --- each row checked once per content, stored() one scope (review round 9, finding 5) -----


@pytest.mark.postgres
def test_the_postgres_store_checks_each_row_once_per_content_and_stored_one_scope(postgres_pool, monkeypatch):
    """read_stored validated and compiled every row on every read, and stored() compiled every
    scope to return one. A row unchanged is not checked again, stored() checks only its own
    scope, and every answer is what a store with no cache answers."""
    from sentry.store.postgres import PostgresRuleStore
    from sentry.store.postgres import rules as rules_module

    writer = PostgresRuleStore(postgres_pool)
    writer.replace(write(rule()), scope_kind=ORGANISATION)
    for name in ("a-bot", "b-bot"):
        writer.replace(write(rule(), scope=agent_scope(name)), scope_kind=AGENT, agent_name=name)

    checked: list[tuple[str, str]] = []
    real = rules_module.check_stored

    def spy(kind, agent, *rest, **kwargs):
        checked.append((kind, agent))
        return real(kind, agent, *rest, **kwargs)

    monkeypatch.setattr(rules_module, "check_stored", spy)

    one = PostgresRuleStore(postgres_pool)
    assert one.stored(AGENT, "b-bot").agent_name == "b-bot"
    assert checked == [(AGENT, "b-bot")]
    assert one.stored(ORGANISATION) is not None and one.stored(AGENT, "nobody") is None
    assert checked == [(AGENT, "b-bot"), (ORGANISATION, "")]

    store = PostgresRuleStore(postgres_pool)
    first = store.composed()
    assert sorted(checked[2:]) == [(AGENT, "a-bot"), (AGENT, "b-bot"), (ORGANISATION, "")]
    del checked[:]
    again = store.composed()
    assert checked == [] and again.rego == first.rego and again.policy == first.policy
    assert store.stored(AGENT, "a-bot") == first.stored(AGENT, "a-bot") and checked == []

    # A write handed out is a copy: changing it changes nothing kept.
    store.stored(AGENT, "a-bot").rules[0]["source_text"] = "changed by a caller"
    assert store.stored(AGENT, "a-bot") == first.stored(AGENT, "a-bot")

    # One row changed: that row alone is checked again, and the answer is a fresh store's.
    store.replace(
        write(rule(text="Phone numbers stay inside."), scope=agent_scope("a-bot")), scope_kind=AGENT, agent_name="a-bot"
    )
    del checked[:]
    changed = store.composed()
    assert checked == [(AGENT, "a-bot")]
    monkeypatch.setattr(rules_module, "check_stored", real)
    fresh = PostgresRuleStore(postgres_pool).composed()
    assert changed.rego == fresh.rego and changed.policy == fresh.policy
    assert changed.stored(AGENT, "a-bot").rules[0]["source_text"] == "Phone numbers stay inside."


# --- a row is compiled in the store's own envelope (review round 9, finding 6) --------------


def _envelope_of_its_own(tmp_path, **changes):
    source = catalog.load_rules_source()
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({**source, **changes}))
    return path


def test_read_stored_compiles_a_row_in_the_envelope_it_is_given(tmp_path):
    """compiles_alone wrapped every row in the shipped catalogue's envelope, whatever the
    store's rules_source. A row is compiled in the one given: here one no rule compiles in."""
    from sentry.data_rules.written import compiles_alone, read_stored

    broken = _envelope_of_its_own(tmp_path, rule_combining_mode="bogus")
    args = (ORGANISATION, "", {"name": "p", "version": "1"}, "x", [rule()], [])
    assert read_stored(*args) is not None
    assert read_stored(*args, source=broken) is None
    with pytest.raises(WriteRefused, match="rule_combining_mode"):
        compiles_alone(read_stored(*args), source=broken)


@pytest.mark.postgres
def test_the_postgres_store_checks_a_row_in_its_own_rules_source(postgres_pool, tmp_path, monkeypatch):
    from sentry.data_rules import written
    from sentry.store.postgres import PostgresRuleStore

    own = _envelope_of_its_own(tmp_path, policy_id="a-catalogue-of-its-own")
    PostgresRuleStore(postgres_pool, rules_source=own).replace(write(rule()), scope_kind=ORGANISATION)

    envelopes: list[str] = []
    real = written.compile_composed

    def spy(policy):
        envelopes.append(policy["policy_id"])
        return real(policy)

    monkeypatch.setattr(written, "compile_composed", spy)
    store = PostgresRuleStore(postgres_pool, rules_source=own)
    assert store.stored(ORGANISATION) is not None
    composed = store.composed()
    assert composed.policy["policy_id"] == "a-catalogue-of-its-own"
    # The row's own compile (stored, then composed reads it from the cache) and compose's.
    assert envelopes == ["a-catalogue-of-its-own", "a-catalogue-of-its-own"]


# --- a refusal is never kept, the key holds the envelope (review round 10, finding 1) -------


def test_read_stored_raises_when_its_catalogue_cannot_be_read(tmp_path):
    """read_stored took a catalogue it could not read (CatalogUnavailable: transient) as the
    row's refusal, and the store kept that refusal: the row's rules were dropped for every
    later read. A catalogue that cannot be read is raised, never a refusal."""
    from sentry.data_rules.written import read_stored

    with pytest.raises(catalog.CatalogUnavailable):
        read_stored(ORGANISATION, "", {"name": "p", "version": "1"}, "x", [rule()], [], source=tmp_path / "gone.json")


@pytest.mark.postgres
def test_a_catalogue_missing_for_a_while_drops_no_rules(postgres_pool, tmp_path):
    from sentry.store.postgres import PostgresRuleStore

    own = _envelope_of_its_own(tmp_path, policy_id="own")
    store = PostgresRuleStore(postgres_pool, rules_source=own)
    store.replace(write(rule()), scope_kind=ORGANISATION)
    text = own.read_text()

    fresh = PostgresRuleStore(postgres_pool, rules_source=own)
    own.unlink()
    catalog.reload()
    with pytest.raises(catalog.CatalogUnavailable):
        fresh.composed()
    with pytest.raises(catalog.CatalogUnavailable):
        fresh.stored(ORGANISATION)

    own.write_text(text)
    catalog.reload()
    composed = fresh.composed()
    assert composed.organisation is not None and [r["rule_id"] for r in composed.organisation.rules] == ["R1"]
    assert fresh.stored(ORGANISATION) is not None


@pytest.mark.postgres
def test_a_row_is_checked_again_when_the_envelope_changes(postgres_pool, tmp_path, monkeypatch):
    from sentry.store.postgres import PostgresRuleStore
    from sentry.store.postgres import rules as rules_module

    own = _envelope_of_its_own(tmp_path, policy_id="first")
    store = PostgresRuleStore(postgres_pool, rules_source=own)
    store.replace(write(rule()), scope_kind=ORGANISATION)

    checked: list[str] = []
    real = rules_module.check_stored

    def spy(*args, **kwargs):
        checked.append(kwargs["catalogue"]["policy_id"])
        return real(*args, **kwargs)

    monkeypatch.setattr(rules_module, "check_stored", spy)
    store.composed()
    store.composed()
    assert checked == ["first"]  # unchanged row, unchanged envelope: checked once

    own.write_text(json.dumps({**json.loads(own.read_text()), "policy_id": "second, and longer"}))
    catalog.reload()
    assert store.composed().policy["policy_id"] == "second, and longer"
    assert checked == ["first", "second, and longer"]

    # In an envelope no rule compiles in, the row is refused, and the refusal is not kept.
    own.write_text(json.dumps({**json.loads(own.read_text()), "rule_combining_mode": "bogus"}))
    catalog.reload()
    assert store.stored(ORGANISATION) is None
    assert store.stored(ORGANISATION) is None
    assert checked[2:] == ["second, and longer", "second, and longer"]


# --- a stored write keeps its valid rules (review round 10, finding 2) ----------------------

_DESTINATION_ONLY = {k: v for k, v in rule("OLD-DEST").items() if k != "data_items"}


@pytest.mark.postgres
def test_the_postgres_store_keeps_a_mixed_rows_valid_rules(postgres_pool, monkeypatch):
    from sentry.store.postgres import PostgresRuleStore
    from sentry.store.postgres import rules as rules_module

    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    _insert_row(postgres_pool, ORGANISATION, "", [rule("R1"), allow, _DESTINATION_ONLY])
    store = PostgresRuleStore(postgres_pool)

    checked: list[str] = []
    real = rules_module.check_stored

    def spy(kind, *rest, **kwargs):
        checked.append(kind)
        return real(kind, *rest, **kwargs)

    monkeypatch.setattr(rules_module, "check_stored", spy)
    composed = store.composed()
    assert [r["rule_id"] for r in composed.organisation.rules] == ["R1", "OLD-DEST"]
    assert "org/R1" in composed.rego and "org/OLD-DEST" in composed.rego and "OLD-ALLOW" not in composed.rego
    assert [r["rule_id"] for r in store.stored(ORGANISATION).rules] == ["R1", "OLD-DEST"]
    assert checked == [ORGANISATION]  # a rule skipped, settled: the read is kept (round 11)


@pytest.mark.opa
def test_an_old_destination_only_rule_is_enforced(opa):
    from sentry.data_rules.written import compose_policy, read_stored
    from tests.store._writes import flow

    stored = read_stored(ORGANISATION, "", {"name": "Old policy", "version": "v0"}, "old", [_DESTINATION_ONLY], [])
    assert opa.put_policy(compose_policy(stored, []).rego).status_code == 200
    decision = opa.decide(flow(entity="PHONE_NUMBER"))
    assert decision.enforcement_type == "block" and decision.triggered_rules == ["org/OLD-DEST"]


# --- a kept write is not copied on each read (review round 10, finding 6) -------------------


@pytest.mark.postgres
def test_the_postgres_store_copies_a_kept_write_only_in_stored(postgres_pool, monkeypatch):
    """_check deep-copied the kept write on every hit, and compose copied each rule again.
    _load returns the write kept; only stored() copies; each row is hashed once per read."""
    from sentry.store.postgres import PostgresRuleStore
    from sentry.store.postgres import rules as rules_module

    store = PostgresRuleStore(postgres_pool)
    store.replace(write(rule()), scope_kind=ORGANISATION)
    store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    first = store.composed()

    copies: list[object] = []
    hashed: list[object] = []
    real_hash = rules_module._row_hash

    def counted_copy(value, *args):
        copies.append(value)
        return rules_module_copy.deepcopy(value, *args)

    def counted_hash(row):
        hashed.append(row[0])
        return real_hash(row)

    rules_module_copy = rules_module.copy
    # The store module's own copies only (compose's, in written, are not counted).
    monkeypatch.setattr(rules_module, "copy", types.SimpleNamespace(deepcopy=counted_copy))
    monkeypatch.setattr(rules_module, "_row_hash", counted_hash)
    again = store.composed()
    assert again.organisation is first.organisation and again.agents[0] is first.agents[0]
    assert copies == [] and hashed == [ORGANISATION, AGENT]

    handed = store.stored(AGENT, "bot")
    assert len(copies) == 1 and handed == first.agents[0] and handed is not first.agents[0]
    handed.rules[0]["source_text"] = "changed by a caller"
    assert store.composed().agents[0].rules[0]["source_text"] == rule()["source_text"]


# --- an organisation write with no valid rule fails closed (review round 10, correction) ---


@pytest.mark.postgres
def test_an_organisation_row_whose_every_rule_fails_leaves_the_shipped_catalogue(postgres_pool):
    """Round 10, finding 2 made such a row a write with no rules: the shipped catalogue stopped
    applying too, less strict than before. It counts as absent, as before the organisation
    wrote; an agent row whose every rule fails gives that agent no rules of its own."""
    from sentry.store.postgres import PostgresRuleStore

    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    _insert_row(postgres_pool, ORGANISATION, "", [allow])
    _insert_row(postgres_pool, AGENT, "old-bot", [allow])
    composed = PostgresRuleStore(postgres_pool).composed()
    assert composed.organisation is None
    assert composed.policy["rules"] == catalog.load_rules_source()["rules"]
    assert [(a.agent_name, a.rules) for a in composed.agents] == [("old-bot", [])]


# --- review round 11, finding 1: what Postgres cannot store is refused by the check ---------


def _with(field: str, value: str) -> dict:
    body = write(rule(), unclear=[{"text": "Be careful.", "reason": "no outcome"}])
    if field == "source_text":
        body["rules"][0]["source_text"] = value
    elif field == "rule_name":
        body["rules"][0]["rule_name"] = value
    elif field == "writer":
        body["writer"] = value
    elif field in ("name", "version"):
        body["policy"][field] = value
    else:
        body["unclear"][0][field] = value
    return body


@pytest.mark.parametrize("field", ["source_text", "rule_name", "writer", "name", "version", "text", "reason"])
@pytest.mark.parametrize("bad", ["a\x00b", "a\ud800b", "\udfff"], ids=["nul", "high-surrogate", "low-surrogate"])
def test_a_character_the_store_cannot_keep_is_refused_by_the_check(rule_store, field, bad):
    rule_store.replace(write(rule()), scope_kind=ORGANISATION)
    before = rule_store.composed().policy
    with pytest.raises(WriteRefused) as refused:
        rule_store.replace(_with(field, bad), scope_kind=ORGANISATION)
    assert "a character the store cannot keep" in str(refused.value)
    assert rule_store.composed().policy == before


def test_a_character_the_store_cannot_keep_in_a_key_is_refused(rule_store):
    body = write(rule(rule_decision={"enforcement_type": "block", "a\x00": 1}))
    with pytest.raises(WriteRefused) as refused:
        rule_store.replace(body, scope_kind=ORGANISATION)
    assert "a character the store cannot keep" in str(refused.value)
    assert "\x00" not in str(refused.value)  # the reason names the key with "?" in its place
    assert rule_store.stored(ORGANISATION) is None


# --- review round 11, finding 6: a partly valid row is kept, its skip logged once ----------


def _skip_logs(caplog) -> list[str]:
    messages = [r.getMessage() for r in caplog.records if r.name == "sentry.data_rules.written"]
    return [m for m in messages if "skipped" in m]


@pytest.mark.postgres
def test_a_partly_valid_row_is_checked_and_logged_once_per_row_and_envelope(postgres_pool, tmp_path, caplog):
    """A row with a rule skipped was checked, and its skip logged at error, on every read
    (every few seconds, on every replica). Its read is kept by the row's and the envelope's
    hash: checked and logged once; again only when the row or the envelope changes."""
    from sentry.store.postgres import PostgresRuleStore

    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    _insert_row(postgres_pool, ORGANISATION, "", [rule("R1"), allow])
    source = _envelope_of_its_own(tmp_path)
    store = PostgresRuleStore(postgres_pool, rules_source=source)
    with caplog.at_level("ERROR", logger="sentry.data_rules.written"):
        for _ in range(3):
            assert [r["rule_id"] for r in store.composed().organisation.rules] == ["R1"]
            assert [r["rule_id"] for r in store.stored(ORGANISATION).rules] == ["R1"]
    (logged,) = _skip_logs(caplog)
    assert "'OLD-ALLOW'" in logged and "'R1'" in logged

    caplog.clear()  # a changed envelope: checked, and logged, once more
    source.write_text(json.dumps({**json.loads(source.read_text()), "version": "9.9.9"}))
    with caplog.at_level("ERROR", logger="sentry.data_rules.written"):
        store.composed()
        store.composed()
    assert len(_skip_logs(caplog)) == 1


@pytest.mark.postgres
def test_a_skip_that_may_be_transient_is_never_kept(postgres_pool, monkeypatch):
    """Fail closed: a rule skipped for an error that may be transient (here a MemoryError)
    is checked again on the next read, never left out of enforcement until the row changes."""
    from sentry.data_rules import written
    from sentry.store.postgres import PostgresRuleStore

    _insert_row(postgres_pool, ORGANISATION, "", [rule("R1"), rule("R2", data_items=[{"list_of_entities": ["SSN"]}])])
    store = PostgresRuleStore(postgres_pool)
    real = written._compile_alone
    failing = {"on": True}

    def flaky(write, catalogue):
        if failing["on"] and any(r["rule_id"] == "R2" for r in write.rules):
            raise MemoryError
        return real(write, catalogue)

    monkeypatch.setattr(written, "_compile_alone", flaky)
    assert [r["rule_id"] for r in store.composed().organisation.rules] == ["R1"]
    failing["on"] = False
    assert [r["rule_id"] for r in store.composed().organisation.rules] == ["R1", "R2"]


def test_check_stored_says_whether_its_skips_are_settled(monkeypatch):
    from sentry.data_rules import written

    args = (ORGANISATION, "", {"name": "p", "version": "1"}, "x")
    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    read = written.check_stored(*args, [rule("R1"), allow], [])
    assert read.skipped == ("OLD-ALLOW",) and read.settled and read.keepable and not read.complete
    whole = written.check_stored(*args, [rule("R1")], [])
    assert whole.complete and whole.keepable
    refused = written.check_stored(*args, [allow], [])
    assert refused.write is None and not refused.keepable  # a refusal of the whole row: never kept

    real = written._compile_alone

    def flaky(write, catalogue):
        if any(r["rule_id"] == "R2" for r in write.rules):
            raise OSError("a transient failure")
        return real(write, catalogue)

    monkeypatch.setattr(written, "_compile_alone", flaky)
    transient = written.check_stored(*args, [rule("R1"), rule("R2")], [])
    assert transient.skipped == ("R2",) and not transient.settled and not transient.keepable


# --- review round 11, finding 7: the memory store copies only what stored() hands out ------


def test_the_memory_store_copies_only_the_write_stored_returns(monkeypatch):
    """_load deep-copied every write on every read, composed() included, and replace()
    copied what it had just copied again. composed() hands out the writes kept (to read,
    never to change); stored() a copy; replace() copies nothing it already owns."""
    from sentry.store import memory

    store = MemoryRuleStore()
    body = write(rule(), unclear=[{"text": "Be careful.", "reason": "no outcome"}])
    store.replace(body, scope_kind=ORGANISATION)
    store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")

    copies: list[object] = []
    real_copy = memory.copy

    def counted(value, *args):
        copies.append(value)
        return real_copy.deepcopy(value, *args)

    monkeypatch.setattr(memory, "copy", types.SimpleNamespace(deepcopy=counted))
    first, again = store.composed(), store.composed()
    assert copies == [] and again.organisation is first.organisation and again.agents[0] is first.agents[0]

    store.replace(write(rule("R2"), scope=agent_scope("bot2")), scope_kind=AGENT, agent_name="bot2")
    assert copies == []

    handed = store.stored(AGENT, "bot")
    assert len(copies) == 1 and handed == first.agents[0] and handed is not first.agents[0]
    handed.rules[0]["source_text"] = "changed by a caller"
    assert store.composed().agents[0].rules[0]["source_text"] == rule()["source_text"]

    # What the caller wrote stays the caller's: changing the body changes nothing kept.
    body["unclear"][0]["text"] = "changed after the write"
    body["policy"]["version"] = "changed"
    body["rules"][0]["source_text"] = "changed after the write"
    kept = store.composed().organisation
    assert kept.unclear == [{"text": "Be careful.", "reason": "no outcome"}] and kept.policy["version"] == "v1"
    assert kept.rules[0]["source_text"] == rule()["source_text"]


# --- stored() checks the scope first, as replace() does (review round 12, finding 3) ---------


@pytest.mark.parametrize(
    ("scope_kind", "agent_name"),
    [("Agent", "bot"), ("agents", "bot"), ("", "bot"), (None, "bot"), (AGENT, ""), (AGENT, 5), (ORGANISATION, "bot")],
)
def test_stored_refuses_a_scope_check_scope_refuses(rule_store, scope_kind, agent_name):
    """stored() read any kind but the organisation's as an agent's: stored("Agent", "bot")
    answered bot's write, a scope replace() refuses. The scope is check_scope's first, on
    both stores and on the composed policy."""
    composed = rule_store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    with pytest.raises(WriteRefused):
        rule_store.stored(scope_kind, agent_name)
    with pytest.raises(WriteRefused):
        composed.stored(scope_kind, agent_name)
    assert rule_store.stored(AGENT, "bot").agent_name == "bot"


# --- the source_text cap holds new writes only (review of fix/dg-419-review) ---------------

_LONG = "Email addresses must never be posted to GitHub" + ", nor anywhere else" * 130 + "."


def test_a_stored_rule_over_the_cap_is_read_whole_while_a_new_one_is_refused():
    """A rule accepted before the 2000-character cap is read and kept: neither skipped (an
    agent's block silently gone) nor its organisation's write dropped for the shipped catalogue.
    A new write of the same is refused."""
    from sentry.data_rules import written

    assert len(_LONG) == 2517
    org = written.check_stored(
        ORGANISATION, "", {"name": "Old policy", "version": "v0"}, "old", [rule("OLD", _LONG)], []
    )
    bot = written.check_stored(
        AGENT, "old-bot", {"name": "Old policy", "version": "v0"}, "old", [rule("OLD", _LONG)], []
    )
    assert org.complete and bot.complete
    composed = written.compose_policy(org.write, [bot.write])
    assert [r["rule_id"] for r in composed.policy["rules"]] == ["org/OLD", "agent/old-bot/OLD"]
    assert composed.sentences(["org/OLD", "agent/old-bot/OLD"]) == [_LONG]
    with pytest.raises(WriteRefused, match="source_text is 2517 characters"):
        written.check_write(write(rule("NEW", _LONG)), scope_kind=ORGANISATION)
    with pytest.raises(WriteRefused, match="source_text is 2517 characters"):
        written.check_write(write(rule("NEW", _LONG), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")


@pytest.mark.postgres
def test_a_stored_row_over_the_cap_is_still_read_by_the_postgres_store(postgres_pool, caplog):
    from sentry.store.postgres import PostgresRuleStore

    _insert_row(postgres_pool, ORGANISATION, "", [rule("OLD", _LONG)])
    _insert_row(postgres_pool, AGENT, "old-bot", [rule("OLD", _LONG)])
    store = PostgresRuleStore(postgres_pool)
    with caplog.at_level("ERROR", logger="sentry.data_rules.written"):
        composed = store.composed()
    assert not [r for r in caplog.records if r.name == "sentry.data_rules.written"]
    assert [r["rule_id"] for r in composed.policy["rules"]] == ["org/OLD", "agent/old-bot/OLD"]
    assert store.stored(AGENT, "old-bot").rules[0]["source_text"] == _LONG
    with pytest.raises(WriteRefused, match="source_text is 2517 characters"):
        store.replace(write(rule("NEW", _LONG), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    # Another scope's write still composes with the long stored rules, and keeps them.
    kept = store.replace(write(rule(), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot")
    assert "agent/old-bot/OLD" in [r["rule_id"] for r in kept.policy["rules"]]
    assert "org/OLD" in [r["rule_id"] for r in kept.policy["rules"]]


@pytest.mark.opa
def test_stored_rules_over_the_cap_are_enforced(opa):
    from sentry.data_rules import written
    from tests.store._writes import flow

    mask = rule("OLD", _LONG, rule_decision={"enforcement_type": "mask", "explanation": "m", "confidence": 1.0})
    org = written.read_stored(ORGANISATION, "", {"name": "Old policy", "version": "v0"}, "old", [mask], [])
    bot = written.read_stored(
        AGENT, "old-bot", {"name": "Old policy", "version": "v0"}, "old", [rule("OLD", _LONG)], []
    )
    assert opa.put_policy(written.compose_policy(org, [bot]).rego).status_code == 200
    decision = opa.decide(flow())
    assert decision.enforcement_type == "mask" and decision.triggered_rules == ["org/OLD"]
    decision = opa.decide(flow(agent="old-bot"))
    assert decision.enforcement_type == "block"
    assert sorted(decision.triggered_rules) == ["agent/old-bot/OLD", "org/OLD"]


def test_a_mixed_stored_row_keeps_its_long_valid_rule_and_skips_only_the_invalid_one(caplog):
    """The per-rule fallback re-checks each rule as stored too: a row with a 2517-character valid
    rule and an invalid one keeps the long rule and skips the other."""
    from sentry.data_rules import written

    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    policy = {"name": "Old policy", "version": "v0"}
    with caplog.at_level("ERROR", logger="sentry.data_rules.written"):
        for kind, agent in ((ORGANISATION, ""), (AGENT, "old-bot")):
            read = written.check_stored(kind, agent, policy, "old", [rule("OLD", _LONG), allow], [])
            assert [r["rule_id"] for r in read.write.rules] == ["OLD"], kind
            assert read.write.rules[0]["source_text"] == _LONG
            assert read.skipped == ("OLD-ALLOW",) and read.settled
    assert all("OLD-ALLOW" in r.getMessage() for r in caplog.records if r.name == "sentry.data_rules.written")


@pytest.mark.postgres
def test_the_postgres_store_keeps_a_mixed_rows_long_valid_rule(postgres_pool):
    from sentry.store.postgres import PostgresRuleStore

    allow = rule("OLD-ALLOW", rule_decision={"enforcement_type": "allow"})
    _insert_row(postgres_pool, ORGANISATION, "", [rule("OLD", _LONG), allow])
    _insert_row(postgres_pool, AGENT, "old-bot", [allow, rule("OLD", _LONG)])
    composed = PostgresRuleStore(postgres_pool).composed()
    assert [r["rule_id"] for r in composed.policy["rules"]] == ["org/OLD", "agent/old-bot/OLD"]


def test_a_refused_write_names_its_compile_stage_reasons_too_and_keeps_nothing(rule_store, tmp_path):
    """dg overnight r3, 2: a rule whose key clashes with an operator's rule beside another rule's shape error is
    refused with both reasons in one refusal; nothing is kept, and ``refusals`` names the same without writing."""
    source = catalog.load_rules_source()
    clash = {**source["rules"][0], "rule_id": "agent/bot/R1"}
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({**source, "rules": [*source["rules"], clash]}))
    if isinstance(rule_store, MemoryRuleStore):
        store = MemoryRuleStore(rules_source=path)
    else:
        from sentry.store.postgres import PostgresRuleStore

        store = PostgresRuleStore(rule_store._pool, rules_source=path)
    body = write(rule("R1"), rule("R2", unknown_field=1), scope=agent_scope("bot"))
    with pytest.raises(WriteRefused) as refused:
        store.replace(body, scope_kind=AGENT, agent_name="bot")
    errors = refused.value.errors
    assert any(e.startswith("rules[1]") for e in errors), errors
    assert any("'agent/bot/R1' names a written rule and an operator's rule" in e for e in errors), errors
    assert store.stored(AGENT, "bot") is None
    assert store.refusals(body, scope_kind=AGENT, agent_name="bot") == errors
    assert store.refusals(write(rule("R3"), scope=agent_scope("bot")), scope_kind=AGENT, agent_name="bot") == []


def test_a_non_string_rule_id_is_the_documented_refusal_in_the_compile_stage_too(rule_store):
    """dg#433 review 3: an array-valued rule_id is refused by the write check (WriteRefused, the API's 422); the
    compile stage's enrichment uses only the rules whose id is a string, so it never raises TypeError (unhashable)."""
    body = write(rule("R1"), rule("R2"), scope=agent_scope("bot"))
    body["rules"][1]["rule_id"] = ["R2", "R3"]
    with pytest.raises(WriteRefused) as refused:
        rule_store.replace(body, scope_kind=AGENT, agent_name="bot")
    assert any(e.startswith("rules[1]") for e in refused.value.errors), refused.value.errors
    assert rule_store.refusals(body, scope_kind=AGENT, agent_name="bot") == refused.value.errors
    assert rule_store.stored(AGENT, "bot") is None


def test_with_the_scope_unknown_only_scope_independent_compile_checks_run(rule_store, tmp_path):
    """dg#433 review 3: a write checked under a stand-in agent (its own not known) gets no collision of a key made
    from the stand-in with an operator's rule, and the stored writes are not read; a compile reason that does not
    depend on the scope is still named. With the scope known the collision is named, as before."""
    source = catalog.load_rules_source()
    clash = {**source["rules"][0], "rule_id": "agent/no-agent:checked/R1"}
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({**source, "rules": [*source["rules"], clash]}))
    if isinstance(rule_store, MemoryRuleStore):
        store = MemoryRuleStore(rules_source=path)
    else:
        from sentry.store.postgres import PostgresRuleStore

        store = PostgresRuleStore(rule_store._pool, rules_source=path)
    body = write(rule("R1"), rule("R2", unknown_field=1), scope=agent_scope("no-agent:checked"))
    known = store.refusals(body, scope_kind=AGENT, agent_name="no-agent:checked")
    assert any("names a written rule and an operator's rule" in e for e in known), known
    unknown = store.refusals(body, scope_kind=AGENT, agent_name="no-agent:checked", scope_known=False)
    assert unknown == [e for e in known if "names a written rule" not in e]
    assert any(e.startswith("rules[1]") for e in unknown), unknown
