"""Rules written from a policy's text: the check and compose half (dg issue #394), no Postgres.

dg tests these through its write endpoints (``tests/risk/rules/test_written_rules_api.py``,
which needs Postgres and OPA; storing and publishing stay in dg until the stores and
``decide()`` move). Here the same cases run on :func:`written.check_write`,
:func:`written.compose` and :func:`written.compile_composed` directly: a write dg
refuses with 422 is a :class:`written.WriteRefused` here, with the same reason.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from sentry.data_rules import catalog, written


def _rule(rule_id="R1", text="Email addresses must never be posted to GitHub.", **fields):
    rule = {
        "rule_id": rule_id,
        "source_text": text,
        "data_items": [{"list_of_entities": ["EMAIL"]}],
        "data_destinations": [{"data_destination_types": ["github"]}],
        "rule_decision": {"enforcement_type": "block", "explanation": text, "confidence": 1.0},
    }
    rule.update(fields)
    return rule


def _write(*rules, scope=None, unclear=(), version="v1"):
    return {
        "policy": {"name": "Security policy", "version": version},
        "scope": scope or {"kind": "organisation"},
        "writer": "sentry",
        "rules": list(rules),
        "unclear": list(unclear),
    }


def _agent_scope(name):
    return {"kind": "agent", "processing_agents": [name]}


def _check_and_compile(body: Any, **scope: str) -> str:
    """What dg's write does before it stores and publishes: check, compose, compile."""
    new = written.check_write(body, **scope)
    org, agents = (new, []) if new.scope_kind == written.ORGANISATION else (None, [new])
    return written.compile_composed(written.compose(org, agents))


def test_compose_keys_rules_and_sets_the_sentence_as_explanation():
    org = written.check_write(
        _write(_rule(rule_decision={"enforcement_type": "mask", "explanation": "other", "confidence": 1})),
        scope_kind="organisation",
    )
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    policy = written.compose(org, [agent])
    assert [r["rule_id"] for r in policy["rules"]] == ["org/R1", "agent/bot/R1"]
    assert policy["rules"][0]["rule_decision"]["explanation"] == "Email addresses must never be posted to GitHub."
    assert policy["rules"][1]["processing_agents"] == [{"agent_name": "bot"}]
    shipped = written.compose(None, [])
    assert shipped["rules"] == copy.deepcopy(catalog.load_rules_source())["rules"]


def test_compose_defaults_a_written_rules_metadata_and_names_the_policy_version():
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    policy = written.compose(org, [])
    (rule,) = policy["rules"]
    assert rule["rule_name"] == "org/R1"
    assert rule["rule_categories"] == []
    assert rule["rule_sources"] == [{"document_name": "Security policy", "version": "v1"}]
    assert rule["rule_decision"]["risk_level"] == "high"
    assert rule["rule_decision"]["allowed_actions"] == []
    assert policy["version"] == "Security policy@v1"
    # A mask too: the template's level (review round 7, finding 1; it was medium).
    masked = written.check_write(
        _write(_rule(rule_decision={"enforcement_type": "mask", "explanation": "x", "confidence": 1})),
        scope_kind="organisation",
    )
    assert written.compose(masked, [])["rules"][0]["rule_decision"]["risk_level"] == "high"


def test_the_composed_version_names_the_organisation_and_changes_with_an_agents_write():
    """Review round 7, finding 7: policy_version was never emitted, and the policy's version
    named the organisation's write alone, so an agent's write left it as it was."""
    org = written.check_write(_write(_rule()), scope_kind="organisation")

    def bot(version, name="bot"):
        body = _write(_rule(), scope=_agent_scope(name), version=version)
        return written.check_write(body, scope_kind="agent", agent_name=name)

    alone = written.compose(org, [])["version"]
    assert alone == "Security policy@v1"
    with_bot = written.compose(org, [bot("v1")])["version"]
    assert with_bot.startswith("Security policy@v1+agents:") and len(with_bot) == len(alone) + len("+agents:") + 16
    assert written.compose(org, [bot("v2")])["version"] not in (alone, with_bot), "an agent's write changes it"
    assert written.compose(org, [bot("v1")])["version"] == with_bot, "the same writes, the same version"
    two = [bot("v1"), bot("v1", "a-bot")]
    assert written.compose(org, two)["version"] == written.compose(org, two[::-1])["version"]
    assert written.compose(org, two)["version"] != with_bot
    shipped = written.compose(None, [bot("v1")])["version"]
    assert shipped.startswith(catalog.load_rules_source()["version"] + "+agents:")
    assert written.compose(None, [])["version"] == catalog.load_rules_source()["version"]


def test_every_decision_of_the_compiled_policy_states_its_version():
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    composed = written.compose_policy(org, [agent])
    version = composed.policy["version"]
    stated = f'"policy_version": {json.dumps(version)}'
    default_line = next(line for line in composed.rego.splitlines() if line.startswith("default policy_decision"))
    assert stated in default_line
    assert composed.rego.count(stated) == 2  # the fallback and the combined decision


def test_compose_orders_agents_by_name_after_the_organisations_rules():
    a = written.check_write(_write(_rule(), scope=_agent_scope("b-bot")), scope_kind="agent", agent_name="b-bot")
    b = written.check_write(_write(_rule(), scope=_agent_scope("a-bot")), scope_kind="agent", agent_name="a-bot")
    ids = [r["rule_id"] for r in written.compose(None, [a, b])["rules"]]
    assert ids[-2:] == ["agent/a-bot/R1", "agent/b-bot/R1"]
    assert ids[:-2] == [r["rule_id"] for r in catalog.load_rules_source()["rules"]]


def test_compose_takes_the_catalogue_from_a_source(tmp_path):
    source = tmp_path / "catalog.json"
    policy = catalog.load_rules_source()
    source.write_text(json.dumps({**policy, "rules": policy["rules"][:1]}))
    assert [r["rule_id"] for r in written.compose(None, [], source=source)["rules"]] == ["DG-001"]


def test_compose_does_not_change_the_catalogue():
    before = copy.deepcopy(catalog.load_rules_source())
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    written.compose(org, [])["rules"].append({"rule_id": "x"})
    written.compose(None, [])["rules"].append({"rule_id": "x"})
    assert catalog.load_rules_source() == before


def test_a_write_compiles_with_its_keyed_rules():
    rego = _check_and_compile(_write(_rule()), scope_kind="organisation")
    assert 'triggered_rules contains "org/R1"' in rego


def test_the_answer_and_the_stored_form():
    w = written.check_write(
        _write(_rule(), unclear=[{"text": "Be careful.", "reason": "no outcome"}]), scope_kind="organisation"
    )
    assert w.answer() == {
        "policy": {"name": "Security policy", "version": "v1"},
        "scope": {"kind": "organisation"},
        "writer": "sentry",
        "rules": ["org/R1"],
        "unclear": [{"text": "Be careful.", "reason": "no outcome"}],
    }
    assert w.stored_form()["rules"][0]["rule_id"] == "R1"
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    assert agent.scope == _agent_scope("bot") and agent.answer()["rules"] == ["agent/bot/R1"]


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
def test_a_bad_rule_refuses_the_whole_write(bad, reason):
    body = _write(_rule("R9", data_items=[{"list_of_entities": ["SSN"]}]), _rule("R10", **bad), version="v2")
    with pytest.raises(written.WriteRefused) as refused:
        _check_and_compile(body, scope_kind="organisation")
    assert reason in str(refused.value) and refused.value.errors


@pytest.mark.parametrize(
    "body",
    [
        _write(_rule(), scope={"kind": "agent", "processing_agents": ["qa-signoff"]}),
        {**_write(_rule()), "policy": {"name": "p"}},
        {**_write(_rule()), "unclear": [{"text": "x"}]},
        {**_write(_rule()), "extra": 1},
        _write(_rule("R1"), _rule("R1")),
        "not an object",
    ],
)
def test_a_malformed_write_is_refused(body):
    with pytest.raises(written.WriteRefused):
        written.check_write(body, scope_kind="organisation")


def test_an_agent_write_names_its_agent():
    with pytest.raises(written.WriteRefused, match="is not a name"):
        written.check_write(_write(_rule(), scope=_agent_scope("")), scope_kind="agent", agent_name="")
    with pytest.raises(written.WriteRefused, match="as the path says"):
        written.check_write(_write(_rule(), scope=_agent_scope("a")), scope_kind="agent", agent_name="b")
    w = written.check_write(
        _write(_rule(processing_agents=[{"agent_name": "bot"}]), scope=_agent_scope("bot")),
        scope_kind="agent",
        agent_name="bot",
    )
    assert w.keyed_rules()[0]["processing_agents"] == [{"agent_name": "bot"}]


@pytest.mark.parametrize("scope_kind", ["agent", "organisation"])
def test_a_new_rule_never_states_null_agents(scope_kind):
    """dg#433 review, 12: a rule states processing_agents only as its scope's agent, or leaves it out: an explicit
    null is refused in a new write, in either scope, once. An agent's stored rule with it is still read (its agents
    are the scope's)."""
    rule = _rule(processing_agents=None)
    agent = {"agent_name": "bot"} if scope_kind == "agent" else {}
    body = _write(rule, scope=_agent_scope("bot")) if agent else _write(rule)
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(body, scope_kind=scope_kind, **agent)
    assert refused.value.errors == [
        "rules[0]: processing_agents is set by an agent's scope, and names that agent only, not null"
    ], refused.value.errors
    if agent:
        stored = written.check_stored("agent", "bot", {"name": "Old policy", "version": "v0"}, "old-writer", [rule], [])
        assert stored.complete


@pytest.mark.parametrize("name", ["team1:qa-bot", "a:b", "team-a:bot.v2", "team1:qa_bot"])
def test_an_agent_may_be_named_by_its_namespace_and_name(name):
    """``<namespace>:<name>``: a lowercase DNS label, one ':', a name. It keys and scopes
    its rules like a bare name."""
    w = written.check_write(
        _write(_rule(processing_agents=[{"agent_name": name}]), scope=_agent_scope(name)),
        scope_kind="agent",
        agent_name=name,
    )
    assert w.keyed_rules()[0]["rule_id"] == f"agent/{name}/R1"
    assert w.keyed_rules()[0]["processing_agents"] == [{"agent_name": name}]


@pytest.mark.parametrize(
    "name",
    [
        ":bot",
        "team1:",
        "team1::bot",
        "a:b:c",
        "Team1:bot",
        "team_1:bot",
        "-team:bot",
        "team-:bot",
        "team1:-bot",
        "x" * 64 + ":bot",
        "team1: bot",
    ],
)
def test_a_namespaced_agent_name_is_one_dns_label_one_colon_and_a_name(name):
    assert not written.agent_name_ok(name)
    with pytest.raises(written.WriteRefused, match="is not a name"):
        written.check_write(_write(_rule(), scope=_agent_scope(name)), scope_kind="agent", agent_name=name)


def test_a_bare_name_stored_before_namespaces_never_equals_a_namespaced_one():
    """No bare name holds a ':', so an old bare name can never be read as a namespaced
    identity, and both forms stay valid."""
    assert written.agent_name_ok("team.bot") and written.agent_name_ok("team:bot")
    assert "team.bot" != "team:bot" and ":" not in "team.bot"


def test_a_namespaced_agent_name_past_the_cap_is_refused():
    name = "team1:" + "a" * (written.MAX_AGENT_NAME - len("team1:") + 1)
    assert len(name) == written.MAX_AGENT_NAME + 1 and not written.agent_name_ok(name)
    assert written.agent_name_ok(name[:-1])


def test_every_reason_is_reported():
    body = {**_write(_rule("bad id!", source_text="")), "writer": ""}
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(body, scope_kind="organisation")
    assert len(refused.value.errors) == 3


def test_the_longest_key_a_write_allows_is_a_triggered_rule_the_opa_client_takes():
    """agent/<name>/<id> at the caps is at most the OPA client's identifier limit, and it
    comes back through _parse_decision as it was keyed."""
    from sentry.data_rules.opa import _MAX_IDENTIFIER, _parse_decision

    name, rule_id = "a" * written.MAX_AGENT_NAME, "R" * written.MAX_RULE_ID
    w = written.check_write(_write(_rule(rule_id), scope=_agent_scope(name)), scope_kind="agent", agent_name=name)
    (key,) = [r["rule_id"] for r in w.keyed_rules()]
    assert key == f"agent/{name}/{rule_id}" and len(key) == _MAX_IDENTIFIER
    decision = _parse_decision(
        {"result": {"risk_level": "high", "enforcement_type": "block", "triggered_rules": [key]}}
    )
    assert decision.triggered_rules == [key]


def test_an_agent_name_or_a_rule_id_past_its_cap_is_refused():
    with pytest.raises(written.WriteRefused, match="is not a name"):
        # 186 characters: with a 64-character rule id the key would be 257, past the client's 256.
        name = "a" * 186
        written.check_write(_write(_rule(), scope=_agent_scope(name)), scope_kind="agent", agent_name=name)
    with pytest.raises(written.WriteRefused, match="rule_id is 1 to 64"):
        written.check_write(_write(_rule("R" * 65)), scope_kind="organisation")


# --- the scope is the organisation or an agent (review round 4) -----------------------------


@pytest.mark.parametrize("scope_kind", ["bogus", "", "Organisation", "agents", None, 7])
def test_a_scope_kind_that_is_neither_the_organisation_nor_an_agent_is_refused(scope_kind):
    # The body's scope matches what check_write expected for a kind it did not know (an
    # agent's, with no agent): the write was taken, as kind 'bogus'.
    body = _write(_rule(), scope={"kind": "agent", "processing_agents": [""]})
    with pytest.raises(written.WriteRefused, match="scope_kind"):
        written.check_write(body, scope_kind=scope_kind)


def test_the_organisations_write_names_no_agent():
    with pytest.raises(written.WriteRefused, match="names no agent"):
        written.check_write(_write(_rule()), scope_kind="organisation", agent_name="bot")


@pytest.mark.parametrize(
    ("scope_kind", "agent_name"),
    [("organisation", ""), ("agent", "bot")],
)
def test_check_scope_takes_the_organisation_and_an_agent(scope_kind, agent_name):
    written.check_scope(scope_kind, agent_name)


@pytest.mark.parametrize(
    ("scope_kind", "agent_name"),
    [("bogus", ""), ("organisation", "bot"), ("agent", ""), ("agent", None)],
)
def test_check_scope_refuses_what_the_tables_checks_refuse(scope_kind, agent_name):
    with pytest.raises(written.WriteRefused):
        written.check_scope(scope_kind, agent_name)


class _CountedId(str):
    """A rule id that counts its comparisons: one pass over the ids (a Counter) compares
    none of n distinct ones; ids.count(i) for each compares n squared."""

    compared = 0

    def __eq__(self, other):
        _CountedId.compared += 1
        return str.__eq__(self, other)

    __hash__ = str.__hash__


def test_duplicate_rule_ids_are_found_in_one_pass():
    # Review round 5, finding 10.
    n = 200
    _CountedId.compared = 0
    written.check_write(_write(*[_rule(_CountedId(f"R{i}")) for i in range(n)]), scope_kind=written.ORGANISATION)
    assert _CountedId.compared < n
    with pytest.raises(written.WriteRefused, match="rule_id given twice: R1, R2"):
        written.check_write(
            _write(_rule("R2"), _rule("R1"), _rule("R2"), _rule("R1"), _rule("R3")), scope_kind="organisation"
        )


@pytest.mark.parametrize(
    "fields,path",
    [
        ({"data_items": []}, "rules[0].data_items"),
        ({"data_items": [{"list_of_entities": []}]}, "rules[0].data_items[0].list_of_entities"),
        ({"data_items": [{"regulatory_tags": []}]}, "rules[0].data_items[0].regulatory_tags"),
        ({"data_destinations": []}, "rules[0].data_destinations"),
        (
            {"data_destinations": [{"data_destination_types": []}]},
            "rules[0].data_destinations[0].data_destination_types",
        ),
        (
            {"data_destinations": [{"data_destination_categories": []}]},
            "rules[0].data_destinations[0].data_destination_categories",
        ),
        ({"data_lineage": {"transformations": []}}, "rules[0].data_lineage.transformations"),
    ],
)
def test_an_empty_list_in_a_written_rule_is_refused_with_its_path(fields, path):
    # Review round 6, finding 2: an any-of list of no values compiled to
    # count([...]) > 0, which never fires, so a block on it was an allow.
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(_rule(**fields)), scope_kind="organisation")
    assert any(e.startswith(f"{path}: an empty list") for e in refused.value.errors), refused.value.errors


def test_the_empty_lists_a_written_rule_may_carry_are_still_taken():
    # Metadata lists and an exception's lists are no condition: allowed_actions: [] is
    # what the split writes, and an unless of empty lists is no exception.
    rule = _rule(rule_categories=[], rule_sources=[])
    rule["rule_decision"]["allowed_actions"] = []
    kept = copy.deepcopy(rule)
    kept["rule_decision"]["risk_level"] = written.DEFAULT_RISK_LEVEL
    assert written.check_write(_write(rule), scope_kind="organisation").rules == [kept]
    # An unless of empty lists passes the shape check, and the rule schema (minItems) refuses
    # it, now in the write check as the compile always did (dg#419 re-review, P3).
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(_rule(unless={"accessing_user_roles": []})), scope_kind="organisation")
    assert refused.value.errors == ["rules/0/unless/accessing_user_roles: [] should be non-empty"]


def test_the_write_check_and_the_compiler_read_one_statement_of_the_empty_lists(monkeypatch):
    """Review round 7, finding 9: _check_rule re-implemented rego._refuse_empty_lists (the
    fields skipped, the walk). Both read rego.empty_condition_lists, so they cannot drift."""
    from sentry.data_rules import rego

    asked = []

    def empty(rule, where=""):
        asked.append(where)
        return [f"{where}.made_up" if where else "made_up"]

    monkeypatch.setattr(rego, "empty_condition_lists", empty)
    monkeypatch.setattr(written, "empty_condition_lists", empty, raising=False)
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(_rule()), scope_kind="organisation")
    assert "rules[0].made_up: an empty list, which a rule written from text never matches" in refused.value.errors
    with pytest.raises(ValueError, match="empty list at made_up"):
        rego.compile_policy({**catalog.load_rules_source(), "rules": [{**_rule(), "rule_id": "R1"}]}, validate=False)
    assert asked == ["rules[0]", ""]


@pytest.mark.parametrize("stated", ["missing", None, ""], ids=["missing", "null", "empty"])
def test_a_written_rule_that_states_no_risk_level_is_kept_with_the_templates(stated):
    """Review round 7, finding 1: "" was kept, compiled and emitted, and OPA's client refuses a
    decision with an empty risk level, so a block was undecided."""
    decision = {"enforcement_type": "redact", "explanation": "x", "confidence": 1.0}
    if stated != "missing":
        decision["risk_level"] = stated
    checked = written.check_write(_write(_rule(rule_decision=decision)), scope_kind="organisation")
    assert written.DEFAULT_RISK_LEVEL == "high"
    assert checked.rules[0]["rule_decision"]["risk_level"] == "high"
    assert checked.stored_form()["rules"][0]["rule_decision"]["risk_level"] == "high"
    assert written.compose(checked, [])["rules"][0]["rule_decision"]["risk_level"] == "high"


@pytest.mark.parametrize("level", ["severe", "HIGH", " high", 3, ["high"], {"level": "high"}, True])
def test_a_risk_level_outside_the_schemas_is_refused(level):
    decision = {"enforcement_type": "block", "explanation": "x", "confidence": 1.0, "risk_level": level}
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(_rule(rule_decision=decision)), scope_kind="organisation")
    assert any(
        e.startswith("rules[0]: rule_decision.risk_level is one of critical, high") for e in refused.value.errors
    )


def test_every_level_of_the_schema_is_taken():
    from sentry import vocabulary

    levels = [v for v in vocabulary.schema()["$defs"]["riskLevelValues"]["enum"] if v]
    for level in levels:
        decision = {"enforcement_type": "block", "explanation": "x", "confidence": 1.0, "risk_level": level}
        checked = written.check_write(_write(_rule(rule_decision=decision)), scope_kind="organisation")
        assert checked.rules[0]["rule_decision"]["risk_level"] == level


def _old_compose(org, agents, source=None):
    # compose() before review round 6, finding 10: the whole catalogue deep-copied.
    policy = copy.deepcopy(catalog.load_rules_source(source))
    rules = org.keyed_rules() if org is not None else policy["rules"]
    for agent in sorted(agents, key=lambda w: w.agent_name):
        rules = [*rules, *agent.keyed_rules()]
    policy["rules"] = rules
    if org is not None:
        policy["version"] = f"{org.policy['name']}@{org.policy['version']}"
    # Review round 7, finding 7: the agents' versions too.
    policy["version"] = written.composed_version(policy["version"], agents)
    return policy


def _writes():
    org = written.check_write(_write(_rule(), _rule("R2", text="Never post an SSN.")), scope_kind="organisation")
    bot = written.check_write(
        _write(_rule("R1", text="The bot never posts email."), scope=_agent_scope("bot")),
        scope_kind="agent",
        agent_name="bot",
    )
    return org, bot


def test_compose_copies_the_envelope_only_and_composes_the_same_policy(monkeypatch):
    """Review round 6, finding 10: compose deep-copied the whole shipped catalogue, its
    rules too, even when the organisation's write replaces them."""
    org, bot = _writes()
    for scopes in ((org, [bot]), (None, [bot]), (org, []), (None, [])):
        composed = written.compose(*scopes)
        assert composed == _old_compose(*scopes)
        assert list(composed) == list(_old_compose(*scopes))  # the keys in the same order
    copied = []
    real = copy.deepcopy
    monkeypatch.setattr(written.copy, "deepcopy", lambda value, *a: copied.append(value) or real(value, *a))
    shipped = catalog.load_rules_source()["rules"]
    written.compose(org, [bot])
    assert not any(value is shipped or any(value is r for r in shipped) for value in copied)
    copied.clear()
    assert written.compose(None, [])["rules"] == shipped
    assert any(value is shipped for value in copied)  # the catalogue's rules, when they are enforced


def test_the_sentences_are_read_without_copying_a_rule(monkeypatch):
    org, bot = _writes()
    policy = written.compose_policy(org, [bot])

    def no_copy(self):
        raise AssertionError("keyed_rules copies every rule")

    monkeypatch.setattr(written.Write, "keyed_rules", no_copy)
    assert policy.sentences(["agent/bot/R1", "org/R2", "org/R1", "DG-001", "org/R2"]) == [
        "The bot never posts email.",
        "Never post an SSN.",
        "Email addresses must never be posted to GitHub.",
    ]
    assert policy._sentence_of == {
        "org/R1": "Email addresses must never be posted to GitHub.",
        "org/R2": "Never post an SSN.",
        "agent/bot/R1": "The bot never posts email.",
    }


# --- a written rule names a condition (review round 9, finding 1; round 10, finding 2) -------


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({}, "rules[0]: " + written.NAMES_A_CONDITION),  # compiled to `if { true }`: blocked every call
        ({"data_items": [{}]}, "rules[0]: " + written.NAMES_A_CONDITION),
        ({"data_items": ["PII"]}, "rules[0]: " + written.NAMES_A_CONDITION),
        ({"data_items": "PII"}, "rules[0]: data_items has at most one entry"),
        (
            {"data_items": [{"regulatory_tags": ["PII"]}, {"list_of_entities": ["SSN"]}]},
            "rules[0]: data_items has at most one entry",
        ),
        ({"data_destinations": [{}]}, "rules[0]: " + written.NAMES_A_CONDITION),
        ({"event_type": ""}, "rules[0]: " + written.NAMES_A_CONDITION),
        ({"data_lineage": {}}, "rules[0]: " + written.NAMES_A_CONDITION),
    ],
    ids=[
        "no-condition",
        "empty-item",
        "item-not-an-object",
        "not-a-list",
        "two-items",
        "empty-destination",
        "empty-event-type",
        "empty-lineage",
    ],
)
def test_a_written_rule_with_no_condition_is_refused(fields, reason):
    rule = {k: v for k, v in _rule().items() if k not in ("data_items", "data_destinations")}
    rule.update(fields)
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    assert reason in refused.value.errors


@pytest.mark.parametrize(
    "fields",
    [
        {"data_destinations": [{"data_destination_types": ["github"]}]},
        {"event_type": "external_sharing"},
        {"data_lineage": {"transformations": ["RAW"]}},
        {"data_items": [{"list_of_entities": ["EMAIL"]}]},
    ],
    ids=["destination-only", "event-type-only", "lineage-only", "data-only"],
)
def test_a_written_rule_with_one_condition_is_taken(fields):
    """Round 9 refused every rule that named no data item, and read_stored then dropped a
    stored write with a destination-only rule whole: a fail-open. The write path asks for
    one condition, of any kind."""
    rule = {k: v for k, v in _rule().items() if k not in ("data_items", "data_destinations")}
    rule.update(fields)
    taken = written.check_write(_write(rule), scope_kind="organisation")
    written.compile_composed(written.compose(taken, []))
    assert taken.rules[0]["rule_id"] == "R1"


def test_the_split_keeps_its_stricter_rule_for_the_data():
    """The split's errors_of still asks a rule of its own to name its data (names_the_data);
    check_write asks for a condition only."""
    from sentry.policy_split import dg_rules
    from sentry.policy_split.dg_vocabulary import shipped_vocabulary

    destination_only = {k: v for k, v in _rule().items() if k != "data_items"}
    written.check_write(_write(destination_only), scope_kind="organisation")
    assert f"data_items: {written.NAMES_THE_DATA}" in dg_rules.errors_of(destination_only, shipped_vocabulary())
    assert f"data_items: {written.NAMES_THE_DATA}" not in dg_rules.errors_of(_rule(), shipped_vocabulary())


_STORED = (written.ORGANISATION, "", {"name": "Old policy", "version": "v0"}, "old-writer")


def test_an_old_destination_only_rule_is_kept_when_read(caplog):
    destination_only = {k: v for k, v in _rule("OLD-DEST").items() if k != "data_items"}
    with caplog.at_level("WARNING", logger="sentry.data_rules.written"):
        read = written.check_stored(*_STORED, [destination_only], [])
    assert read.complete and [r["rule_id"] for r in read.write.rules] == ["OLD-DEST"]
    assert "org/OLD-DEST" in written.compose_policy(read.write, []).rego
    assert caplog.records == []


def test_a_mixed_stored_write_skips_only_its_failing_rules(caplog):
    """read_stored dropped the whole write when one rule failed: the valid ones were not
    enforced. The failing rules are skipped, the valid ones kept, the skip logged at error
    (scope and rule ids only)."""
    good = _rule("GOOD")
    destination_only = {k: v for k, v in _rule("DEST").items() if k != "data_items"}
    allow = _rule("ALLOW", rule_decision={"enforcement_type": "allow"})  # a rule from text never allows
    no_condition = {k: v for k, v in _rule("BARE").items() if k not in ("data_items", "data_destinations")}
    bad_unless = _rule("UNLESS", unless={"accessing_user_roles": "admin"})  # the schema refuses it
    twice = _rule("GOOD", text="Never post phone numbers.")
    rules = [good, allow, destination_only, no_condition, bad_unless, twice]
    with caplog.at_level("WARNING", logger="sentry.data_rules.written"):
        read = written.check_stored(*_STORED, rules, [])
    assert not read.complete
    assert [r["rule_id"] for r in read.write.rules] == ["GOOD", "DEST"]
    assert read.write.rules[0]["source_text"] == good["source_text"]
    assert read.skipped == ("ALLOW", "BARE", "UNLESS", "GOOD")
    rego = written.compose_policy(read.write, []).rego
    assert "org/GOOD" in rego and "org/DEST" in rego and "org/ALLOW" not in rego

    (record,) = caplog.records
    assert record.levelname == "ERROR" and "skipped" in record.getMessage()
    message = record.getMessage()
    assert "'organisation'" in message and "'ALLOW'" in message and "'BARE'" in message and "'GOOD'" in message
    assert "Email" not in message and "old-writer" not in message and "admin" not in message
    assert written.read_stored(*_STORED, rules, []) == read.write


def test_an_organisation_write_whose_every_rule_fails_counts_as_absent(caplog):
    """Review round 10, correction: an organisation write with every rule failing became a write
    with no rules, so the shipped catalogue stopped applying too, less strict than before. It
    counts as absent: the shipped catalogue applies, logged at error."""
    allow = _rule("ALLOW", rule_decision={"enforcement_type": "allow"})
    with caplog.at_level("WARNING", logger="sentry.data_rules.written"):
        read = written.check_stored(*_STORED, [allow], [])
    assert read.write is None and read.skipped == ("ALLOW",) and not read.complete
    assert written.compose(read.write, [])["rules"] == catalog.load_rules_source()["rules"]
    (record,) = caplog.records
    message = record.getMessage()
    assert record.levelname == "ERROR" and "every rule" in message and "'ALLOW'" in message
    assert "shipped catalogue applies" in message


def test_an_agent_write_whose_every_rule_fails_gives_the_agent_no_rules(caplog):
    allow = _rule("ALLOW", rule_decision={"enforcement_type": "allow"})
    with caplog.at_level("WARNING", logger="sentry.data_rules.written"):
        read = written.check_stored(written.AGENT, "bot", {"name": "p", "version": "1"}, "w", [allow], [])
    assert read.write is not None and read.write.agent_name == "bot" and read.write.rules == []
    assert read.skipped == ("ALLOW",)
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    assert [r["rule_id"] for r in written.compose(org, [read.write])["rules"]] == ["org/R1"]
    (record,) = caplog.records
    assert record.levelname == "ERROR" and "'bot'" in record.getMessage()


def test_a_stored_write_that_fails_without_its_rules_is_ignored(caplog):
    with caplog.at_level("WARNING", logger="sentry.data_rules.written"):
        read = written.check_stored(written.ORGANISATION, "", {"name": ""}, "old-writer", [_rule()], [])
    assert read.write is None and not read.complete
    (record,) = caplog.records
    assert record.levelname == "ERROR" and "'R1'" in record.getMessage() and "ignored" in record.getMessage()


def test_compose_grows_one_list_of_rules_never_one_per_agent(monkeypatch):
    """Review round 9, finding 9: compose rebuilt the whole list for each agent (quadratic in
    the agents). The organisation's keyed rules are the list every agent's are added to."""
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    agents = [
        written.check_write(_write(_rule(), scope=_agent_scope(n)), scope_kind="agent", agent_name=n)
        for n in ("c", "a", "b")
    ]
    made: list[list] = []
    real = written.Write.keyed_rules

    def keyed(self):
        made.append(real(self))
        return made[-1]

    monkeypatch.setattr(written.Write, "keyed_rules", keyed)
    policy = written.compose(org, agents)
    assert policy["rules"] is made[0]
    assert [r["rule_id"] for r in policy["rules"]] == ["org/R1", "agent/a/R1", "agent/b/R1", "agent/c/R1"]


# --- the per-rule fallback validates each rule and compiles once (review round 12, finding 7)


def _counted_compiles(monkeypatch, refuse=()):
    """Spy on written.compile_composed: the rule ids of each policy it compiles. A policy
    holding a rule keyed in *refuse* is refused, as a rule the schema takes but the compiler
    does not would be."""
    compiled: list[list[str]] = []
    real = written.compile_composed

    def spy(policy):
        ids = [r["rule_id"] for r in policy["rules"]]
        compiled.append(ids)
        if any(i in refuse for i in ids):
            raise written.WriteRefused(["does not compile"])
        return real(policy)

    monkeypatch.setattr(written, "compile_composed", spy)
    return compiled


def test_a_mixed_stored_write_validates_each_rule_and_compiles_the_kept_once(monkeypatch):
    """check_stored's fallback deep-copied the envelope and validated and compiled the whole
    policy once per rule. Each rule is validated against $defs/rule; the kept rules are
    compiled once, together. The result is the same."""
    good, later = _rule("GOOD"), _rule("LATER", text="Never post phone numbers.")
    bad_unless = _rule("UNLESS", unless={"accessing_user_roles": "admin"})  # the schema refuses it
    allow = _rule("ALLOW", rule_decision={"enforcement_type": "allow"})  # the write check refuses it
    compiled = _counted_compiles(monkeypatch)
    read = written.check_stored(*_STORED, [good, bad_unless, allow, later], [])
    assert [r["rule_id"] for r in read.write.rules] == ["GOOD", "LATER"]
    assert read.skipped == ("UNLESS", "ALLOW") and read.settled
    # The whole write fails the write check (ALLOW), so is never compiled; then one compile.
    assert compiled == [["org/GOOD", "org/LATER"]]


def test_a_rule_the_schema_takes_but_that_does_not_compile_is_found_alone(monkeypatch, caplog):
    """When the kept rules do not compile together, each is compiled alone, as before, so
    only the rule that does not compile is skipped."""
    rules = [_rule("GOOD"), _rule("NOPE"), _rule("LATER", text="Never post phone numbers.")]
    compiled = _counted_compiles(monkeypatch, refuse={"org/NOPE"})
    with caplog.at_level("WARNING", logger="sentry.data_rules.written"):
        read = written.check_stored(*_STORED, rules, [])
    assert [r["rule_id"] for r in read.write.rules] == ["GOOD", "LATER"]
    assert read.skipped == ("NOPE",) and read.settled
    assert compiled[-1] == ["org/GOOD", "org/LATER"]
    (record,) = caplog.records
    assert "'NOPE'" in record.getMessage() and "skipped" in record.getMessage()


def test_rules_that_compile_alone_but_not_together_keep_none(monkeypatch):
    """Rounds 10 and 11: rules each compiled alone but not together are none kept; for the
    organisation, absent."""
    rules = [_rule("A"), _rule("B", text="Never post phone numbers.")]
    real = written.compile_composed

    def together_fails(policy):
        if len(policy["rules"]) == 2:
            raise written.WriteRefused(["not together"])
        return real(policy)

    monkeypatch.setattr(written, "compile_composed", together_fails)
    read = written.check_stored(*_STORED, rules, [])
    assert read.write is None and read.skipped == ("A", "B") and read.settled
    agent = written.check_stored(written.AGENT, "bot", {"name": "p", "version": "1"}, "w", rules, [])
    assert agent.write.rules == [] and agent.skipped == ("A", "B")


# --- the fallback reuses each rule's write check (review round 13, finding 9) -----------------


def test_the_compile_fallback_reuses_each_rules_write_check(monkeypatch):
    """check_stored's compile fallback ran check_write again for every rule. Each rule is
    checked once; the fallback reuses the first pass's checked rules, and the read is the
    same: the rule that does not compile skipped, the one the check refuses skipped, a rule
    id given twice kept the first time."""
    rules = [
        _rule("GOOD"),
        _rule("NOPE"),
        _rule("ALLOW", rule_decision={"enforcement_type": "allow"}),  # the write check refuses it
        _rule("GOOD", text="Never post phone numbers."),  # given twice
        _rule("LATER", text="Never post phone numbers."),
    ]
    _counted_compiles(monkeypatch, refuse={"org/NOPE"})
    real = written.check_write
    checked: list[list] = []

    def spy(body, **kw):
        checked.append([r.get("rule_id") for r in body["rules"]] if isinstance(body.get("rules"), list) else None)
        return real(body, **kw)

    monkeypatch.setattr(written, "check_write", spy)
    read = written.check_stored(*_STORED, rules, [])
    assert [r["rule_id"] for r in read.write.rules] == ["GOOD", "LATER"]
    assert read.write.rules[0]["source_text"] == rules[0]["source_text"]
    assert read.skipped == ("NOPE", "ALLOW", "GOOD") and read.settled
    per_rule = [ids for ids in checked if ids is not None and len(ids) == 1]
    assert sorted(map(tuple, per_rule)) == sorted([("GOOD",), ("NOPE",), ("ALLOW",), ("LATER",)])


def test_written_rules_compose_most_restrictive_whatever_the_catalogues_mode(tmp_path):
    """Review of dg PR #419 (P2a): compose copied the catalogue's rule_combining_mode, so under
    a first_fires catalogue an organisation's earlier mask won over an agent's later block."""
    from sentry.data_rules import combining

    source = tmp_path / "catalog.json"
    source.write_text(json.dumps({**catalog.load_rules_source(), "rule_combining_mode": "first_fires"}))
    mask = {"enforcement_type": "mask", "explanation": "m", "confidence": 1.0}
    org = written.check_write(_write(_rule("M1", "Mask it.", rule_decision=mask)), scope_kind="organisation")
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    for composed in (
        written.compose(org, [agent], source=source),
        written.compose(org, [], source=source),
        written.compose(None, [agent], source=source),
    ):
        assert composed["rule_combining_mode"] == "most_restrictive"
    policy = written.compose_policy(org, [agent], source=source)
    assert '"rule_combining_mode": "most_restrictive"' in policy.rego
    assert '"rule_combining_mode": "first_fires"' not in policy.rego
    fired = [(r["rule_id"], r["rule_decision"]) for r in policy.policy["rules"]]
    assert [rule_id for rule_id, _ in fired] == ["org/M1", "agent/bot/R1"]
    combined = combining.combine(fired, mode=policy.policy["rule_combining_mode"])
    assert combined["enforcement_type"] == "block"
    # Nothing written: the catalogue alone keeps its own mode.
    assert written.compose(None, [], source=source)["rule_combining_mode"] == "first_fires"
    assert written.WRITTEN_COMBINING_MODE == "most_restrictive"


def test_a_write_is_refused_with_every_rules_schema_error():
    """Review of dg PR #419 (P3): two independently invalid enum values were refused with the
    first schema error only, so the writer found the second on a retry."""
    body = _write(
        _rule("R1", event_type="not-an-event"),
        _rule("R2", data_destinations=[{"data_destination_categories": ["nowhere"]}]),
    )
    with pytest.raises(written.WriteRefused) as refused:
        _check_and_compile(body, scope_kind="organisation")
    errors = refused.value.errors
    assert len(errors) == 2, errors
    assert errors[0].startswith("rules/0/event_type: 'not-an-event' is not one of")
    assert errors[1].startswith("rules/1/data_destinations/0/data_destination_categories/0: 'nowhere' is not one of")


def test_two_schema_errors_in_one_rule_are_both_reported():
    body = _write(
        _rule("R1", event_type="not-an-event", data_destinations=[{"data_destination_categories": ["nowhere"]}])
    )
    with pytest.raises(written.WriteRefused) as refused:
        _check_and_compile(body, scope_kind="organisation")
    paths = sorted(e.split(":", 1)[0] for e in refused.value.errors)
    assert paths == ["rules/0/data_destinations/0/data_destination_categories/0", "rules/0/event_type"]


def test_a_policy_that_passes_the_schema_has_no_schema_errors():
    from sentry.data_rules.rego import schema_errors

    assert schema_errors(catalog.load_rules_source()) == []
    assert schema_errors({}) and all(e.message for e in schema_errors({}))


def test_a_source_text_over_the_cap_is_refused():
    """Review of dg PR #419: a verdict quotes the sentences of the rules that fired, and the
    gate reads at most 64 KiB of it; an unbounded sentence could make a block unreadable."""
    over = _write(_rule("R1"), _rule("R2", text="y" * 2001))
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(over, scope_kind="organisation")
    assert refused.value.errors == [
        "rules[1]: source_text is 2001 characters; a sentence is at most 2000 (a verdict quotes it)"
    ]
    body = _write(_rule(text="z" * 5000), scope=_agent_scope("bot"))
    with pytest.raises(written.WriteRefused, match="source_text is 5000 characters"):
        written.check_write(body, scope_kind="agent", agent_name="bot")
    at_cap = "x" * 2000
    assert written.check_write(_write(_rule(text=at_cap)), scope_kind="organisation").rules[0]["source_text"] == at_cap
    assert written.MAX_SOURCE_TEXT == 2000


def test_a_shape_error_in_one_rule_never_hides_a_schema_error_in_another():
    """dg#419 re-review, P3: rules[0] fails the shape check, rules[1] the rule schema alone;
    both are named in one refusal."""
    shape = _rule("R1", unknown_field=1)
    schema = _rule("R2")
    schema["rule_decision"]["confidence"] = 7
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(shape, schema), scope_kind="organisation")
    errors = refused.value.errors
    assert any(e.startswith("rules[0]") for e in errors), errors
    assert any(e.startswith("rules/1/rule_decision/confidence") for e in errors), errors


def test_an_invalid_agent_name_never_hides_the_writes_other_errors():
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(
            _write(_rule(unknown_field=1), scope=_agent_scope("bad name")), scope_kind="agent", agent_name="bad name"
        )
    errors = refused.value.errors
    assert any("is not a name" in e for e in errors) and any(e.startswith("rules[0]") for e in errors), errors


# --- a rule's origin (dg#420 review 3, 12) ---------------------------------------------


def test_a_written_rule_carries_its_origin_and_a_catalogue_rule_carries_none():
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    assert [r["rule_origin"] for r in written.compose(org, [agent])["rules"]] == ["written", "written"]
    shipped = written.compose(None, [agent])
    assert [r.get("rule_origin", written.ORIGIN_OPERATOR) for r in shipped["rules"]][-1] == "written"
    assert all("rule_origin" not in r for r in shipped["rules"][:-1])


def test_a_write_cannot_state_its_rules_origin():
    with pytest.raises(written.WriteRefused, match="does not use rule_origin"):
        written.check_write(_write(_rule(rule_origin="operator")), scope_kind="organisation")


def _catalogue_with(tmp_path, *rule_ids):
    envelope = copy.deepcopy(catalog.load_rules_source())
    first = envelope["rules"][0]
    envelope["rules"] = [{**copy.deepcopy(first), "rule_id": rule_id} for rule_id in rule_ids]
    path = tmp_path / "catalogue.json"
    path.write_text(json.dumps(envelope))
    return path


def test_an_operator_catalogue_naming_a_written_rules_prefix_loads_and_composes(tmp_path):
    """The reserved prefixes are gone: an operator's org/legacy is an operator's rule, with
    written policies off (the catalogue alone) and on (composed with an agent's write)."""
    path = _catalogue_with(tmp_path, "org/legacy", "agent/bot/R9")
    assert [r["rule_id"] for r in catalog.list_rules(source=path)] == ["org/legacy", "agent/bot/R9"]
    from sentry.data_rules.compile import compile_bundle

    assert "_rule_origins := {}" in compile_bundle(path)
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    composed = written.compose_policy(None, [agent], source=path)
    assert '_rule_origins := {"agent/bot/R1": "written"}' in composed.rego


def test_a_written_rule_colliding_with_an_operator_rule_is_refused(tmp_path):
    """One id for two rules of two origins: the write is refused, naming the id."""
    path = _catalogue_with(tmp_path, "agent/bot/R1")
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    with pytest.raises(written.WriteRefused, match="'agent/bot/R1' names a written rule and an operator's rule"):
        written.compose_policy(None, [agent], source=path)
    # The organisation's write replaces the catalogue's rules: nothing left to collide with.
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    written.compose_policy(org, [agent], source=path)


def test_independent_errors_in_one_rule_are_all_reported():
    """dg#420 review 3, 10: a missing source_text and an unknown regulatory tag in one rule
    are both named, each once."""
    rule = _rule("R1", data_items=[{"regulatory_tags": ["NOT-A-TAG"]}])
    del rule["source_text"]
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any("source_text, the sentence verbatim, is required" in e for e in errors), errors
    assert any(e.startswith("rules/0/data_items/0/regulatory_tags/0: 'NOT-A-TAG'") for e in errors), errors
    assert len(errors) == 2, errors


def test_a_field_the_shape_check_refuses_is_named_once():
    rule = _rule("R1", unknown_field=1, data_items=[{"regulatory_tags": ["PII"]}, {"regulatory_tags": ["PII"]}])
    rule["rule_decision"]["enforcement_type"] = "allow"
    rule["rule_decision"]["confidence"] = 7
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any("does not use unknown_field" in e for e in errors)
    assert any("data_items has at most one entry" in e for e in errors)
    assert any("enforcement_type is one of" in e for e in errors)
    assert any(e.startswith("rules/0/rule_decision/confidence") for e in errors), errors
    assert len(errors) == 4, errors


def test_an_unknown_member_never_hides_an_invalid_tag_beside_it():
    """dg#420 review 4, 10: an unknown member and an invalid regulatory tag in one data item
    are both named: the item's recognized fields are still held to the rule schema."""
    rule = _rule("R1", data_items=[{"regulatory_tags": ["NOT-A-TAG"], "colour": "red"}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any("data_items[0]: does not use colour" in e for e in errors), errors
    assert any(e.startswith("rules/0/data_items/0/regulatory_tags/0: 'NOT-A-TAG'") for e in errors), errors
    assert len(errors) == 2, errors


@pytest.mark.parametrize(
    "item",
    [
        {"entities": [{"category": "NOT-A-CAT", "colour": "red"}]},
        {"entities": [{"category": "NOT-A-CAT", "colour": "red"}], "shade": "blue"},
    ],
)
def test_an_unknown_entity_member_never_hides_an_invalid_category_beside_it(item):
    """dg#420 review 5, 14: an unknown member of an entity and an invalid category in it are
    both named: the entity's category is still held to the rule schema."""
    rule = _rule("R1", data_items=[item])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any("data_items[0].entities: one entry naming only a category" in e for e in errors), errors
    assert any(e.startswith("rules/0/data_items/0/entities/0/category: 'NOT-A-CAT'") for e in errors), errors
    assert len(errors) == 2 + ("shade" in item), errors


@pytest.mark.parametrize(
    "entities",
    [
        [{"category": "finance.pci"}, {"category": "NOT-A-CAT"}],
        [{"category": "NOT-A-CAT"}, {"category": "finance.pci", "colour": "red"}],
        [{"category": "finance.pci"}, "not-an-entity", {"category": "NOT-A-CAT"}],
    ],
)
def test_a_second_entity_never_hides_an_invalid_category(entities):
    """dg#433 review, 13: with two entities, one with an invalid category, both the
    cardinality error and the category error are named: each entity's category is still held
    to the rule schema."""
    rule = _rule("R1", data_items=[{"entities": entities}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any("data_items[0].entities: one entry naming only a category" in e for e in errors), errors
    assert any(e.startswith("rules/0/data_items/0/entities/") and "'NOT-A-CAT'" in e for e in errors), errors
    assert len(errors) == 2, errors


@pytest.mark.parametrize(
    ("entities", "index"),
    [
        ([{"category": "finance.pci"}, "not-an-entity", {"category": "NOT-A-CAT"}], 2),
        ([{"colour": "red"}, {"category": "NOT-A-CAT"}], 1),
        ([{"category": "NOT-A-CAT"}, "not-an-entity"], 0),
    ],
)
def test_an_invalid_category_is_named_at_its_submitted_index(entities, index):
    """dg#433 review 2, 6: an entity the shape check drops before the schema check never
    moves the index the category error names: it is the entity's index as submitted."""
    rule = _rule("R1", data_items=[{"entities": entities}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    category = [e for e in refused.value.errors if "'NOT-A-CAT'" in e]
    assert len(category) == 1 and category[0].startswith(f"rules/0/data_items/0/entities/{index}/category: "), (
        refused.value.errors
    )


def test_two_entities_with_valid_categories_are_one_error():
    rule = _rule("R1", data_items=[{"entities": [{"category": "finance.pci"}, {"category": "person.contact"}]}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    assert refused.value.errors == ["rules[0].data_items[0].entities: one entry naming only a category"]


def test_an_unknown_entity_member_beside_a_valid_category_is_one_error():
    rule = _rule("R1", data_items=[{"entities": [{"category": "finance.pci", "colour": "red"}]}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    assert refused.value.errors == ["rules[0].data_items[0].entities: one entry naming only a category"]


def test_an_unknown_destination_member_never_hides_an_invalid_value_beside_it():
    rule = _rule("R1", data_destinations=[{"data_destination_types": ["NOT-A-TYPE"], "colour": "red"}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any("data_destinations[0]: does not use colour" in e for e in errors), errors
    assert any(e.startswith("rules/0/data_destinations/0/data_destination_types/0") for e in errors), errors


# --- unless.processing_agents: agent names, as a scope's -------------------------------


@pytest.mark.parametrize("name", ["team1:bot", "bot"])
def test_an_exempt_agent_named_as_a_flow_names_it_is_taken(name):
    write = written.check_write(_write(_rule(unless={"processing_agents": [name]})), scope_kind="organisation")
    assert write.rules[0]["unless"] == {"processing_agents": [name]}


@pytest.mark.parametrize(
    "name",
    ["team1/bot", "", " ", "Team1:bot", "team1:bot:x", "-bot", "team1:", ":bot", "a" * 186, 5],
)
def test_an_exempt_agent_that_is_not_an_agent_name_is_refused_with_the_rules_other_errors(name):
    """``team1/bot`` (dg's displayed form) or any malformed name exempted no flow, since a
    flow names its agents ``team1:bot``: it was taken, held only to non-empty strings. Each
    is named once, with the rule and the value, beside the rule's other error."""
    rule = _rule(unless={"processing_agents": ["team1:ok", name]})
    del rule["source_text"]
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert "rules[0]: source_text, the sentence verbatim, is required" in errors
    exempt = [e for e in errors if "unless" in e]
    assert exempt == [
        f"rules[0].unless.processing_agents[1]: {written._clip(name, 200)!r} is not an agent name "
        f"({written.AGENT_NAME_FORM}), so it exempts no flow: a flow names its agents so (team1:bot)"
    ]


def test_an_exempt_agents_bad_name_is_named_beside_another_rules_errors():
    bad = _rule("A", unless={"processing_agents": ["team1/bot"]})
    other = _rule("B", rule_decision={"enforcement_type": "warn"})
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(bad, other), scope_kind="organisation")
    assert any(e.startswith("rules[0].unless.processing_agents[0]: 'team1/bot'") for e in refused.value.errors)
    assert any(e.startswith("rules[1]: rule_decision.enforcement_type") for e in refused.value.errors)


def test_a_stored_rule_with_a_bad_exempt_agent_keeps_being_enforced():
    """A stored rule whose exemption names no agent exempts no one: it fires, so skipping it on
    read would drop a restriction. Only a new write is held to the agent-name form."""
    rule = _rule(unless={"processing_agents": ["team1/bot"]})
    read = written.check_stored(*_STORED, [rule], [])
    assert read.complete
    assert read.write.rules[0]["unless"] == {"processing_agents": ["team1/bot"]}


# --- placeholders: values of the schema's enums no flow carries ---------------------------


_PLACEHOLDERS = [
    ("data_items", [{"regulatory_tags": [""]}], "rules[0].data_items[0].regulatory_tags[0]"),
    ("data_items", [{"regulatory_tags": ["PII", ""]}], "rules[0].data_items[0].regulatory_tags[1]"),
    ("data_items", [{"list_of_entities": [""]}], "rules[0].data_items[0].list_of_entities[0]"),
    ("data_items", [{"classification_level": ""}], "rules[0].data_items[0].classification_level"),
    ("data_items", [{"entities": [{"category": ""}]}], "rules[0].data_items[0].entities[0].category"),
    ("data_lineage", {"transformations": [""]}, "rules[0].data_lineage.transformations[0]"),
    (
        "data_destinations",
        [{"data_destination_trust_level": ""}],
        "rules[0].data_destinations[0].data_destination_trust_level",
    ),
    ("event_type", "", "rules[0].event_type"),
]


@pytest.mark.parametrize(("field", "value", "path"), _PLACEHOLDERS, ids=[p for _, _, p in _PLACEHOLDERS])
def test_the_schemas_empty_value_in_a_condition_is_refused_with_the_rules_other_errors(field, value, path):
    """The schema's enums hold ``""``, and the write took it: a rule of ``regulatory_tags: [""]``
    matched no data and never fired, a restriction silently lost. Refused, beside the rule's
    other error (an unknown field)."""
    rule = _rule(**{field: value}, owner="x")
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert "rules[0]: a rule written from text does not use owner" in errors
    assert [e for e in errors if "empty value" in e] == [
        f"{path}: '' is the schema's empty value, which no flow carries: a rule written from text never matches it"
    ]


@pytest.mark.parametrize("category", ["local", "unknown"])
def test_a_destination_category_no_destination_has_is_refused_with_the_rules_other_errors(category):
    """``local`` and ``unknown`` are ``dataCategoryValues`` the catalogue's envelope maps types
    to, but no destination has: a host is internal, external or public (an unknown host is
    external, of type ``unknown``). A written rule naming one never fires on it."""
    rule = _rule(data_destinations=[{"data_destination_categories": ["external", category]}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule, _rule("R1")), scope_kind="organisation")
    errors = refused.value.errors
    assert "rule_id given twice: R1" in errors
    (reason,) = [e for e in errors if "category" in e]
    assert reason.startswith(f"rules[0].data_destinations[0].data_destination_categories[1]: {category!r} is no ")
    assert 'data_destination_types ["unknown"]' in reason


@pytest.mark.parametrize("category", ["internal", "external", "public"])
def test_a_destinations_real_category_is_taken(category):
    rule = _rule(data_destinations=[{"data_destination_categories": [category]}])
    _check_and_compile(_write(rule), scope_kind="organisation")


def test_an_unknown_destination_by_type_and_unknown_trust_are_taken():
    """``unknown`` as a destination type, and ``UNKNOWN`` as a trust level, are what the
    catalogue gives a host: real values, taken."""
    rule = _rule(data_destinations=[{"data_destination_types": ["unknown"], "data_destination_trust_level": "UNKNOWN"}])
    _check_and_compile(_write(rule), scope_kind="organisation")


def test_a_placeholder_does_not_hide_a_schema_error_beside_it():
    rule = _rule(data_items=[{"regulatory_tags": ["", "BOGUS"]}])
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(_write(rule), scope_kind="organisation")
    errors = refused.value.errors
    assert any(
        e.startswith("rules[0].data_items[0].regulatory_tags[0]: '' is the schema's empty value") for e in errors
    )
    assert any(e.startswith("rules/0/data_items/0/regulatory_tags/1:") and "BOGUS" in e for e in errors)


def test_a_risk_level_of_none_stays_the_default():
    """``""`` is the schema's "none" in a decision: a risk level of ``""`` is the default, not a
    placeholder condition."""
    write = written.check_write(
        _write(_rule(rule_decision={"enforcement_type": "block", "risk_level": ""})), scope_kind="organisation"
    )
    assert write.rules[0]["rule_decision"]["risk_level"] == written.DEFAULT_RISK_LEVEL


def test_a_stored_rule_with_a_placeholder_keeps_being_enforced():
    """A stored rule of ``["PII", ""]`` fires on PII: skipping it on read would drop that. Only a
    new write is refused a placeholder."""
    rule = _rule(data_items=[{"regulatory_tags": ["PII", ""]}])
    read = written.check_stored(*_STORED, [rule], [])
    assert read.complete


def test_the_shipped_catalogue_still_names_the_envelopes_categories_and_compiles():
    """The placeholders stay where they are needed: the catalogue's envelope maps types to
    ``local`` and ``unknown``, and it loads and compiles as before (operator rules are not held
    to the write check)."""
    shipped = catalog.load_rules_source()
    assert {"local", "unknown"} <= set(shipped["data_destination_category"]["enum"])
    assert "local" in shipped["data_source_category"]["default_mapping"].values()
    written.compile_composed(written.compose(None, []))


def test_no_scenario_expects_a_value_the_write_refuses():
    from sentry.data_rules import policy_text

    for scenario in policy_text.load_scenarios()["scenarios"]:
        for i, rule in enumerate(scenario.get("expected_rules") or []):
            assert written.placeholder_errors(rule, f"rules[{i}]") == [], scenario["id"]
            assert written.exempt_agent_errors(rule, f"rules[{i}]") == [], scenario["id"]


def test_compose_refuses_a_catalogue_stating_a_written_origin():
    """dg#433 overnight r1, 1: a rule's origin is where it comes from; a catalogue (here an
    envelope passed in, which the loader hands back unchanged) cannot state ``written``, and a
    write cannot state it either (RULE_FIELDS), so ``written`` is only ever keyed_rules'."""
    import copy

    import jsonschema

    from sentry.data_rules import catalog

    stating = copy.deepcopy(catalog.load_rules_source())
    stating["rules"][0]["rule_origin"] = "written"
    agent = written.check_write(_write(_rule(), scope=_agent_scope("bot")), scope_kind="agent", agent_name="bot")
    for org, agents in ((None, []), (None, [agent])):
        with pytest.raises(jsonschema.ValidationError, match=r"rules/0/rule_origin"):
            written.compose(org, agents, source=stating)
    with pytest.raises(written.WriteRefused, match="rule_origin"):
        written.check_write(_write(_rule(rule_origin="written")), scope_kind="organisation")


def test_write_refusals_name_a_collision_beside_another_rules_shape_error(tmp_path):
    """dg overnight r3, 2: a write with a rule whose key clashes with an operator's rule and another rule with a
    shape error is refused with both reasons at once: the write check's, and the compile stage's for the rule that
    passed it, composed with what is stored."""
    path = _catalogue_with(tmp_path, "agent/bot/R1")
    bad = _rule("R2", unknown_field=1)
    body = _write(_rule(), bad, scope=_agent_scope("bot"))
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(body, scope_kind="agent", agent_name="bot")
    assert not any("names a written rule" in e for e in refused.value.errors)  # the check alone: shape only
    errors = written.write_refusals(body, scope_kind="agent", agent_name="bot", stored=lambda: (None, []), source=path)
    assert errors[: len(refused.value.errors)] == refused.value.errors
    assert any(e.startswith("rules[1]") for e in errors), errors
    assert sum("'agent/bot/R1' names a written rule and an operator's rule" in e for e in errors) == 1, errors
    # A stored organisation's write replaces the catalogue's rules: nothing to collide with.
    org = written.check_write(_write(_rule()), scope_kind="organisation")
    assert (
        written.write_refusals(body, scope_kind="agent", agent_name="bot", stored=lambda: (org, []), source=path)
        == refused.value.errors
    )
    # The clash alone, and a write that would be taken.
    alone = _write(_rule(), scope=_agent_scope("bot"))
    assert written.write_refusals(alone, scope_kind="agent", agent_name="bot", stored=lambda: (None, []), source=path)
    assert (
        written.write_refusals(alone, scope_kind="agent", agent_name="bot", stored=lambda: (org, []), source=path) == []
    )


def test_write_refusals_compile_stage_is_best_effort(tmp_path, caplog):
    """The stored writes cannot be read: the write check's reasons alone, the failure logged by type."""
    path = _catalogue_with(tmp_path, "agent/bot/R1")
    body = _write(_rule(), _rule("R2", unknown_field=1), scope=_agent_scope("bot"))

    def unreadable():
        raise OSError("gone")

    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(body, scope_kind="agent", agent_name="bot")
    assert (
        written.write_refusals(body, scope_kind="agent", agent_name="bot", stored=unreadable, source=path)
        == refused.value.errors
    )
    assert "OSError" in caplog.text


def test_write_refusals_skip_a_rule_id_given_twice_and_a_bad_scope():
    body = _write(_rule(), _rule())
    with pytest.raises(written.WriteRefused) as refused:
        written.check_write(body, scope_kind="organisation")
    stored = lambda: (None, [])  # noqa: E731
    assert written.write_refusals(body, scope_kind="organisation", stored=stored) == refused.value.errors
    assert written.write_refusals(_write(_rule()), scope_kind="nope", stored=stored)
