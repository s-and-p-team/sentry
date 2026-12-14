"""Unit tests for the scenarios' ``match`` checker (``scenario_match``): its semantics on small
cases, and every scenario's own expected output meeting its ``match``."""

from __future__ import annotations

import pytest

from tests.policy_split import scenarios
from tests.policy_split.scenario_match import holds, merged, mismatches, normal

ORG = {"kind": "organisation"}


def rule(text="S.", **fields) -> dict:
    out = {"source_text": text, "rule_decision": {"enforcement_type": fields.pop("outcome", "block")}}
    data = {k: fields.pop(k) for k in ("regulatory_tags", "list_of_entities", "classification_level") if k in fields}
    if "category" in fields:
        data["entities"] = [{"category": fields.pop("category")}]
    if data:
        out["data_items"] = [data]
    dest = {f"data_destination_{k}": fields.pop(k) for k in ("types", "categories") if k in fields}
    if dest:
        out["data_destinations"] = [dest]
    return {**out, **fields}


def test_the_normal_form_adds_the_scopes_agent():
    agent = {"kind": "agent", "processing_agents": ["qa"]}
    assert normal(rule(regulatory_tags=["PII"]), agent) == {
        "source_text": "S.",
        "regulatory_tags": ["PII"],
        "processing_agents": ["qa"],
        "enforcement_type": "block",
    }


def test_rules_differing_in_one_list_merge():
    a, b = normal(rule(list_of_entities=["PCN"]), ORG), normal(rule(list_of_entities=["CVV"]), ORG)
    assert merged([a, b]) == [{**a, "list_of_entities": ["PCN", "CVV"]}]
    c = normal(rule(regulatory_tags=["PII"]), ORG)
    assert len(merged([a, c])) == 2


@pytest.mark.parametrize(
    ("constraint", "value", "ok"),
    [
        ({"equals": ["A", "B"]}, ["B", "A"], True),
        ({"equals": ["A"]}, ["A", "B"], False),
        ({"includes": ["A"], "within": ["A", "B"]}, ["A", "B"], True),
        ({"includes": ["A"], "within": ["A", "B"]}, ["A", "C"], False),
        ({"includes_any": ["A", "B"], "within": ["A", "B", "C"]}, ["C", "B"], True),
        ({"includes_any": ["A", "B"], "within": ["A", "B", "C"]}, ["C"], False),
        ({"optional": True, "within": ["x"]}, "x", True),
        ({"optional": True, "within": ["x"]}, "y", False),
        ({"absent": True}, "y", False),
    ],
)
def test_constraints(constraint, value, ok):
    assert holds(constraint, value) is ok


def test_an_alternative_requires_the_fields_it_does_not_name_absent():
    match = {
        "rules": {
            "R1": {
                "data": [{"regulatory_tags": {"equals": ["PII"]}}],
                "destination": [{}],
                "enforcement_type": {"equals": "block"},
            }
        }
    }
    assert mismatches(match, ORG, ORG, [rule(regulatory_tags=["PII"])], [], []) == []
    assert mismatches(match, ORG, ORG, [rule(regulatory_tags=["PII"], list_of_entities=["EMAIL"])], [], [])
    assert mismatches(match, ORG, ORG, [rule(regulatory_tags=["PII"], types=["github"])], [], [])
    assert mismatches(match, ORG, ORG, [], [], []), "a missing rule"
    assert mismatches(match, ORG, ORG, [rule(regulatory_tags=["PII"])] * 2 + [rule(classification_level="X")], [], [])


def test_unclear_and_elsewhere():
    match = {
        "rules": {},
        "unclear": {"must_report": [["A.", "B."]], "may_report": ["A.", "B."]},
        "elsewhere": {"must_route": [{"text": "Only testers close an issue.", "to": "access_control"}]},
    }
    assert mismatches(match, ORG, ORG, [], [("B.", "why")], ["Only testers close an issue"]) == []
    assert mismatches(match, ORG, ORG, [], [], ["Only testers close an issue"])
    assert mismatches(match, ORG, ORG, [], [("B.", "why"), ("C.", "why")], ["Only testers close an issue"])
    assert mismatches(match, ORG, ORG, [], [("B.", " ")], ["Only testers close an issue"])
    assert mismatches(match, ORG, ORG, [], [("B.", "why")], [])
    assert mismatches({"rules": {}}, ORG, ORG, [], [("B.", "why")], [])


def test_every_scenarios_expected_output_meets_its_match():
    data = scenarios.fixture()
    assert len(data["scenarios"]) == 46
    for s in data["scenarios"]:
        reported = [(u["text"], u["reason"]) for u in s["expected_unclear"]]
        routed = [r["text"] for r in s.get("expected_elsewhere") or []]
        assert mismatches(s["match"], s["scope"], s["scope"], s["expected_rules"], reported, routed) == [], s["id"]


def test_the_submitted_scope_must_be_the_scenarios():
    """As the reusable checker's check_scope (review of dg PR #419, P2g): scenario 39, qa-signoff's
    agent policy, written for the organisation or for another agent fails; so does no scope."""
    s = next(s for s in scenarios.fixture()["scenarios"] if s["id"] == 39)
    without_agent = [{k: v for k, v in r.items() if k != "processing_agents"} for r in s["expected_rules"]]
    assert mismatches(s["match"], s["scope"], s["scope"], without_agent, [], []) == []
    for submitted in (ORG, {"kind": "agent", "processing_agents": ["issue-workbench"]}, None):
        problems = mismatches(s["match"], s["scope"], submitted, without_agent, [], [])
        assert problems and problems[0].startswith("scope is "), (submitted, problems)
    org = next(s for s in scenarios.fixture()["scenarios"] if s["scope"] == ORG)
    reported = [(u["text"], u["reason"]) for u in org["expected_unclear"]]
    routed = [r["text"] for r in org.get("expected_elsewhere") or []]
    assert mismatches(org["match"], ORG, s["scope"], org["expected_rules"], reported, routed)


def test_every_scenarios_expected_rules_pass_the_splits_own_check_against_dgs_schema():
    """The split's check (``errors_of``), with dg's schema and entity list as sentry ships them,
    takes every rule the review expects, so a rule the check refuses is never one the scenarios ask
    for."""
    from sentry.policy_split import errors_of, shipped_vocabulary

    vocabulary = shipped_vocabulary()
    data = scenarios.fixture()
    for s in data["scenarios"]:
        _, agents, roles = scenarios.facts(s, data["environment"])
        for expected in s["expected_rules"]:
            assert errors_of(expected, vocabulary, scope=s["scope"], agents=agents, roles=roles) == [], s["id"]


def test_every_fixture_agent_is_described_and_named_as_dg_stores_it():
    """dg#420 review 3, 11: one fixture with dg; each agent named <namespace>:<name>, and
    described, so the live split is given each agent's description, never its name alone."""
    from sentry.data_rules import written

    fixture = scenarios.fixture()
    named = set(fixture["environment"]["agents"])
    for scenario in fixture["scenarios"]:
        named |= set(scenario["scope"].get("processing_agents") or [])
    assert named == set(scenarios.AGENT_DESCRIPTIONS)
    assert all(":" in name and written.agent_name_ok(name) for name in named)
