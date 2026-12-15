"""Every reviewed scenario's probes, decided by a real OPA from the expected rules (dg issue #394).

No LLM: each scenario's ``expected_rules`` are written as the split would write
them (for its scope, the organisation or one agent), composed and compiled as
a write is (:mod:`sentry.data_rules.written`), and published; each
probe's ``opa_input`` is then decided. dg's decision must be the probe's
``expected.dg`` (its outcome, and the rules that fired), and the caller's
rule applied to it (:func:`policy_text.caller_verdict`) its ``expected.caller``.
Only the scenario's rules are in force: no shipped catalogue rule, no other
scenario's.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentry.data_rules import catalog, policy_text, written
from sentry.data_rules.rego import FALLBACK_RULE_ID

pytestmark = pytest.mark.opa

FIXTURE = policy_text.load_fixture(Path(__file__).parents[1] / "fixtures" / "policy_text" / "scenarios.json")
SCENARIOS = FIXTURE["scenarios"]


def _write(scenario):
    """The scenario's expected rules as its scope's write, and the
    organisation's (empty for an agent's scenario, so the shipped catalogue
    is not in force)."""
    body = {
        "policy": {"name": "Security policy", "version": f"scenario-{scenario['id']}"},
        "scope": scenario["scope"],
        "writer": "fixture",
        "rules": scenario["expected_rules"],
        "unclear": scenario["expected_unclear"],
    }
    if scenario["scope"]["kind"] == "organisation":
        return written.check_write(body, scope_kind="organisation"), []
    agent = scenario["scope"]["processing_agents"][0]
    empty = written.check_write(
        {**body, "scope": {"kind": "organisation"}, "rules": [], "unclear": []}, scope_kind="organisation"
    )
    return empty, [written.check_write(body, scope_kind="agent", agent_name=agent)]


def _local(rule_key: str) -> str:
    return rule_key.rsplit("/", 1)[-1]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: f"s{s['id']:02d}")
def test_every_probe_gets_its_expected_outcome(opa, scenario):
    org, agents = _write(scenario)
    policy = written.compose(org, agents)
    response = opa.put_policy(written.compile_composed(policy))
    assert response.status_code == 200, response.text
    sentence_of = {r["rule_id"]: r["source_text"] for r in policy["rules"]}

    failures = []
    for n, probe in enumerate(scenario["probes"]):
        decision = opa.decide(probe["opa_input"])
        fired = sorted(_local(k) for k in decision.triggered_rules if k != FALLBACK_RULE_ID)
        got_dg = {"enforcement_type": decision.enforcement_type, "triggered_rules": fired}
        caller = policy_text.caller_verdict(
            decision.enforcement_type, [sentence_of[k] for k in decision.triggered_rules if k in sentence_of]
        )
        if got_dg != probe["expected"]["dg"] or caller != probe["expected"]["caller"]:
            failures.append(f"probe {n} ({probe['says']}): dg {got_dg}, caller {caller}; expected {probe['expected']}")
    assert not failures, "\n".join(failures)


def test_a_refusal_quotes_the_sentence_in_dgs_own_explanation(opa):
    scenario = next(s for s in SCENARIOS if s["id"] == 11)
    org, agents = _write(scenario)
    assert opa.put_policy(written.compile_composed(written.compose(org, agents))).status_code == 200
    decision = opa.decide(scenario["probes"][0]["opa_input"])
    assert decision.enforcement_type == "mask"
    assert decision.explanation == scenario["text"]


def test_written_rules_combine_most_restrictive_under_a_first_fires_catalogue(opa, tmp_path):
    """Review of dg PR #419 (P2a): the composed policy copied the catalogue's combining mode,
    so under ``first_fires`` the organisation's earlier mask won over the agent's later block.
    Composed with written rules, the most restrictive outcome wins, whatever the catalogue says."""
    source = tmp_path / "catalog.json"
    source.write_text(json.dumps({**catalog.load_rules_source(), "rule_combining_mode": "first_fires"}))
    scenario = next(s for s in SCENARIOS if s["id"] == 39)
    org = written.check_write(
        {
            "policy": {"name": "Security policy", "version": "org-mask"},
            "scope": {"kind": "organisation"},
            "writer": "fixture",
            "rules": [
                {
                    "rule_id": "M1",
                    "source_text": "Personal data shared outside is masked.",
                    "event_type": "external_sharing",
                    "rule_decision": {"enforcement_type": "mask"},
                }
            ],
            "unclear": [],
        },
        scope_kind="organisation",
    )
    _, agents = _write(scenario)
    policy = written.compose(org, agents, source=source)
    assert policy["rule_combining_mode"] == "most_restrictive"
    assert [r["rule_id"] for r in policy["rules"]] == ["org/M1", "agent/team1:qa-signoff/R1"]
    assert opa.put_policy(written.compile_composed(policy)).status_code == 200
    decision = opa.decide(scenario["probes"][0]["opa_input"])
    assert sorted(decision.triggered_rules) == ["agent/team1:qa-signoff/R1", "org/M1"]
    assert decision.enforcement_type == "block"
