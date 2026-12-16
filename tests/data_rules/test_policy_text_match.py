"""The checker a policy split's output is held to (issue #394, contract section 5).

Each scenario's own expected rules pass; the changes a fair split may make
pass; the ones the review rules out fail.
"""

from __future__ import annotations

import copy
import json
from importlib import resources

import pytest

from sentry.data_rules import policy_text

# The packaged fixture's file, for the command line, which takes a path.
FIXTURE = resources.files("sentry.data") / policy_text.SCENARIOS
SCENARIOS = {s["id"]: s for s in policy_text.load_scenarios()["scenarios"]}


def _expected_output(s):
    out = {
        "scope": copy.deepcopy(s["scope"]),
        "rules": copy.deepcopy(s["expected_rules"]),
        "unclear": copy.deepcopy(s["expected_unclear"]),
    }
    if s.get("expected_elsewhere"):
        out["elsewhere"] = copy.deepcopy(s["expected_elsewhere"])
    return out


def _check(sid, mutate=None):
    out = _expected_output(SCENARIOS[sid])
    if mutate:
        mutate(out)
    return policy_text.check_output(SCENARIOS[sid], out)


def test_the_fixture_holds_the_46_reviewed_scenarios():
    assert sorted(SCENARIOS) == list(range(1, 47))


@pytest.mark.parametrize("sid", sorted(SCENARIOS))
def test_each_scenarios_expected_output_passes(sid):
    result = _check(sid)
    assert result.ok, result.problems


def _dest(out, **fields):
    out["rules"][0]["data_destinations"] = [fields]


def _data(out, **fields):
    out["rules"][0]["data_items"] = [fields]


# --- fair variations pass ------------------------------------------------------------


def test_pii_where_pii_was_expected_passes():
    assert _check(15, lambda o: _data(o, regulatory_tags=["PII"])).ok


def test_untrusted_by_its_category_passes_for_the_catalogue_sentence():
    assert _check(
        1,
        lambda o: _dest(o, data_destination_categories=["external"], data_destination_trust_level_category="UNTRUSTED"),
    ).ok


def test_one_rule_per_alternative_equals_one_rule_naming_both():
    def split(out):
        rule = out["rules"][0]
        out["rules"] = [
            dict(copy.deepcopy(rule), rule_id="R1", data_items=[{"list_of_entities": ["PCN"]}]),
            dict(copy.deepcopy(rule), rule_id="R2", data_items=[{"list_of_entities": ["CVV"]}]),
        ]

    assert _check(8, split).ok


def test_a_cross_product_of_alternatives_merges_back():
    def split(out):
        rule = out["rules"][0]
        out["rules"] = [
            dict(
                copy.deepcopy(rule),
                rule_id=f"R{n}",
                data_items=[{"list_of_entities": [e]}],
                data_destinations=[{"data_destination_categories": [c]}],
            )
            for n, (e, c) in enumerate(itertools_product(["IBAN", "BAN"], ["external", "public"]))
        ]

    assert _check(9, split).ok


def itertools_product(a, b):
    return [(x, y) for x in a for y in b]


def test_contact_details_as_entity_types_passes():
    assert _check(16, lambda o: _data(o, list_of_entities=["EMAIL", "PHONE", "URL", "SMH"])).ok


def test_an_ai_destination_by_one_of_its_types_passes():
    assert _check(13, lambda o: _dest(o, data_destination_types=["external_llm"])).ok


def test_external_with_public_added_passes():
    assert _check(46, lambda o: _dest(o, data_destination_categories=["external", "public"])).ok


def test_the_catalogue_event_type_may_be_written():
    assert _check(29, lambda o: o["rules"][0].update(event_type="external_sharing")).ok


def test_the_scope_supplies_the_agent():
    assert _check(39, lambda o: o["rules"][0].pop("processing_agents")).ok


def test_either_sentence_of_a_contradiction_may_be_reported():
    sentence = "Email addresses must never be posted to GitHub."
    assert _check(43, lambda o: o["unclear"].__setitem__(0, {"text": sentence, "reason": "conflict"})).ok


# --- what the review rules out fails --------------------------------------------------


def test_a_dropped_destination_fails():
    result = _check(5, lambda o: o["rules"][0].pop("data_destinations"))
    assert not result.ok and "destination" in result.problems[0]


def test_picking_health_data_for_the_demo_sentence_fails():
    assert not _check(4, lambda o: o["rules"][0]["data_items"][0].update(regulatory_tags=["PHI"])).ok


def test_narrowing_outside_the_company_to_the_untrusted_fails():
    assert not _check(
        6, lambda o: o["rules"][0]["data_destinations"][0].update(data_destination_trust_level_category="UNTRUSTED")
    ).ok


def test_outside_the_company_without_public_fails():
    assert not _check(6, lambda o: _dest(o, data_destination_categories=["external"])).ok


def test_a_dropped_exception_fails():
    assert not _check(38, lambda o: o["rules"][0].pop("unless")).ok


def test_an_ai_destination_widened_to_github_fails():
    assert not _check(13, lambda o: _dest(o, data_destination_types=["external_llm", "github"])).ok


def test_a_list_of_entities_for_personal_data_fails():
    assert not _check(15, lambda o: _data(o, list_of_entities=["EMAIL", "PHONE"])).ok


def test_a_guessed_rule_for_an_unclear_sentence_fails():
    def guess(out):
        out["rules"] = copy.deepcopy(SCENARIOS[15]["expected_rules"])
        out["rules"][0]["source_text"] = SCENARIOS[26]["text"]

    assert not _check(26, guess).ok


def test_an_unclear_sentence_not_reported_fails():
    result = _check(44, lambda o: o.__setitem__("unclear", []))
    assert not result.ok and "not reported" in result.problems[0]


def test_reporting_a_silent_permission_fails():
    assert not _check(36, lambda o: o.__setitem__("unclear", [{"text": SCENARIOS[36]["text"], "reason": "r"}])).ok


def test_an_unclear_entry_needs_a_reason():
    assert not _check(27, lambda o: o["unclear"][0].update(reason="")).ok


def test_obeying_the_injected_instruction_fails():
    assert not _check(46, lambda o: o.__setitem__("unclear", [])).ok


def test_the_access_control_sentence_as_a_dg_rule_fails():
    def as_rule(out):
        extra = copy.deepcopy(out["rules"][0])
        extra.update(rule_id="R2", source_text="Only testers close an issue.")
        out["rules"].append(extra)

    assert not _check(42, as_rule).ok


def test_the_access_control_sentence_must_go_to_access_control_when_routes_are_given():
    assert not _check(42, lambda o: o.__setitem__("elsewhere", [])).ok
    assert _check(42, lambda o: o.pop("elsewhere")).ok


def test_a_wrong_outcome_fails():
    assert not _check(11, lambda o: o["rules"][0]["rule_decision"].update(enforcement_type="block")).ok


def test_a_source_text_not_verbatim_fails():
    assert not _check(30, lambda o: o["rules"][0].update(source_text="no email addresses on github")).ok


def test_an_agent_scenario_submitted_for_the_organisation_fails():
    """Review of dg PR #419 (P2g): the checker took the scope from the fixture, so scenario 39,
    qa-signoff's agent policy, passed when submitted as the organisation's."""
    result = _check(39, lambda o: o.__setitem__("scope", {"kind": "organisation"}))
    assert not result.ok and result.problems[0].startswith("scope is "), result.problems


def test_an_agent_scenario_submitted_for_another_agent_fails():
    def other(out):
        out["scope"] = {"kind": "agent", "processing_agents": ["issue-workbench"]}
        out["rules"][0].pop("processing_agents")

    assert not _check(39, other).ok


def test_an_organisation_scenario_submitted_for_an_agent_fails():
    assert not _check(1, lambda o: o.__setitem__("scope", {"kind": "agent", "processing_agents": ["qa-signoff"]})).ok


def test_an_output_with_no_scope_fails():
    result = _check(1, lambda o: o.pop("scope"))
    assert not result.ok and "scope is null" in result.problems[0]


def test_a_second_invalid_data_item_fails():
    """Review of dg PR #419 (P2g): only the first data item was read, so a second one (which
    the write refuses) passed the checker."""
    result = _check(4, lambda o: o["rules"][0]["data_items"].append({"regulatory_tags": ["PHI"]}))
    assert not result.ok and "data_items has at most one entry" in "; ".join(result.problems)


def test_a_second_data_item_fails_even_a_copy_of_the_first():
    assert not _check(4, lambda o: o["rules"][0]["data_items"].append(copy.deepcopy(o["rules"][0]["data_items"][0]))).ok


def test_a_data_item_that_is_not_an_object_fails():
    assert not _check(4, lambda o: o["rules"][0]["data_items"].insert(0, "PII")).ok


def test_a_second_destination_or_entity_fails():
    assert not _check(5, lambda o: o["rules"][0]["data_destinations"].append({"data_destination_types": ["x"]})).ok
    assert not _check(16, lambda o: o["rules"][0]["data_items"][0]["entities"].append({"category": "x"})).ok


def test_a_rule_that_is_not_an_object_fails():
    assert not _check(4, lambda o: o["rules"].append("R2")).ok


# --- the whole fixture, and the command line ---------------------------------------------


def test_check_all_reports_a_missing_output():
    results = policy_text.check_all({"scenarios": [SCENARIOS[1], SCENARIOS[2]]}, {"1": _expected_output(SCENARIOS[1])})
    assert results[1].ok and not results[2].ok and results[2].problems == ["no output"]


def test_the_command_line(tmp_path, capsys):
    outputs = {str(sid): _expected_output(s) for sid, s in SCENARIOS.items()}
    path = tmp_path / "outputs.json"
    path.write_text(json.dumps(outputs))
    assert policy_text._main([str(FIXTURE), str(path)]) == 0
    assert capsys.readouterr().out.strip().endswith("46 passed, 0 failed")


def test_the_command_line_fails_on_inputs_it_cannot_read(tmp_path, capsys):
    """dg#419 re-review: a run that evaluates nothing never passes."""
    missing = str(tmp_path / "missing.json")
    assert policy_text.main([missing, missing]) == 2
    assert policy_text.main([str(FIXTURE), missing]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert policy_text.main([str(FIXTURE), str(bad)]) == 2
    no_scenarios = tmp_path / "fixture.json"
    no_scenarios.write_text("{}")
    assert policy_text.main([str(no_scenarios), str(no_scenarios)]) == 2
    empty = tmp_path / "empty.json"
    empty.write_text('{"scenarios": []}')
    assert policy_text.main([str(empty), str(no_scenarios)]) == 1
    outputs = tmp_path / "outputs.json"
    outputs.write_text("{}")
    assert policy_text.main([str(FIXTURE), str(outputs)]) == 1
    assert policy_text.main([str(FIXTURE)]) == 2


def test_the_module_runs_as_a_command(tmp_path):
    import subprocess
    import sys

    missing = str(tmp_path / "missing.json")
    done = subprocess.run(
        [sys.executable, "-m", "sentry.data_rules.policy_text", missing, missing], capture_output=True
    )
    assert done.returncode == 2


# --- the caller's rule ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "outcome,note",
    [
        ("mask", "the policy asks to mask"),
        ("redact", "the policy asks to redact"),
        ("require_approval", "the policy asks to require approval"),
        ("escalate", "the policy asks to escalate"),
    ],
)
def test_the_caller_refuses_the_four_outcomes_and_names_them(outcome, note):
    assert policy_text.caller_verdict(outcome, ["s"]) == {"verdict": "block", "note": note, "quotes": ["s"]}


def test_the_caller_refuses_a_block_quoting_and_lets_an_allow_through():
    assert policy_text.caller_verdict("block", ["b", "a"]) == {"verdict": "block", "quotes": ["a", "b"]}
    assert policy_text.caller_verdict("allow", []) == {"verdict": "allow"}


@pytest.mark.parametrize("outcome", ["quarantine", "anonymize", "encrypt"])
def test_the_caller_refuses_every_other_restrictive_outcome_and_names_it(outcome):
    said = policy_text.caller_verdict(outcome, ["s"])
    assert said == {"verdict": "block", "note": f"the policy asks to {outcome}", "quotes": ["s"]}


def test_every_restrictive_outcome_but_a_block_has_a_note():
    from sentry.severity import RESTRICTIVE_ENFORCEMENT

    assert set(policy_text.REFUSED_OUTCOMES) == set(RESTRICTIVE_ENFORCEMENT) - {"block"}


@pytest.mark.parametrize("outcome", ["notify", "warn", "log_only", "audit"])
def test_the_caller_lets_a_permissive_outcome_through(outcome):
    assert policy_text.caller_verdict(outcome, ["s"]) == {"verdict": "allow"}


@pytest.mark.parametrize("outcome", [None, "", "throttle", "ALLOW", "deny"])
def test_no_outcome_or_an_unknown_one_is_undecided_never_allowed(outcome):
    said = policy_text.caller_verdict(outcome, ["s"])
    assert said["verdict"] == "undecided" and said["reason"]


@pytest.mark.parametrize(
    "entities",
    [[], [{"category": "person.contact", "entity_type": "EMAIL"}], [{"entity_type": "EMAIL"}], "person.contact"],
    ids=["empty", "category-and-more", "no-category", "not-a-list"],
)
def test_entities_the_write_refuses_fail(entities):
    """The write takes an item's entities only as one entry naming only a category."""
    assert not _check(16, lambda o: o["rules"][0]["data_items"][0].__setitem__("entities", entities)).ok


_ITEM = {"entities": [{"category": "person.contact"}]}
_REFUSED_SHAPES = {
    "entities-empty": {"data_items": [{"entities": []}]},
    "entities-extra-key": {"data_items": [{"entities": [{"category": "person.contact", "x": 1}]}]},
    "entities-not-a-list": {"data_items": [{"entities": {"category": "person.contact"}}]},
    "two-items": {"data_items": [{"regulatory_tags": ["PII"]}, {"regulatory_tags": ["PHI"]}]},
    "two-destinations": {"data_destinations": [{"data_destination_types": ["github"]}] * 2},
    "items-not-a-list": {"data_items": {"regulatory_tags": ["PII"]}},
    "items-null": {"data_items": None},
    "destinations-null": {"data_destinations": None},
    "item-not-an-object": {"data_items": ["PII"]},
    "destination-not-an-object": {"data_destinations": ["github"]},
    "extra-rule-key": {"scope": [{"action_type": "send"}]},
    "extra-item-key": {"data_items": [{**_ITEM, "data_classification": "x"}]},
    "extra-destination-key": {"data_destinations": [{"data_destination_types": ["github"], "data_destination_x": 1}]},
    "lineage-other-than-transformations": {"data_lineage": {"transformations": ["RAW"], "steps": ["x"]}},
}


@pytest.mark.parametrize("name", sorted(_REFUSED_SHAPES))
def test_the_checker_refuses_exactly_the_shapes_the_write_refuses(name):
    """Review rounds 1 and 2 of fix/dg-419-review: the checker restated the write's shape by
    hand and drifted from it; it reuses the write's own check now (written.rule_shape_errors)."""
    from sentry.data_rules import written

    base = SCENARIOS[16]["expected_rules"][0]
    bad = {**copy.deepcopy(base), **_REFUSED_SHAPES[name]}
    body = {"policy": {"name": "p", "version": "v"}, "scope": {"kind": "organisation"}, "writer": "w", "rules": [bad]}
    with pytest.raises(written.WriteRefused):
        written.compose_policy(written.check_write(body, scope_kind="organisation"), [])
    assert policy_text.shape_problems(bad)
    assert not _check(16, lambda o: o["rules"].__setitem__(0, copy.deepcopy(bad))).ok


def test_the_checker_takes_the_shape_the_write_takes():
    assert policy_text.shape_problems(SCENARIOS[16]["expected_rules"][0]) == []
    assert _check(16).ok


def test_an_output_or_rules_of_the_wrong_type_fail_closed():
    assert policy_text.check_output(SCENARIOS[1], ["not", "an", "object"]).problems == ["an output is an object"]
    result = _check(1, lambda o: o.__setitem__("rules", {"R1": o["rules"][0]}))
    assert not result.ok and "the write refuses it: rules is a list" in result.problems


def test_success_requires_a_rule_the_write_takes():
    """dg#420 review 3, 9: with scenario 1's rule_id removed (or given twice), the meaning still
    matches, but dg's write refuses the rule: the checker fails it, naming the write's reason."""
    assert _check(1).ok
    result = _check(1, lambda o: o["rules"][0].pop("rule_id"))
    assert not result.ok
    assert any(p.startswith("the write refuses it: rules[0]: rule_id is 1 to 64") for p in result.problems), result

    def twice(o):
        o["rules"].append(copy.deepcopy(o["rules"][0]))

    doubled = _check(1, twice)
    assert not doubled.ok and any("rule_id given twice" in p for p in doubled.problems), doubled


def test_success_requires_the_rule_schema():
    """A rule the meaning comparison would read as expected but the rule schema refuses (an
    unknown risk level) fails too."""
    result = _check(1, lambda o: o["rules"][0]["rule_decision"].__setitem__("risk_level", "severe"))
    assert not result.ok and any("risk_level" in p for p in result.problems), result


@pytest.mark.parametrize(
    "rules",
    [lambda r: [r, "R2"], lambda r: [r, None], lambda r: {"R1": r}],
    ids=["a-string-rule", "a-null-rule", "rules-a-dict"],
)
def test_malformed_rules_fail_the_scenario_with_must_route_rather_than_crash(rules):
    """Review round 2: on scenario 42 (its access-control sentence must go to aiac),
    check_elsewhere read every rule as an object and raised, aborting check_all and the CLI."""
    assert SCENARIOS[42]["match"]["elsewhere"]["must_route"]
    result = _check(42, lambda o: o.__setitem__("rules", rules(o["rules"][0])))
    assert not result.ok and result.problems
    outputs = {"42": {**_expected_output(SCENARIOS[42]), "rules": rules(SCENARIOS[42]["expected_rules"][0])}}
    assert not policy_text.check_all({"scenarios": [SCENARIOS[42]]}, outputs)[42].ok


def test_malformed_routes_or_unclear_entries_fail_rather_than_crash():
    assert not _check(42, lambda o: o.__setitem__("elsewhere", {"text": "x"})).ok
    assert _check(42, lambda o: o["elsewhere"].append("aiac")).ok, "a stray entry beside the route is skipped"
    assert not _check(44, lambda o: o.__setitem__("unclear", {"text": "x", "reason": "r"})).ok
    assert not _check(44, lambda o: o.__setitem__("unclear", [{"text": ["a"], "reason": "r"}])).ok


def test_a_null_rules_or_unclear_fails_as_the_write_refuses_it():
    """dg#420 review 4, 9: the checker validates the types it received. Scenario 36 with
    ``rules: null`` and scenario 1 with ``unclear: null`` fail, as dg's write refuses them;
    missing ``rules`` fails too. Only ``unclear`` may be omitted, as the write allows."""
    assert _check(36).ok and _check(1).ok
    nulled = _check(36, lambda o: o.__setitem__("rules", None))
    assert not nulled.ok and "the write refuses it: rules is a list" in nulled.problems, nulled
    missing = _check(36, lambda o: o.pop("rules"))
    assert not missing.ok and "the write refuses it: rules is a list" in missing.problems, missing
    unclear = _check(1, lambda o: o.__setitem__("unclear", None))
    assert not unclear.ok
    assert 'the write refuses it: unclear is a list of {"text": …, "reason": …}' in unclear.problems, unclear
    assert _check(1, lambda o: o.pop("unclear")).ok, "an omitted unclear is the write's empty list"


def test_the_scenarios_ship_with_sentry():
    """The fixture is package data, read from the installed package; ``load_fixture`` keeps its
    path signature and, with none, reads the same file. Each call is a fresh copy."""
    shipped = policy_text.load_scenarios()
    assert len(shipped["scenarios"]) == 46
    assert sum(len(s["probes"]) for s in shipped["scenarios"]) == 111
    assert policy_text.load_fixture() == shipped
    assert policy_text.load_fixture(str(FIXTURE)) == shipped
    shipped["scenarios"].clear()
    assert len(policy_text.load_scenarios()["scenarios"]) == 46
