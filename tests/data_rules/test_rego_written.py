"""Rules written from a policy's text (issue #394, docs/policy-text-rules.md).

The shape of the Rego a written rule compiles to: lists read "any of", the
destination types and trust, the payload's state and ``unless``. Whether it
decides as the contract says is ``test_policy_text_scenarios.py``'s job, in
a real OPA; the cases there are the reviewed scenarios.
"""

from __future__ import annotations

from typing import Any

import pytest

from sentry.data_rules import catalog
from sentry.data_rules.rego import compile_policy

_DECISION = {
    "risk_level": "high",
    "enforcement_type": "block",
    "allowed_actions": [],
    "explanation": "s",
    "confidence": 1.0,
}


def _policy(*rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "runtime_enforcement_mode": {"unknown_behavior_enforcement_type": "allow"},
        "rule_combining_mode": "most_restrictive",
        "rules": list(rules),
    }


def _written(rule_id: str = "org/R1", **fields: Any) -> dict[str, Any]:
    return {"rule_id": rule_id, "source_text": "s", "rule_decision": dict(_DECISION), **fields}


def _compile(*rules: dict[str, Any]) -> str:
    return compile_policy(_policy(*rules), validate=False)


def test_a_written_rules_lists_read_any_of_their_values() -> None:
    rego = _compile(
        _written(
            data_items=[{"list_of_entities": ["PCN", "CVV"], "regulatory_tags": ["PII"]}],
            data_destinations=[
                {"data_destination_categories": ["external", "public"], "data_destination_types": ["github"]}
            ],
        )
    )
    assert 'count([e | some e in ["PCN", "CVV"]; e in _org_R1_item_0.list_of_entities]) > 0' in rego
    assert 'count([t | some t in ["PII"]; t in _org_R1_item_0.regulatory_tags]) > 0' in rego
    assert 'count([c | some c in ["external", "public"]; c in _org_R1_dest_0.data_destination_categories]) > 0' in rego
    assert 'count([y | some y in ["github"]; y in _org_R1_dest_0.data_destination_types]) > 0' in rego
    assert "every " not in rego.split("_rule_decisions")[0]


def test_a_shipped_rules_lists_still_read_all_of_their_values() -> None:
    rule = {"rule_id": "DG-9", "rule_decision": dict(_DECISION), "data_items": [{"list_of_entities": ["PN", "SSN"]}]}
    assert 'every e in ["PN", "SSN"] { e in _DG_9_item_0.list_of_entities }' in _compile(rule)


def test_the_shipped_catalogue_compiles_as_it_did() -> None:
    """No shipped rule carries source_text, so none takes the any-of reading
    (the golden file in test_rego_golden.py pins the whole module)."""
    assert not any("source_text" in rule for rule in catalog.load_rules_source()["rules"])


def test_the_trust_category_is_an_equality_clause() -> None:
    rego = _compile(_written(data_destinations=[{"data_destination_trust_level_category": "UNTRUSTED"}]))
    assert '_org_R1_dest_0.data_destination_trust_level_category == "UNTRUSTED"' in rego


def test_the_payload_state_defaults_to_raw() -> None:
    rego = _compile(_written(data_lineage={"transformations": ["RAW"]}))
    assert (
        'count([x | some x in ["RAW"]; x in object.get(flow, ["data_lineage", "transformations"], ["RAW"])]) > 0'
    ) in rego


def test_unless_compiles_to_a_function_the_rule_negates() -> None:
    rego = _compile(_written(unless={"accessing_user_roles": ["tester"], "processing_agents": ["support-bot"]}))
    assert "not _unless_0(flow)" in rego
    assert rego.count("_unless_0(flow) if {") == 2
    assert 'count([r | some r in p.user_roles; r in ["tester"]]) > 0' in rego
    assert 'every a in exempting { a.agent_name in ["support-bot"] }' in rego


def test_each_rules_exception_is_its_own_function() -> None:
    rego = _compile(
        _written("org/R1", unless={"processing_agents": ["a"]}), _written("org/R2", unless={"processing_agents": ["b"]})
    )
    assert "not _unless_0(flow)" in rego and "not _unless_1(flow)" in rego


def test_a_role_constraint_compiles() -> None:
    rego = _compile(_written(accessing_user={"user_roles": ["tester", "qa"]}))
    assert 'some p in _people\n    count([r | some r in ["tester", "qa"]; r in p.user_roles]) > 0' in rego


def test_unless_reads_every_person_the_flow_names() -> None:
    rego = _compile(_written(unless={"accessing_user_roles": ["tester", "admin"]}))
    assert (
        "_unless_0(flow) if {\n"
        '    people := object.get(flow, "accessing_users", [u | u := flow.accessing_user])\n'
        "    count(people) > 0\n"
        '    every p in people { count([r | some r in p.user_roles; r in ["tester", "admin"]]) > 0 }\n'
        "}"
    ) in rego


@pytest.mark.parametrize("enforcement", ["allow", "log_only", "audit", "notify", "warn"])
def test_a_permissive_rules_exception_for_roles_is_met_when_any_person_holds_one_or_nobody_is_named(
    enforcement,
) -> None:
    rule = _written(unless={"accessing_user_roles": ["contractor"]})
    rule["rule_decision"] = {**rule["rule_decision"], "enforcement_type": enforcement}
    rego = _compile(rule)
    people = '    people := object.get(flow, "accessing_users", [u | u := flow.accessing_user])\n'
    assert f"_unless_0(flow) if {{\n{people}    count(people) == 0\n}}" in rego
    assert (
        f"_unless_0(flow) if {{\n{people}    some p in people\n"
        '    count([r | some r in p.user_roles; r in ["contractor"]]) > 0\n}'
    ) in rego
    assert "every p in people" not in rego


@pytest.mark.parametrize("enforcement", ["block", "mask", "require_approval", "quarantine", "new", None])
def test_a_restrictive_or_unknown_rules_exception_for_roles_is_met_only_when_every_person_holds_one(
    enforcement,
) -> None:
    rule = _written(unless={"accessing_user_roles": ["tester"]})
    rule["rule_decision"] = {**rule["rule_decision"], "enforcement_type": enforcement}
    rego = _compile(rule)
    assert "    count(people) > 0\n    every p in people {" in rego
    assert "count(people) == 0" not in rego and "some p in people" not in rego


@pytest.mark.parametrize("enforcement", ["allow", "log_only", "audit", "notify", "warn"])
def test_a_permissive_rules_exception_for_agents_is_met_when_any_agent_is_listed_or_none_is_named(
    enforcement,
) -> None:
    rule = _written(unless={"processing_agents": ["support-bot"]})
    rule["rule_decision"] = {**rule["rule_decision"], "enforcement_type": enforcement}
    rego = _compile(rule)
    named = 'object.get(flow, "verified_processing_agents", object.get(flow, "processing_agents", []))'
    assert f"_unless_0(flow) if {{\n    count({named}) == 0\n}}" in rego
    assert f'_unless_0(flow) if {{\n    some a in {named}\n    a.agent_name in ["support-bot"]\n}}' in rego
    assert "every a in" not in rego


@pytest.mark.parametrize("enforcement", ["block", "mask", "require_approval", "quarantine", "new", None])
def test_a_restrictive_or_unknown_rules_exception_for_agents_is_met_only_when_every_agent_is_listed(
    enforcement,
) -> None:
    rule = _written(unless={"processing_agents": ["support-bot"]})
    rule["rule_decision"] = {**rule["rule_decision"], "enforcement_type": enforcement}
    rego = _compile(rule)
    assert (
        "_unless_0(flow) if {\n"
        '    exempting := object.get(flow, "verified_processing_agents", object.get(flow, "processing_agents", []))\n'
        "    count(exempting) > 0\n"
        '    every a in exempting { a.agent_name in ["support-bot"] }\n}'
    ) in rego
    assert "some a in" not in rego


@pytest.mark.parametrize("unless", [{"agents": ["a"]}])
def test_an_unknown_exception_part_is_refused(unless) -> None:
    with pytest.raises(NotImplementedError, match="unless.agents"):
        _compile(_written(unless=unless))


@pytest.mark.parametrize(
    "unless",
    [{"accessing_user_roles": []}, {"processing_agents": []}, {"accessing_user_roles": [], "processing_agents": []}],
    ids=["no-roles", "no-agents", "neither"],
)
def test_an_exception_with_only_empty_lists_is_no_exception(unless) -> None:
    # Review round 3: the rule called _unless_0, which only a non-empty list defines.
    rego = _compile(_written(unless=unless))
    assert "_unless_0" not in rego
    assert rego == _compile(_written())


def test_an_unknown_exception_part_beside_empty_lists_is_still_refused() -> None:
    with pytest.raises(NotImplementedError, match="unless.agents"):
        _compile(_written(unless={"accessing_user_roles": [], "agents": ["a"]}))


@pytest.mark.parametrize(
    "fields,path",
    [
        ({"data_items": [{"list_of_entities": []}]}, "data_items[0].list_of_entities"),
        ({"data_items": [{"entities": [{"category": "x", "regulatory_tags": []}]}]}, "entities[0].regulatory_tags"),
        ({"data_items": []}, "data_items"),
        ({"data_items": [{"entities": []}]}, "data_items[0].entities"),
        ({"data_destinations": [{"data_destination_types": []}]}, "data_destinations[0].data_destination_types"),
        ({"data_lineage": {"transformations": []}}, "data_lineage.transformations"),
        ({"accessing_user": {"user_roles": []}}, "accessing_user.user_roles"),
        ({"processing_agents": []}, "processing_agents"),
    ],
)
def test_an_empty_list_in_a_written_rule_is_refused_without_the_schema_check(fields, path) -> None:
    # Review round 6, finding 2: under validate=False the compiler refuses it too,
    # never compiling a rule that never fires (an any-of of no values).
    with pytest.raises(ValueError, match=r"empty list at .*" + path.replace("[", r"\[").replace("]", r"\]")):
        _compile(_written(**fields))


def test_a_shipped_rule_keeps_its_empty_lists() -> None:
    # A shipped rule reads "all of": every value of no values holds, no condition.
    rule = {"rule_id": "DG-9", "rule_decision": dict(_DECISION), "data_items": [{"list_of_entities": []}]}
    assert "every e in [] {" in compile_policy(_policy(rule), validate=False)


def _reversed_keys(value: Any) -> Any:
    """*value* with every object's keys in reverse order, at any depth (what a store that
    reorders keys, Postgres's JSONB, hands back)."""
    if isinstance(value, dict):
        return {key: _reversed_keys(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [_reversed_keys(v) for v in value]
    return value


def test_a_written_rule_compiles_to_the_same_text_whatever_its_key_order():
    """dg#419 re-review: the watcher compares OPA's policy with the stored one by its text, so
    a rule read back from JSONB, its keys reordered, must compile to the text it was published
    as."""
    rule = _written(
        data_items=[{"list_of_entities": ["EMAIL"], "regulatory_tags": ["PII"]}],
        data_destinations=[{"data_destination_types": ["github"], "data_destination_categories": ["external"]}],
        processing_agents=[{"agent_name": "ns:bot"}],
        unless={"accessing_user_roles": ["tester"], "processing_agents": ["ns:other"]},
    )
    rule["rule_decision"]["reason_code"] = "x"
    assert _compile(rule) == _compile(_reversed_keys(rule))


def test_every_decision_states_each_fired_rules_origin() -> None:
    """dg#420 review 3, 12: a rule's origin is its rule_origin (an operator's when it states
    none), and every decision states it for each fired rule; the fallback states none."""
    rego = _compile(_written(rule_origin="written"), {"rule_id": "org/legacy", "rule_decision": dict(_DECISION)})
    assert '_rule_origins := {"org/R1": "written"}' in rego
    assert '"rule_origins": {id: object.get(_rule_origins, id, "operator") | some id in ids}' in rego
    assert '"rule_origins": {}' in rego  # the fallback


def test_a_written_rules_origin_is_compiled_as_metadata_not_a_condition() -> None:
    plain = _compile(_written())
    stated = _compile(_written(rule_origin="written"))
    assert plain.split("_rule_decisions")[0] == stated.split("_rule_decisions")[0]


def _revisions(rego: str) -> set[str]:
    import re

    return set(re.findall(r'"policy_revision": "([0-9a-f]{32})"', rego))


def test_two_policies_with_one_version_state_two_revisions() -> None:
    """dg#420 review 3, 3: a writer may replace its rules and keep its policy's name and
    version; the revision every decision states (the fallback's and the combined one's) is
    the compiled module's, so it differs."""
    one = compile_policy({**_policy(_written()), "version": "Test@v1"}, validate=False)
    other = compile_policy({**_policy(_written(event_type="external_sharing")), "version": "Test@v1"}, validate=False)
    assert len(_revisions(one)) == 1 and len(_revisions(other)) == 1
    assert _revisions(one) != _revisions(other)
    assert one.count(next(iter(_revisions(one)))) == 2  # the fallback and the combined decision
    assert compile_policy({**_policy(_written()), "version": "Test@v1"}, validate=False) == one
    assert "@@policy_revision@@" not in one


def test_a_sentence_quoting_the_revision_key_is_left_as_written() -> None:
    said = 'x "policy_revision": "@@policy_revision@@" y'
    rego = _compile(_written(source_text=said))
    assert json_lit(said) in rego


def json_lit(value: str) -> str:
    import json

    return json.dumps(value)


def test_the_revision_helper_reproduces_the_revision_a_compiled_module_states() -> None:
    """dg#420 review 4, 5: ``policy_revision`` of the module as compiled is the revision its
    decisions report, for the shipped catalogue and for a written policy."""
    from sentry.data_rules.compile import compile_bundle
    from sentry.data_rules.rego import policy_revision

    shipped = compile_bundle()
    assert _revisions(shipped) == {policy_revision(shipped)}
    written = _compile(_written())
    assert _revisions(written) == {policy_revision(written)}


def test_a_rule_named_policy_revision_keeps_its_sentence_in_the_revision() -> None:
    """dg#420 review 5, 6: only the revision metadata the compiler inserts is normalised. A rule
    whose id is ``policy_revision`` puts ``"policy_revision": "<its sentence>"`` in the
    explanation map; a digest-shaped sentence there is the operator's content, so editing it
    changes the revision, and the sentence is compiled as written."""
    from sentry.data_rules.rego import policy_revision

    said, edited = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
    one = _compile(_written("policy_revision", source_text=said))
    other = _compile(_written("policy_revision", source_text=edited))
    assert f'"policy_revision": {json_lit(said)}' in one
    assert f'"policy_revision": {json_lit(edited)}' in other
    assert policy_revision(one) != policy_revision(other)
    assert len(_revisions(one) - {said}) == 1 and policy_revision(one) in _revisions(one)
    assert one.count(policy_revision(one)) == 2  # the fallback and the combined decision


def test_a_rule_named_policy_revision_quoting_the_placeholder_is_left_as_written() -> None:
    """dg#420 review 5, 6: the placeholder as a rule's sentence is not a revision to fill."""
    rego = _compile(_written("policy_revision", source_text="@@policy_revision@@"))
    assert '"policy_revision": "@@policy_revision@@"' in rego
    assert len(_revisions(rego)) == 1
