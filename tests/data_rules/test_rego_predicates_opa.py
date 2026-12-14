"""Sparse policy predicates must constrain real OPA decisions, at every depth (moved from dg)."""

from __future__ import annotations

import copy

import pytest

from sentry.data_rules import catalog
from sentry.data_rules.rego import EXEMPTION_AGENTS, FALLBACK_RULE_ID, compile_policy
from tests.data_rules._engine_inputs import engine_input

pytestmark = pytest.mark.opa


def _put_rule(client, *, validate=True, **predicates):
    policy = copy.deepcopy(catalog.load_rules_source())
    rule = policy["rules"][0]
    # Keep a schema-valid rule's metadata and decision, replacing its predicates.
    rule.pop("event_type")
    rule.pop("data_items")
    rule.pop("data_destinations")
    rule.update(predicates)
    policy["rules"] = [rule]
    response = client.put_policy(compile_policy(policy, validate=validate))
    assert response.status_code == 200, response.text


def _fired(client, flow):
    return client.decide({"flows": {"request": flow}}).triggered_rules


def test_destination_name_and_url_must_match_the_same_destination(opa):
    wanted = {
        "data_destination_name": "api.allowed.example",
        "data_destination_url": "https://api.allowed.example/private",
    }
    _put_rule(opa, data_destinations=[wanted])
    assert _fired(
        opa,
        {
            "data_destinations": [
                {
                    **wanted,
                    "data_destination_name": "api.other.example",
                }
            ]
        },
    ) == [FALLBACK_RULE_ID]
    assert _fired(
        opa,
        {
            "data_destinations": [
                {
                    **wanted,
                    "data_destination_url": "https://api.allowed.example/public",
                }
            ]
        },
    ) == [FALLBACK_RULE_ID]
    assert _fired(opa, {"data_destinations": [wanted]}) == ["DG-001"]
    assert _fired(
        opa,
        {
            "data_destinations": [
                {"data_destination_name": wanted["data_destination_name"]},
                {"data_destination_url": wanted["data_destination_url"]},
            ]
        },
    ) == [FALLBACK_RULE_ID]


@pytest.mark.parametrize(
    "axis,field,wanted,other",
    [
        ("data_sources", "data_source_name", "records", "other-records"),
        ("data_sources", "data_source_url", "https://records/private", "https://records/public"),
        ("data_items", "list_of_domains", ["finance"], ["person"]),
        ("data_items", "identity_bundles", ["identity_bundle"], ["other_bundle"]),
        ("entities", "entity_type", "SSN", "PHONE"),
        ("entities", "start", 0, 1),
        ("entities", "end", 11, 12),
        ("entities", "text", "123-45-6789", "987-65-4321"),
        ("entities", "domain", "person", "finance"),
        ("entities", "category", "person.govID", "finance.data"),
        ("entities", "regulatory_tags", ["PII"], ["PCI"]),
        ("entities", "data_type", "PID", "OPID"),
        ("entities", "classification_level", "RESTRICTED", "PUBLIC"),
    ],
)
def test_nested_predicates_reject_mismatched_or_missing_values(
    opa,
    axis,
    field,
    wanted,
    other,
):
    base = {"agent_name": "agent-a"} if axis == "processing_agents" else {}

    def flow(value):
        item = {**base, **value}
        if axis == "entities":
            return {"data_items": [{"entities": [item]}]}
        return {axis: [item]}

    required = flow({field: wanted})
    _put_rule(opa, **required)
    assert _fired(opa, flow({field: other})) == [FALLBACK_RULE_ID]
    assert _fired(opa, flow({})) == [FALLBACK_RULE_ID]
    assert _fired(opa, required) == ["DG-001"]
    if isinstance(wanted, list):
        # List predicates require a subset, rather than exact equality.
        assert _fired(opa, flow({field: wanted + other})) == ["DG-001"]


@pytest.mark.parametrize(
    "predicates",
    [
        {"event_type": "external_sharing"},
        {"requested_actions": ["send"]},
        {
            "data_destinations": [
                {
                    "data_destination_name": "outside.example.test",
                    "data_destination_url": "https://outside.example.test/data",
                    "data_destination_categories": ["external"],
                    "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
                }
            ]
        },
        {"data_sources": [{"data_source_name": "review-agent", "data_source_categories": ["internal"]}]},
        {"processing_agents": [{"agent_name": "review-agent"}]},
        {"accessing_user": {"username": "review-user", "user_roles": []}},
        {
            "data_items": [
                {
                    "entities": [
                        {
                            "entity_type": "SSN",
                            "start": 0,
                            "end": 11,
                            "text": "123-45-6789",
                            "domain": "finance",
                            "category": "finance.data",
                            "regulatory_tags": ["PII"],
                            "data_type": "PID",
                            "classification_level": "RESTRICTED",
                        }
                    ]
                }
            ]
        },
        {
            "data_items": [
                {
                    "classification_level": "RESTRICTED",
                    "primary_domain": "finance",
                    "regulatory_tags": ["PII"],
                    "list_of_entities": ["SSN"],
                    "list_of_domains": ["finance"],
                    "identity_bundles": ["identity_bundle"],
                }
            ]
        },
    ],
)
def test_supported_predicates_match_actual_runtime_input(opa, predicates):
    _put_rule(opa, **predicates)
    # build_opa_input for a RESTRICTED payload with one SSN finding, sent by
    # review-agent for review-user to https://outside.example.test/data.
    decision = opa.decide(engine_input("runtime_all_predicates"))
    assert decision.triggered_rules == ["DG-001"]
    assert decision.enforcement_type == "block"


def test_all_fields_of_one_entity_predicate_match_the_same_entity(opa):
    _put_rule(
        opa,
        data_items=[
            {
                "entities": [
                    {
                        "entity_type": "SSN",
                        "classification_level": "RESTRICTED",
                    }
                ]
            }
        ],
    )
    assert _fired(
        opa,
        {
            "data_items": [
                {
                    "entities": [
                        {"entity_type": "SSN", "classification_level": "PUBLIC"},
                        {"entity_type": "PHONE", "classification_level": "RESTRICTED"},
                    ]
                }
            ]
        },
    ) == [FALLBACK_RULE_ID]
    assert _fired(
        opa,
        {
            "data_items": [
                {
                    "entities": [
                        {
                            "entity_type": "SSN",
                            "classification_level": "RESTRICTED",
                        }
                    ]
                }
            ]
        },
    ) == ["DG-001"]


def test_entities_in_different_item_predicates_bind_independently(opa):
    _put_rule(
        opa,
        data_items=[
            {"entities": [{"entity_type": "SSN"}]},
            {"entities": [{"entity_type": "PHONE"}]},
        ],
    )
    assert _fired(
        opa,
        {
            "data_items": [
                {"entities": [{"entity_type": "SSN"}]},
            ]
        },
    ) == [FALLBACK_RULE_ID]
    assert _fired(
        opa,
        {
            "data_items": [
                {"entities": [{"entity_type": "SSN"}]},
                {"entities": [{"entity_type": "PHONE"}]},
            ]
        },
    ) == ["DG-001"]


def _users(*people):
    return [{"username": name, "user_roles": list(roles)} for name, roles in people]


TESTER, ADMIN, DEVELOPER = ("bob", ["tester"]), ("dave", ["admin"]), ("alice", ["developer"])


CONTRACTOR, EMPLOYEE = ("carl", ["contractor"]), ("erin", ["employee"])


@pytest.mark.parametrize(
    ("people", "fires"),
    [
        ({"accessing_user": _users(CONTRACTOR)[0]}, True),
        (
            {
                "accessing_user": {"username": "carl,erin", "user_roles": []},
                "accessing_users": _users(CONTRACTOR, EMPLOYEE),
            },
            True,
        ),
        (
            {
                "accessing_user": {"username": "erin,fred", "user_roles": ["employee"]},
                "accessing_users": _users(EMPLOYEE, ("fred", ["employee"])),
            },
            False,
        ),
        ({"accessing_user": _users(EMPLOYEE)[0]}, False),
        ({"accessing_user": {"username": "", "user_roles": ["contractor"]}}, True),
        # accessing_users, when stated, is who the flow is for, over accessing_user.
        ({"accessing_user": _users(EMPLOYEE)[0], "accessing_users": _users(EMPLOYEE, CONTRACTOR)}, True),
        ({"accessing_user": _users(CONTRACTOR)[0], "accessing_users": []}, False),
        ({}, False),
    ],
    ids=[
        "a-contractor",
        "a-contractor-and-an-employee",
        "employees-only",
        "an-employee",
        "a-contractor-with-no-name",
        "the-list-first",
        "an-empty-list",
        "nobody",
    ],
)
def test_a_role_constraint_holds_when_any_person_has_the_role(opa, people, fires):
    """A rule's own condition on the user fires as soon as anyone behind the call matches
    it (fails closed), unlike an exception, which every person must meet."""
    # The schema has a rule's accessing_user name a username too; the compiler takes
    # the roles alone, so the roles are checked alone here.
    _put_rule(opa, validate=False, accessing_user={"user_roles": ["contractor"]})
    assert _fired(opa, people) == (["DG-001"] if fires else [FALLBACK_RULE_ID])


def _two_rule_policy(client, *, mode, first, second):
    """The shipped policy's envelope with two rules from DG-001's metadata: *first* and
    *second*, each ``(rule_id, enforcement_type, predicates)``, in that catalogue order."""
    policy = copy.deepcopy(catalog.load_rules_source())
    template = policy["rules"][0]
    for field in ("event_type", "data_items", "data_destinations"):
        template.pop(field)
    rules = []
    for rule_id, enforcement, predicates in (first, second):
        rule = copy.deepcopy(template)
        rule["rule_id"] = rule_id
        rule["rule_decision"]["enforcement_type"] = enforcement
        rule.update(predicates)
        rules.append(rule)
    policy["rules"] = rules
    policy["rule_combining_mode"] = mode
    response = client.put_policy(compile_policy(policy, validate=False))
    assert response.status_code == 200, response.text


@pytest.mark.parametrize(
    ("people", "fires"),
    [
        ({"accessing_user": _users(EMPLOYEE)[0]}, True),
        (
            {
                "accessing_user": {"username": "erin,fred", "user_roles": ["employee"]},
                "accessing_users": _users(EMPLOYEE, ("fred", ["employee"])),
            },
            True,
        ),
        (
            {
                "accessing_user": {"username": "carl,erin", "user_roles": []},
                "accessing_users": _users(CONTRACTOR, EMPLOYEE),
            },
            False,
        ),
        ({"accessing_user": _users(CONTRACTOR)[0]}, False),
        ({"accessing_user": _users(EMPLOYEE)[0], "accessing_users": []}, False),
        ({}, False),
    ],
    ids=["an-employee", "employees-only", "a-contractor-and-an-employee", "a-contractor", "an-empty-list", "nobody"],
)
def test_a_permissive_rules_user_condition_holds_only_when_every_person_matches(opa, people, fires):
    _two_rule_policy(
        opa,
        mode="first_fires",
        first=("ALLOW-EMPLOYEES", "allow", {"accessing_user": {"user_roles": ["employee"]}}),
        second=("NEVER", "block", {"event_type": "never_sent"}),
    )
    assert _fired(opa, people) == (["ALLOW-EMPLOYEES"] if fires else [FALLBACK_RULE_ID])


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_a_mixed_group_cannot_reach_a_permissive_rule_ahead_of_a_block(opa, mode):
    """Under first_fires, an allow for employees placed before a block of external sharing
    would let a contractor through beside an employee if it fired for anyone. It fires
    only when every person is an employee, so the block decides."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=("ALLOW-EMPLOYEES", "allow", {"accessing_user": {"user_roles": ["employee"]}}),
        second=("BLOCK-SHARING", "block", {"event_type": "external_sharing"}),
    )
    mixed = {"event_type": "external_sharing", **_several(CONTRACTOR, EMPLOYEE)}
    decision = opa.decide({"flows": {"request": mixed}})
    assert decision.triggered_rules == ["BLOCK-SHARING"]
    assert decision.enforcement_type == "block"
    employees = {"event_type": "external_sharing", **_several(EMPLOYEE, ("fred", ["employee"]))}
    decision = opa.decide({"flows": {"request": employees}})
    assert decision.triggered_rules == ["ALLOW-EMPLOYEES", "BLOCK-SHARING"]
    assert decision.enforcement_type == ("allow" if mode == "first_fires" else "block")


def test_a_restrictive_rules_user_condition_fires_for_a_mixed_group_under_first_fires(opa):
    _two_rule_policy(
        opa,
        mode="first_fires",
        first=("BLOCK-CONTRACTORS", "require_approval", {"accessing_user": {"user_roles": ["contractor"]}}),
        second=("ALLOW-SHARING", "allow", {"event_type": "external_sharing"}),
    )
    decision = opa.decide({"flows": {"request": {"event_type": "external_sharing", **_several(CONTRACTOR, EMPLOYEE)}}})
    assert decision.triggered_rules == ["ALLOW-SHARING", "BLOCK-CONTRACTORS"]
    assert decision.enforcement_type == "require_approval"
    decision = opa.decide({"flows": {"request": {"event_type": "external_sharing", **_several(EMPLOYEE)}}})
    assert decision.triggered_rules == ["ALLOW-SHARING"]
    assert decision.enforcement_type == "allow"


def _several(*people):
    return {
        "accessing_user": {"username": ",".join(sorted(n for n, _ in people)), "user_roles": []},
        "accessing_users": _users(*people),
    }


def test_a_username_constraint_holds_when_that_person_is_among_the_people(opa):
    _put_rule(opa, accessing_user={"username": "bob", "user_roles": ["tester"]})
    assert _fired(opa, {"accessing_user": _users(TESTER)[0]}) == ["DG-001"]
    assert _fired(opa, _several(TESTER, DEVELOPER)) == ["DG-001"]
    assert _fired(opa, _several(ADMIN, DEVELOPER)) == [FALLBACK_RULE_ID]
    # One person must meet the whole condition: bob without tester, beside a tester, is not it.
    assert _fired(opa, _several(("bob", ["developer"]), ("alice", ["tester"]))) == [FALLBACK_RULE_ID]


@pytest.mark.parametrize(
    ("people", "met"),
    [
        ({"accessing_user": _users(TESTER)[0]}, True),
        (
            {"accessing_user": {"username": "bob,dave", "user_roles": []}, "accessing_users": _users(TESTER, ADMIN)},
            True,
        ),
        (
            {
                "accessing_user": {"username": "alice,bob,dave", "user_roles": []},
                "accessing_users": _users(TESTER, ADMIN, DEVELOPER),
            },
            False,
        ),
        ({"accessing_user": _users(TESTER)[0], "accessing_users": _users(TESTER, DEVELOPER)}, False),
        ({"accessing_user": _users(TESTER)[0], "accessing_users": []}, False),
        ({"accessing_users": _users(ADMIN)}, True),
        ({}, False),
    ],
    ids=[
        "a-tester",
        "a-tester-and-an-admin",
        "one-holds-none",
        "the-list-first",
        "an-empty-list",
        "the-list-alone",
        "nobody",
    ],
)
def test_an_exception_for_roles_is_met_when_every_person_holds_one(opa, people, met):
    _put_rule(opa, event_type="external_sharing", unless={"accessing_user_roles": ["tester", "admin"]})
    fired = _fired(opa, {"event_type": "external_sharing", **people})
    assert fired == ([FALLBACK_RULE_ID] if met else ["DG-001"])


# --- an exception for roles, read the stricter way for what the rule asks for ----------------

_PEOPLE_CASES = [
    ({"accessing_user": _users(CONTRACTOR)[0]}, "contractor"),
    ({"accessing_user": _users(EMPLOYEE)[0]}, "employee"),
    (_several(CONTRACTOR, EMPLOYEE), "mixed"),
    (_several(CONTRACTOR, ("cora", ["contractor"])), "contractors"),
    (_several(EMPLOYEE, ("fred", ["employee"])), "employees"),
    ({}, "nobody"),
    ({"accessing_user": _users(EMPLOYEE)[0], "accessing_users": []}, "an-empty-list"),
]


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
@pytest.mark.parametrize(("people", "who"), _PEOPLE_CASES, ids=[who for _, who in _PEOPLE_CASES])
def test_a_permissive_rules_exception_is_met_when_any_person_holds_a_role(opa, mode, people, who):
    """ "Allow unless contractor": one contractor cancels it, beside anyone; and nobody
    cancels it too (who is behind the call is not known), so it never fails open."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=(
            "ALLOW-SHARING",
            "allow",
            {"event_type": "external_sharing", "unless": {"accessing_user_roles": ["contractor"]}},
        ),
        second=("NEVER", "block", {"event_type": "never_sent"}),
    )
    fires = who in ("employee", "employees")
    assert _fired(opa, {"event_type": "external_sharing", **people}) == (
        ["ALLOW-SHARING"] if fires else [FALLBACK_RULE_ID]
    )


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
@pytest.mark.parametrize(("people", "who"), _PEOPLE_CASES, ids=[who for _, who in _PEOPLE_CASES])
def test_a_restrictive_rules_exception_is_met_only_when_every_person_holds_a_role(opa, mode, people, who):
    """ "Block unless contractor" (roles reversed, to use the same people): met only when
    every person is a contractor; nobody does not meet it, so the block applies."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=(
            "BLOCK-SHARING",
            "block",
            {"event_type": "external_sharing", "unless": {"accessing_user_roles": ["contractor"]}},
        ),
        second=("NEVER", "allow", {"event_type": "never_sent"}),
    )
    met = who in ("contractor", "contractors")
    assert _fired(opa, {"event_type": "external_sharing", **people}) == (
        [FALLBACK_RULE_ID] if met else ["BLOCK-SHARING"]
    )


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_one_contractor_cancels_an_allow_unless_contractor_ahead_of_a_block(opa, mode):
    """Under first_fires, an "allow unless contractor" placed before a block would let a
    contractor through beside an employee if the exception needed every person. It needs
    any one, so the block decides."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=(
            "ALLOW-SHARING",
            "allow",
            {"event_type": "external_sharing", "unless": {"accessing_user_roles": ["contractor"]}},
        ),
        second=("BLOCK-SHARING", "block", {"event_type": "external_sharing"}),
    )
    decision = opa.decide({"flows": {"request": {"event_type": "external_sharing", **_several(CONTRACTOR, EMPLOYEE)}}})
    assert decision.triggered_rules == ["BLOCK-SHARING"]
    assert decision.enforcement_type == "block"
    decision = opa.decide({"flows": {"request": {"event_type": "external_sharing", **_several(EMPLOYEE)}}})
    assert decision.triggered_rules == ["ALLOW-SHARING", "BLOCK-SHARING"]
    assert decision.enforcement_type == ("allow" if mode == "first_fires" else "block")


def _people_of(people):
    """The flow's people fields, as :func:`sentry.data_rules.opa_input.build_opa_input`
    states them for *people* (each a ``{"username", "roles"}``)."""
    from sentry.data_rules.opa_input import _people_fields

    return _people_fields(None, people)


ALICE_TWICE = [{"username": "alice", "roles": ["employee"]}, {"username": "alice", "roles": ["contractor"]}]


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_a_username_given_twice_cancels_an_allow_unless_contractor_when_either_entry_is_a_contractor(opa, mode):
    """Review round 3: alice given as an employee and as a contractor was merged into one
    alice holding neither (the roles both entries hold), so "allow unless contractor"
    allowed. Each entry is a person, so the contractor among them cancels it."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=(
            "ALLOW-SHARING",
            "allow",
            {"event_type": "external_sharing", "unless": {"accessing_user_roles": ["contractor"]}},
        ),
        second=("NEVER", "block", {"event_type": "never_sent"}),
    )
    people = _people_of(ALICE_TWICE)
    assert people["accessing_user"] == {"username": "alice", "user_roles": []}
    assert _fired(opa, {"event_type": "external_sharing", **people}) == [FALLBACK_RULE_ID]
    employee_twice = _people_of([ALICE_TWICE[0], ALICE_TWICE[0]])  # an exact duplicate is one person
    assert "accessing_users" not in employee_twice
    assert _fired(opa, {"event_type": "external_sharing", **employee_twice}) == ["ALLOW-SHARING"]


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_a_username_given_twice_meets_a_block_unless_contractor_only_when_every_entry_is_one(opa, mode):
    _two_rule_policy(
        opa,
        mode=mode,
        first=(
            "BLOCK-SHARING",
            "block",
            {"event_type": "external_sharing", "unless": {"accessing_user_roles": ["contractor"]}},
        ),
        second=("NEVER", "allow", {"event_type": "never_sent"}),
    )
    assert _fired(opa, {"event_type": "external_sharing", **_people_of(ALICE_TWICE)}) == ["BLOCK-SHARING"]


@pytest.mark.parametrize("enforcement", ["block", "allow"])
@pytest.mark.parametrize(
    "unless",
    [{"accessing_user_roles": []}, {"processing_agents": []}, {"accessing_user_roles": [], "processing_agents": []}],
    ids=["no-roles", "no-agents", "neither"],
)
def test_an_exception_with_only_empty_lists_is_no_exception_in_opa(opa, unless, enforcement):
    """Review round 3: the rule negated an exception function only a non-empty list
    defines, so OPA refused the policy. It is no exception: the rule fires for anyone."""
    _two_rule_policy(
        opa,
        mode="most_restrictive",
        first=("SHARING", enforcement, {"event_type": "external_sharing", "unless": unless}),
        second=("NEVER", "block", {"event_type": "never_sent"}),
    )
    for people in ({"accessing_user": _users(TESTER)[0]}, {}):
        flow = {"event_type": "external_sharing", "processing_agents": [{"agent_name": "a"}], **people}
        assert _fired(opa, flow) == ["SHARING"]


# --- an exception for agents, read the stricter way for what the rule asks for ---------------

SUPPORT, REVIEW = {"agent_name": "support-bot"}, {"agent_name": "review-bot"}
_AGENT_CASES = [
    ({"processing_agents": [SUPPORT]}, "support"),
    ({"processing_agents": [REVIEW]}, "review"),
    ({"processing_agents": [SUPPORT, REVIEW]}, "mixed"),
    ({"processing_agents": [SUPPORT, {"agent_name": "support-bot-2"}]}, "supports"),
    ({"processing_agents": []}, "an-empty-list"),
    ({}, "no-agent"),
]
_LISTED = ["support-bot", "support-bot-2"]


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
@pytest.mark.parametrize(("agents", "who"), _AGENT_CASES, ids=[who for _, who in _AGENT_CASES])
def test_a_permissive_rules_exception_is_met_when_any_agent_is_listed(opa, mode, agents, who):
    """ "Allow unless the support agent": the support agent among the agents cancels it, and
    no agent cancels it too, so it never fails open."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=("ALLOW-SHARING", "allow", {"event_type": "external_sharing", "unless": {"processing_agents": _LISTED}}),
        second=("NEVER", "block", {"event_type": "never_sent"}),
    )
    fires = who == "review"
    assert _fired(opa, {"event_type": "external_sharing", **agents}) == (
        ["ALLOW-SHARING"] if fires else [FALLBACK_RULE_ID]
    )


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
@pytest.mark.parametrize(("agents", "who"), _AGENT_CASES, ids=[who for _, who in _AGENT_CASES])
def test_a_restrictive_rules_exception_is_met_only_when_every_agent_is_listed(opa, mode, agents, who):
    """ "Block unless the support agent": met only when every agent is listed; no agent does
    not meet it, so the block applies."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=("BLOCK-SHARING", "block", {"event_type": "external_sharing", "unless": {"processing_agents": _LISTED}}),
        second=("NEVER", "allow", {"event_type": "never_sent"}),
    )
    met = who in ("support", "supports")
    assert _fired(opa, {"event_type": "external_sharing", **agents}) == (
        [FALLBACK_RULE_ID] if met else ["BLOCK-SHARING"]
    )


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_the_support_agent_among_the_agents_cancels_an_allow_ahead_of_a_block(opa, mode):
    _two_rule_policy(
        opa,
        mode=mode,
        first=("ALLOW-SHARING", "allow", {"event_type": "external_sharing", "unless": {"processing_agents": _LISTED}}),
        second=("BLOCK-SHARING", "block", {"event_type": "external_sharing"}),
    )
    decision = opa.decide(
        {"flows": {"request": {"event_type": "external_sharing", "processing_agents": [SUPPORT, REVIEW]}}}
    )
    assert decision.triggered_rules == ["BLOCK-SHARING"] and decision.enforcement_type == "block"
    decision = opa.decide({"flows": {"request": {"event_type": "external_sharing", "processing_agents": [REVIEW]}}})
    assert decision.triggered_rules == ["ALLOW-SHARING", "BLOCK-SHARING"]
    assert decision.enforcement_type == ("allow" if mode == "first_fires" else "block")


# The exception reads the verified agents (EXEMPTION_AGENTS) when the flow states them: an
# agent named in processing_agents only to select its restrictive rules (dg's held call to a
# callee named by its Service host, verified as "(unknown)") never meets an exception.
_UNVERIFIED_SUPPORT = {"processing_agents": [SUPPORT], EXEMPTION_AGENTS: [{"agent_name": "(unknown)"}]}


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_an_unverified_agent_never_meets_a_restrictive_rules_exception(opa, mode):
    """ "Block unless the support agent", for a flow whose support agent is a stand-in: the
    block applies (it would not, read against processing_agents alone)."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=("BLOCK-SHARING", "block", {"event_type": "external_sharing", "unless": {"processing_agents": _LISTED}}),
        second=("NEVER", "allow", {"event_type": "never_sent"}),
    )
    assert _fired(opa, {"event_type": "external_sharing", "processing_agents": [SUPPORT]}) == [FALLBACK_RULE_ID]
    assert _fired(opa, {"event_type": "external_sharing", **_UNVERIFIED_SUPPORT}) == ["BLOCK-SHARING"]
    # The verified agents alone decide the exception: verified as the support agent, it is met.
    verified = {"processing_agents": [SUPPORT], EXEMPTION_AGENTS: [SUPPORT]}
    assert _fired(opa, {"event_type": "external_sharing", **verified}) == [FALLBACK_RULE_ID]


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_an_unverified_agent_still_selects_its_own_restrictive_rules(opa, mode):
    """A callee-scoped block (its agent policy: the agent in the rule's processing_agents)
    fires for the stand-in, whatever the verified agents are; and a callee-scoped block with
    an exception for that same agent is not exempted by the stand-in."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=("AGENT-BLOCK", "block", {"event_type": "external_sharing", "processing_agents": [SUPPORT]}),
        second=(
            "AGENT-BLOCK-UNLESS",
            "block",
            {
                "event_type": "external_sharing",
                "processing_agents": [SUPPORT],
                "unless": {"processing_agents": _LISTED},
            },
        ),
    )
    assert _fired(opa, {"event_type": "external_sharing", **_UNVERIFIED_SUPPORT}) == [
        "AGENT-BLOCK",
        "AGENT-BLOCK-UNLESS",
    ]


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_an_unverified_agent_never_cancels_nor_meets_a_permissive_rules_exception_by_its_name(opa, mode):
    """ "Allow unless the support agent": read against the verified agents, so the stand-in's
    name neither cancels it nor is required; an empty verified list meets it (no agent known:
    the permission does not apply)."""
    _two_rule_policy(
        opa,
        mode=mode,
        first=("ALLOW-SHARING", "allow", {"event_type": "external_sharing", "unless": {"processing_agents": _LISTED}}),
        second=("NEVER", "block", {"event_type": "never_sent"}),
    )
    assert _fired(opa, {"event_type": "external_sharing", **_UNVERIFIED_SUPPORT}) == ["ALLOW-SHARING"]
    none_verified = {"processing_agents": [REVIEW], EXEMPTION_AGENTS: []}
    assert _fired(opa, {"event_type": "external_sharing", **none_verified}) == [FALLBACK_RULE_ID]
