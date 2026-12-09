"""Sparse policy predicates must constrain real OPA decisions, at every depth (moved from dg)."""

from __future__ import annotations

import copy

import pytest

from sentry.data_rules import catalog
from sentry.data_rules.rego import FALLBACK_RULE_ID, compile_policy
from tests.data_rules._opa import engine_input

pytestmark = pytest.mark.opa


def _put_rule(client, **predicates):
    policy = copy.deepcopy(catalog.load_rules_source())
    rule = policy["rules"][0]
    # Keep a schema-valid rule's metadata and decision, replacing its predicates.
    rule.pop("event_type")
    rule.pop("data_items")
    rule.pop("data_destinations")
    rule.update(predicates)
    policy["rules"] = [rule]
    response = client.put_policy(compile_policy(policy))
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
    # dg's build_opa_input for a RESTRICTED payload with one SSN finding, sent by
    # review-agent for review-user to https://outside.example.test/data; frozen in
    # fixtures/engine_inputs.json.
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
