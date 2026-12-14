"""Tests for OPA's input and the pure functions around it (dg issue #101), moved from
dg's ``tests/risk/engine/test_utils.py``.

``sentry.data_rules.opa_input`` holds the risk semantics as plain functions over plain
dataclasses — no Postgres, no HTTP. Everything here is in-process and deterministic:
severity-max ranking (reusing ``sentry.severity.RISK_LEVEL_ORDER``/``ENFORCEMENT_ORDER``),
``legs_evidenced`` derivation, the ``classification_summary`` JSONB shape, confidence
quantization to ``NUMERIC(4,3)``, the idempotency fingerprint and ``build_opa_input``.

dg read the internal-host patterns from ``RISK_INTERNAL_URL_WHITELIST_PATTERNS`` (and its
tests monkeypatched ``utils.INTERNAL_URL_WHITELIST_PATTERNS``); here the caller builds the
catalogue with its patterns and passes it.
"""

from __future__ import annotations

from decimal import Decimal

import jsonschema
import pytest

from sentry.classification import Verdict
from sentry.data_rules import destinations, labels, opa_input
from sentry.data_rules.opa_input import LegEvidence
from tests.data_rules._schemas import opa_input_validator as _opa_input_validator

# The operator's shipped entries and no internal-host pattern: dg's default
# (RISK_INTERNAL_URL_WHITELIST_PATTERNS unset).
CATALOGUE = destinations.default_catalogue()


def _fingerprint(*args, catalogue: destinations.Catalogue = CATALOGUE, **kwargs) -> str:
    return opa_input.fingerprint(*args, catalogue=catalogue, **kwargs)


def _leg(leg_type: str, *, payload_hash: str | None = "h1") -> LegEvidence:
    return LegEvidence(leg_type=leg_type, payload_hash=payload_hash)


def _finding(**overrides) -> dict:
    defaults = dict(
        entity_type="SSN",
        start=0,
        end=11,
        text="123-45-6789",
        domain="finance",
        category="finance.data",
        regulatory_tags=["PII"],
        identifier_type="PID",
        sensitivity_level="RESTRICTED",
        is_personalized=False,
    )
    defaults.update(overrides)
    return defaults


def _verdict(**overrides) -> Verdict:
    defaults = dict(
        sensitivity_level="RESTRICTED",
        regulatory_tags=["PII"],
        contains_identity_bundle=False,
        is_personalized=False,
        primary_domain="finance",
        findings=[_finding(), _finding(entity_type="PN", identifier_type="NON_ID")],
        model_version=1,
    )
    defaults.update(overrides)
    return Verdict(**defaults)


# --- severity_max --------------------------------------------------------------


def test_severity_max_picks_more_severe_of_two_risk_levels():
    assert opa_input.severity_max("high", "low", order=opa_input.RISK_LEVEL_ORDER) == "high"
    assert opa_input.severity_max("low", "critical", order=opa_input.RISK_LEVEL_ORDER) == "critical"


def test_severity_max_is_order_independent():
    a = opa_input.severity_max("medium", "high", order=opa_input.RISK_LEVEL_ORDER)
    b = opa_input.severity_max("high", "medium", order=opa_input.RISK_LEVEL_ORDER)
    assert a == b == "high"


def test_severity_max_equal_values_returns_that_value():
    assert opa_input.severity_max("high", "high", order=opa_input.RISK_LEVEL_ORDER) == "high"


def test_severity_max_an_unknown_risk_level_is_as_severe_as_critical():
    """Review round 5: a risk level the order does not rank (a novel OPA-sourced string)
    used to rank least severe, so any known level beat it. It now fails closed: as severe
    as critical (a known critical is kept on the tie), never raising."""
    order = opa_input.RISK_LEVEL_ORDER
    for known in ("high", "medium", "low", "none"):
        assert opa_input.severity_max(known, "totally-unknown", order=order) == "totally-unknown", known
        assert opa_input.severity_max("totally-unknown", known, order=order) == "totally-unknown", known
    assert opa_input.severity_max("critical", "totally-unknown", order=order) == "critical"
    assert opa_input.severity_max("totally-unknown", "critical", order=order) == "critical"
    assert opa_input.severity_max("totally-unknown", "totally-unknown", order=order) == "totally-unknown"


def test_severity_max_an_unknown_enforcement_type_is_restrictive():
    order = opa_input.ENFORCEMENT_ORDER
    for permissive in ("notify", "warn", "log_only", "audit", "allow"):
        assert opa_input.severity_max(permissive, "teleport", order=order) == "teleport", permissive
        assert opa_input.severity_max("teleport", permissive, order=order) == "teleport", permissive
    for restrictive in ("block", "redact", "escalate"):
        assert opa_input.severity_max("teleport", restrictive, order=order) == restrictive, restrictive


@pytest.mark.parametrize("as_given", [list, tuple], ids=["a-list", "an-equal-tuple"])
def test_severity_max_fails_closed_on_an_order_given_by_value(as_given):
    # Review round 6, finding 8: only the built-in tuple itself failed closed; the same
    # order as a list ranked an unknown value last, so allow beat an unknown type.
    enforcement, risk = as_given(opa_input.ENFORCEMENT_ORDER), as_given(opa_input.RISK_LEVEL_ORDER)
    assert opa_input.severity_max("allow", "teleport", order=enforcement) == "teleport"
    assert opa_input.severity_max("teleport", "block", order=enforcement) == "block"
    assert opa_input.severity_max("low", "novel", order=risk) == "novel"
    assert opa_input.severity_max("critical", "novel", order=risk) == "critical"
    assert opa_input.severity_max("b", "zzz", order=as_given(("a", "b"))) == "b"


def test_severity_max_none_is_no_value_and_never_wins():
    """None is the absence of a value (a roll-up's start): every value beats it."""
    for order, value in ((opa_input.RISK_LEVEL_ORDER, "none"), (opa_input.ENFORCEMENT_ORDER, "allow")):
        assert opa_input.severity_max(value, None, order=order) == value
        assert opa_input.severity_max(None, value, order=order) == value
        assert opa_input.severity_max(None, "novel", order=order) == "novel"
    assert opa_input.severity_max(None, None, order=opa_input.RISK_LEVEL_ORDER) is None


def test_severity_max_an_order_of_ones_own_ranks_an_unranked_value_last():
    assert opa_input.severity_max("b", "zzz", order=("a", "b")) == "b"


def test_severity_max_works_for_enforcement_order_too():
    assert opa_input.severity_max("warn", "block", order=opa_input.ENFORCEMENT_ORDER) == "block"


# --- legs_evidenced --------------------------------------------------------------


def test_legs_evidenced_empty_when_no_legs():
    assert opa_input.legs_evidenced([]) == []


def test_legs_evidenced_request_only():
    assert opa_input.legs_evidenced([_leg("request")]) == ["request"]


def test_legs_evidenced_response_only():
    assert opa_input.legs_evidenced([_leg("response")]) == ["response"]


def test_legs_evidenced_both_in_request_then_response_order_regardless_of_input_order():
    assert opa_input.legs_evidenced([_leg("response"), _leg("request")]) == [
        "request",
        "response",
    ]


# --- classification_summary -----------------------------------------------------


def test_classification_summary_empty_when_no_legs():
    assert opa_input.classification_summary({}) == {}


def test_classification_summary_classified_leg_has_full_verdict_fields():
    summary = opa_input.classification_summary({"request": _verdict()})
    assert summary == {
        "request": {
            "sensitivity_level": "RESTRICTED",
            "regulatory_tags": ["PII"],
            "contains_identity_bundle": False,
            "is_personalized": False,
            "primary_domain": "finance",
            "finding_count": 2,
            "model_version": 1,
        }
    }


def test_classification_summary_leg_with_payload_but_no_classification_yet_is_pending():
    """A leg that has a payload_hash but no matching payload_classifications
    row yet reads as pending, with no verdict fields — never defaulted to
    'none' (explicit issue requirement)."""
    summary = opa_input.classification_summary({"request": opa_input.PENDING})
    assert summary == {"request": {"classification_pending": True}}


def test_classification_summary_leg_with_no_payload_is_null_payload():
    summary = opa_input.classification_summary({"response": opa_input.NO_PAYLOAD})
    assert summary == {"response": {"payload": None}}


def test_classification_summary_missing_leg_key_is_absent_entirely():
    """A leg that doesn't exist for this interaction must not appear as a key
    at all — not null, not pending, just absent."""
    summary = opa_input.classification_summary({"request": _verdict()})
    assert "response" not in summary


def test_classification_summary_both_legs_mixed_states():
    summary = opa_input.classification_summary(
        {"request": _verdict(sensitivity_level="PUBLIC", findings=[]), "response": opa_input.PENDING}
    )
    assert summary["request"]["finding_count"] == 0
    assert summary["request"]["sensitivity_level"] == "PUBLIC"
    assert summary["response"] == {"classification_pending": True}


# --- quantize_confidence ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (0, Decimal("0.000")),
        (1, Decimal("1.000")),
        (0.0005, Decimal("0.001")),  # ROUND_HALF_UP
        (0.9995, Decimal("1.000")),  # ROUND_HALF_UP
        (0.5, Decimal("0.500")),
    ],
)
def test_quantize_confidence_rounds_half_up_to_three_places(raw, expected):
    assert opa_input.quantize_confidence(raw) == expected


def test_quantize_confidence_none_stays_none():
    assert opa_input.quantize_confidence(None) is None


@pytest.mark.parametrize("raw", [-0.001, 1.001, -1, 2])
def test_quantize_confidence_rejects_out_of_range(raw):
    with pytest.raises(ValueError):
        opa_input.quantize_confidence(raw)


def test_quantize_confidence_accepts_boundary_values():
    assert opa_input.quantize_confidence(0.0) == Decimal("0.000")
    assert opa_input.quantize_confidence(1.0) == Decimal("1.000")


# --- fingerprint -------------------------------------------------------------------


def test_fingerprint_is_stable_for_identical_evidence():
    legs = [_leg("request"), _leg("response")]
    classifications = {"request": _verdict()}
    fp1 = _fingerprint(legs, classifications)
    fp2 = _fingerprint(legs, classifications)
    assert fp1 == fp2


def test_fingerprint_changes_when_legs_evidenced_changes():
    classifications = {}
    fp_request_only = _fingerprint([_leg("request")], classifications)
    fp_both = _fingerprint([_leg("request"), _leg("response")], classifications)
    assert fp_request_only != fp_both


def test_fingerprint_changes_when_classification_summary_changes():
    legs = [_leg("request")]
    fp1 = _fingerprint(legs, {"request": _verdict()})
    fp2 = _fingerprint(legs, {"request": _verdict(sensitivity_level="PUBLIC")})
    assert fp1 != fp2


@pytest.mark.parametrize(
    "changed",
    [
        {"entity_type": "PHONE"},
        {"text": "different value"},
        {"start": 1},
        {"end": 12},
        {"domain": "person"},
        {"category": "person.govID"},
        {"regulatory_tags": ["PCI"]},
        {"identifier_type": "OPID"},
        {"sensitivity_level": "CONFIDENTIAL"},
    ],
)
def test_fingerprint_changes_when_finding_details_change_but_summary_does_not(changed):
    legs = [_leg("request")]
    before = {"request": _verdict(findings=[_finding()])}
    after = {"request": _verdict(findings=[_finding(**changed)])}
    assert opa_input.classification_summary(before) == opa_input.classification_summary(after)
    assert _fingerprint(legs, before) != _fingerprint(legs, after)


@pytest.mark.parametrize("classification", [_verdict(), opa_input.PENDING])
def test_fingerprint_changes_when_payload_identity_changes(classification):
    classifications = {"request": classification}
    assert _fingerprint([_leg("request", payload_hash="h1")], classifications) != (
        _fingerprint([_leg("request", payload_hash="h2")], classifications)
    )


def test_fingerprint_returns_a_string():
    assert isinstance(_fingerprint([], {}), str)


def test_fingerprint_is_a_digest_without_detected_or_inherited_text():
    detected = "REVIEW_SYNTHETIC_DETECTED_VALUE"
    inherited = "REVIEW_SYNTHETIC_INHERITED_VALUE"
    forwarded = labels.Inherited(
        mode="on",
        by_leg={
            "request": [
                labels.InheritedEdge(
                    trace_id="review-trace",
                    entity_type="SSN",
                    regulatory_tags=("PII",),
                    sensitivity_level="RESTRICTED",
                    match_kind="whole",
                    matched_text=inherited,
                )
            ]
        },
    )
    value = _fingerprint(
        [_leg("request")],
        {"request": _verdict(findings=[_finding(text=detected)])},
        inherited=forwarded,
    )
    assert detected not in value and inherited not in value
    assert len(value) == 64 and set(value) <= set("0123456789abcdef")


def test_fingerprint_tracks_derived_internal_categories_not_pattern_spelling():
    anchor = opa_input.AnchorFacts(
        direction="outbound", self_id="review-agent", peer_host="outside.example.test", url_scheme="https"
    )
    legs = [_leg("request")]
    external = _fingerprint(legs, {}, anchor, catalogue=destinations.default_catalogue([]))
    internal = _fingerprint(legs, {}, anchor, catalogue=destinations.default_catalogue(["*.example.test"]))
    equivalent_internal = _fingerprint(
        legs, {}, anchor, catalogue=destinations.default_catalogue(["outside.example.test"])
    )
    assert external != internal
    assert internal == equivalent_internal


# --- build_opa_input ----------------------------------------------------------------
#
# Maps DAS's own evidence shapes onto ``opa_input.schema.json`` (which shares
# ``policy.schema.json``'s $defs so the two schemas stay in sync). Every case
# below validates the produced dict against the real vendored schema rather
# than asserting field-by-field only, so a mapping that "looks right" but
# violates an enum/additionalProperties rule fails here rather than only at
# a real OPA call.


def _only_flow(payload: dict) -> dict:
    """The single flow of a one-leg exchange's input."""
    (flow,) = payload["flows"].values()
    return flow


def test_build_opa_input_validates_against_the_schema():
    legs = [_leg("request"), _leg("response", payload_hash="h2")]
    classifications = {"request": _verdict(), "response": opa_input.PENDING}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=["s1", "s2"],
        classifications=classifications,
        caller_entity_id="agent:a",
        callee_entity_id="agent:b",
        catalogue=CATALOGUE,
    )
    _opa_input_validator().validate(payload)


def _people_flow(people=None, anchor=None) -> dict:
    payload = opa_input.build_opa_input(
        legs=[_leg("request"), _leg("response", payload_hash="h2")],
        span_ids=[],
        classifications={"request": _verdict(), "response": opa_input.PENDING},
        caller_entity_id="agent:a",
        callee_entity_id="api.example",
        catalogue=CATALOGUE,
        anchor=anchor,
        people=people,
    )
    _opa_input_validator().validate(payload)
    assert payload["flows"]["request"].get("accessing_users") == payload["flows"]["response"].get("accessing_users")
    return payload["flows"]["request"]


def test_build_opa_input_names_one_person_as_the_accessing_user_alone():
    flow = _people_flow([{"username": "bob", "roles": ["tester"]}])
    assert flow["accessing_user"] == {"username": "bob", "user_roles": ["tester"]}
    assert "accessing_users" not in flow


def test_build_opa_input_names_every_one_of_several_people():
    flow = _people_flow([{"username": "bob", "roles": ["tester", "x"]}, {"username": "alice", "roles": ["admin", "x"]}])
    assert flow["accessing_users"] == [
        {"username": "alice", "user_roles": ["admin", "x"]},
        {"username": "bob", "user_roles": ["tester", "x"]},
    ]
    # accessing_user is the principal they make together, as the audit span names them.
    assert flow["accessing_user"] == {"username": "alice,bob", "user_roles": ["x"]}


def test_build_opa_input_names_nobody_when_no_person_is_given():
    flow = _people_flow([], anchor=opa_input.AnchorFacts(principal_sub="carol", principal_roles=("tester",)))
    assert "accessing_user" not in flow and "accessing_users" not in flow


def test_build_opa_input_names_a_person_with_no_name_by_their_roles():
    # Review round 6, finding 4: a nameless contractor was nobody, their roles dropped.
    flow = _people_flow([{"username": "", "roles": ["contractor"]}])
    assert flow["accessing_user"] == {"username": "", "user_roles": ["contractor"]}
    assert "accessing_users" not in flow


def test_build_opa_input_without_people_still_takes_the_anchors_one_principal():
    flow = _people_flow(anchor=opa_input.AnchorFacts(principal_sub="carol", principal_roles=("tester",)))
    assert flow["accessing_user"] == {"username": "carol", "user_roles": ["tester"]}
    assert "accessing_users" not in flow


def test_the_fingerprint_follows_the_people():
    legs, classifications = [_leg("request")], {"request": _verdict()}
    tester = [{"username": "bob", "roles": ["tester"]}]
    assert _fingerprint(legs, classifications) != _fingerprint(legs, classifications, people=tester)
    assert _fingerprint(legs, classifications, people=tester) != _fingerprint(
        legs, classifications, people=[*tester, {"username": "alice", "roles": ["admin"]}]
    )


def test_build_opa_input_with_no_evidence_validates_against_the_schema():
    payload = opa_input.build_opa_input(
        legs=[], span_ids=[], classifications={}, caller_entity_id=None, callee_entity_id=None, catalogue=CATALOGUE
    )
    _opa_input_validator().validate(payload)


def test_build_opa_input_rejects_stray_top_level_keys():
    """Guards ``additionalProperties: false`` actually being enforced — proves
    a validator that silently accepted anything wouldn't make the positive
    cases above meaningful."""
    payload = opa_input.build_opa_input(
        legs=[], span_ids=[], classifications={}, caller_entity_id=None, callee_entity_id=None, catalogue=CATALOGUE
    )
    payload["not_a_real_field"] = "x"
    with pytest.raises(jsonschema.ValidationError):
        _opa_input_validator().validate(payload)


def test_build_opa_input_data_items_carry_one_entity_per_finding():
    legs = [_leg("request")]
    classifications = {"request": _verdict()}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert len(_only_flow(payload)["data_items"]) == 1
    entities = _only_flow(payload)["data_items"][0]["entities"]
    assert [e["entity_type"] for e in entities] == ["SSN", "PN"]
    assert entities[0]["start"] == 0
    assert entities[0]["end"] == 11
    assert entities[0]["text"] == "123-45-6789"
    assert entities[0]["domain"] == "finance"
    assert entities[0]["category"] == "finance.data"
    assert entities[0]["regulatory_tags"] == ["PII"]


def test_build_opa_input_non_id_identifier_type_omits_data_type():
    """DAS's classifier emits ``identifier_type: "NON_ID"`` for an unrecognized
    tag (logic.py's conservative fallback), but the schema's ``dataTypeValues``
    enum only has PID/OPID/DATA — no member for NON_ID. Sending an invalid
    enum value would fail schema validation, so it must be omitted rather than
    passed through or defaulted."""
    legs = [_leg("request")]
    classifications = {"request": _verdict(findings=[_finding(identifier_type="NON_ID")])}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    entity = _only_flow(payload)["data_items"][0]["entities"][0]
    assert "data_type" not in entity
    _opa_input_validator().validate(payload)


def test_build_opa_input_data_item_carries_the_leg_verdict_summary():
    legs = [_leg("request")]
    classifications = {"request": _verdict()}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    item = _only_flow(payload)["data_items"][0]
    assert item["classification_level"] == "RESTRICTED"
    assert item["primary_domain"] == "finance"
    assert item["regulatory_tags"] == ["PII"]


def test_build_opa_input_identity_bundle_leg_lists_a_bundle_name():
    legs = [_leg("request")]
    classifications = {"request": _verdict(contains_identity_bundle=True, sensitivity_level="RESTRICTED")}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert _only_flow(payload)["data_items"][0]["identity_bundles"] == ["identity_bundle"]


def test_build_opa_input_pending_leg_produces_no_data_item():
    legs = [_leg("request")]
    classifications = {"request": opa_input.PENDING}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert _only_flow(payload)["data_items"] == []


def test_build_opa_input_no_payload_leg_produces_no_data_item():
    legs = [_leg("response", payload_hash=None)]
    classifications = {"response": opa_input.NO_PAYLOAD}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert _only_flow(payload)["data_items"] == []


def test_build_opa_input_requested_actions_reflect_legs_evidenced():
    legs = [_leg("response", payload_hash=None), _leg("request")]
    classifications = {"request": opa_input.PENDING, "response": opa_input.NO_PAYLOAD}
    payload = opa_input.build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert {leg: flow["requested_actions"] for leg, flow in payload["flows"].items()} == {
        "request": ["send"],
        "response": ["receive"],
    }


def test_build_opa_input_no_legs_means_no_flows():
    payload = opa_input.build_opa_input(
        legs=[], span_ids=[], classifications={}, caller_entity_id=None, callee_entity_id=None, catalogue=CATALOGUE
    )
    assert payload["flows"] == {}


def test_build_opa_input_processing_agents_from_caller_and_callee():
    payload = opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id="agent:a",
        callee_entity_id="agent:b",
        catalogue=CATALOGUE,
    )
    assert _only_flow(payload)["processing_agents"] == [
        {"agent_name": "agent:a"},
        {"agent_name": "agent:b"},
    ]


def test_build_opa_input_states_the_exemption_agents_apart_only_when_given():
    """The agents an exception reads (``verified_processing_agents``) are stated beside the
    agents in scope only when the caller gives them, and change the fingerprint."""
    common = dict(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id="a",
        callee_entity_id="b",
        catalogue=CATALOGUE,
        processing_agent_names=("ns:a", "ns:b"),
    )
    plain = _only_flow(opa_input.build_opa_input(**common))
    assert "verified_processing_agents" not in plain
    split = _only_flow(opa_input.build_opa_input(**common, exemption_agent_names=("ns:a", "(unknown)")))
    assert split["processing_agents"] == [{"agent_name": "ns:a"}, {"agent_name": "ns:b"}]
    assert split["verified_processing_agents"] == [{"agent_name": "ns:a"}, {"agent_name": "(unknown)"}]
    fp = dict(common)
    for key in ("span_ids",):
        fp.pop(key)
    legs, classifications = fp.pop("legs"), fp.pop("classifications")
    assert opa_input.fingerprint(legs, classifications, **fp) != opa_input.fingerprint(
        legs, classifications, **fp, exemption_agent_names=("ns:a", "(unknown)")
    )


def test_build_opa_input_omits_processing_agents_entirely_when_both_entity_ids_are_none():
    """Neither entity id is known — no ``processing_agents`` key at all, not
    an empty list, matching the rest of this module's "absent means absent"
    convention (e.g. classification_summary's missing-leg behaviour)."""
    payload = opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert "processing_agents" not in _only_flow(payload)


def test_build_opa_input_includes_only_the_known_entity_id_when_one_is_none():
    payload = opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id="agent:a",
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert _only_flow(payload)["processing_agents"] == [{"agent_name": "agent:a"}]


def test_build_opa_input_never_carries_unmapped_fields():
    """No DAS source data feeds event_type/data_sources/data_destinations/
    data_lineage/scope/the intent strings/accessing_user yet — they must be
    absent rather than null, so a partially-known payload never reads as a
    confident (but wrong) empty declaration to a policy author."""
    payload = opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=["s1"],
        classifications={"request": _verdict()},
        caller_entity_id="agent:a",
        callee_entity_id="agent:b",
        catalogue=CATALOGUE,
    )
    for absent_key in (
        "event_type",
        "data_sources",
        "data_count",
        "data_destinations",
        "data_lineage",
        "scope",
        "declared_business_intent",
        "observed_business_intent",
        "observed_business_intent_description",
        "declared_operational_intent",
        "observed_operational_intent",
        "accessing_user",
    ):
        assert absent_key not in _only_flow(payload)


# --- destination URL whitelist classification (issue #163) ------------------
#
# MVP-only: wildcard hostname matching against a configured whitelist, no URL
# parsing beyond a plain hostname/wildcard comparison. See
# ``matches_internal_whitelist``'s and ``build_opa_input``'s docstrings for
# the caveat — this will be treated more holistically in a future version.


def test_matches_internal_whitelist_exact_hostname_match():
    assert opa_input.matches_internal_whitelist("https://svc.corp.internal/path", patterns=["svc.corp.internal"])


def test_matches_internal_whitelist_wildcard_subdomain_match():
    assert opa_input.matches_internal_whitelist("https://foo.corp.internal", patterns=["*.corp.internal"])
    assert opa_input.matches_internal_whitelist("https://bar.baz.corp.internal", patterns=["*.corp.internal"])


def test_matches_internal_whitelist_no_match_returns_false():
    assert not opa_input.matches_internal_whitelist("https://evil.example.com", patterns=["*.corp.internal"])


def test_matches_internal_whitelist_empty_patterns_always_false():
    assert not opa_input.matches_internal_whitelist("https://svc.corp.internal", patterns=[])


def test_matches_internal_whitelist_checks_every_pattern():
    assert opa_input.matches_internal_whitelist(
        "https://svc.other.internal",
        patterns=["*.corp.internal", "*.other.internal"],
    )


def test_matches_internal_whitelist_wildcard_does_not_match_bare_domain():
    """``*.corp.internal`` must not match ``corp.internal`` itself — the
    wildcard stands for exactly one or more subdomain labels, not zero."""
    assert not opa_input.matches_internal_whitelist("https://corp.internal", patterns=["*.corp.internal"])


def test_matches_internal_whitelist_url_without_scheme():
    assert opa_input.matches_internal_whitelist("svc.corp.internal/path", patterns=["*.corp.internal"])


def test_matches_internal_whitelist_is_case_insensitive():
    assert opa_input.matches_internal_whitelist("https://SVC.CORP.INTERNAL", patterns=["*.corp.internal"])


def test_matches_internal_whitelist_rejects_attacker_controlled_suffix():
    """``fnmatch`` anchors the full hostname — a pattern must match end to
    end, so a hostname that merely *contains* the whitelisted suffix
    somewhere in the middle (an attacker-registered domain like
    ``evil.svc.corp.internal.attacker.com``) must not match."""
    assert not opa_input.matches_internal_whitelist(
        "https://evil.svc.corp.internal.attacker.com", patterns=["*.corp.internal"]
    )


# --- build_opa_input: destination classification -----------------------------
# #178 introduced this whitelist behind a placeholder ``destination_url``
# parameter, "until issue #163's evidence-gathering wiring lands". It has now
# landed: the destination arrives as ``AnchorFacts`` read from the anchor
# span, so these cases are re-expressed against that real evidence path. The
# classification semantics under test are unchanged from #178.


def _anchor_payload(internal_patterns: list[str], **anchor_kwargs):
    return opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=destinations.default_catalogue(internal_patterns),
        anchor=opa_input.AnchorFacts(direction="outbound", **anchor_kwargs),
    )


@pytest.mark.parametrize("peer_host", [None, ""])
def test_build_opa_input_makes_a_missing_or_empty_peer_host_the_unknown_destination(peer_host):
    # Review round 6, finding 6: the shared builder, not decide's patch after it, makes an
    # outbound call with no host the unknown external destination, for every caller.
    payload = _anchor_payload(["*"], peer_host=peer_host, url_scheme="https", self_id="agent-a")
    flow = _only_flow(payload)
    assert flow["data_destinations"] == [
        {
            "data_destination_name": "",
            "data_destination_categories": ["external"],
            "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
            "data_destination_trust_level_category": "UNTRUSTED",
            "data_destination_types": ["unknown"],
        }
    ]
    assert flow["event_type"] == "external_sharing"
    _opa_input_validator().validate(payload)


def test_build_opa_input_destination_matching_whitelist_is_internal():
    payload = _anchor_payload(["*.corp.internal"], peer_host="svc.corp.internal", url_scheme="https", url_path="/x")
    assert _only_flow(payload)["data_destinations"] == [
        {
            "data_destination_name": "svc.corp.internal",
            "data_destination_categories": ["internal"],
            "data_destination_url": "https://svc.corp.internal/x",
            "data_destination_trust_level": "UNKNOWN",
            "data_destination_trust_level_category": "UNTRUSTED",
            "data_destination_types": ["unknown"],
        }
    ]
    assert _only_flow(payload)["event_type"] == "internal_sharing"
    _opa_input_validator().validate(payload)


def test_build_opa_input_destination_not_matching_whitelist_is_external():
    payload = _anchor_payload(["*.corp.internal"], peer_host="evil.example.com")
    assert _only_flow(payload)["data_destinations"] == [
        {
            "data_destination_name": "evil.example.com",
            "data_destination_categories": ["external"],
            "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
            "data_destination_trust_level_category": "UNTRUSTED",
            "data_destination_types": ["unknown"],
        }
    ]
    assert _only_flow(payload)["event_type"] == "external_sharing"
    _opa_input_validator().validate(payload)


def test_build_opa_input_destination_with_empty_whitelist_defaults_external():
    payload = _anchor_payload([], peer_host="svc.corp.internal")
    assert _only_flow(payload)["data_destinations"][0]["data_destination_categories"] == ["external"]


def test_trust_level_for_category_maps_public_to_untrusted_public():
    assert opa_input._trust_level_for_category("public") == "UNTRUSTED_PUBLIC"


def test_trust_level_for_category_maps_external_to_untrusted_external():
    assert opa_input._trust_level_for_category("external") == "UNTRUSTED_EXTERNAL"


@pytest.mark.parametrize("category", ["internal", "local", "totally-unknown"])
def test_trust_level_for_category_maps_anything_else_to_unknown(category):
    assert opa_input._trust_level_for_category(category) == "UNKNOWN"


def test_build_opa_input_no_anchor_omits_data_destinations():
    """Matches this module's existing "absent means absent" convention: an
    interaction whose anchor span carries no wire facts (or has no anchor at
    all) must not fabricate a category."""
    payload = opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=CATALOGUE,
    )
    assert "data_destinations" not in _only_flow(payload)
    assert "event_type" not in _only_flow(payload)


# --- build_opa_input: one flow per leg (#271) --------------------------------


def _both_legs_payload(**anchor_kwargs):
    return opa_input.build_opa_input(
        legs=[_leg("request"), _leg("response", payload_hash="h2")],
        span_ids=[],
        classifications={
            "request": _verdict(sensitivity_level="PUBLIC", regulatory_tags=[]),
            "response": _verdict(),
        },
        caller_entity_id="agent:a",
        callee_entity_id=None,
        anchor=opa_input.AnchorFacts(**anchor_kwargs),
        catalogue=destinations.default_catalogue(["*.svc"]),
    )


def test_build_opa_input_each_leg_is_a_flow_carrying_only_its_own_data():
    payload = _both_legs_payload(direction="outbound", peer_host="api.partner.example", self_id="agent-a")
    request, response = payload["flows"]["request"], payload["flows"]["response"]
    assert [item["regulatory_tags"] for item in request["data_items"]] == [[]]
    assert [item["regulatory_tags"] for item in response["data_items"]] == [["PII"]]
    _opa_input_validator().validate(payload)


def test_build_opa_input_response_flow_swaps_source_and_destination():
    payload = _both_legs_payload(direction="outbound", peer_host="api.partner.example", self_id="agent-a")
    request, response = payload["flows"]["request"], payload["flows"]["response"]

    assert request["data_sources"] == [{"data_source_name": "agent-a", "data_source_categories": ["internal"]}]
    assert request["data_destinations"][0]["data_destination_name"] == "api.partner.example"
    assert request["data_destinations"][0]["data_destination_categories"] == ["external"]
    assert request["event_type"] == "external_sharing"

    assert response["data_sources"] == [
        {"data_source_name": "api.partner.example", "data_source_categories": ["external"]}
    ]
    assert response["data_destinations"] == [
        {
            "data_destination_name": "agent-a",
            "data_destination_categories": ["internal"],
            "data_destination_trust_level": "UNKNOWN",
            "data_destination_trust_level_category": "UNTRUSTED",
        }
    ]
    assert response["event_type"] == "data_import"


def test_build_opa_input_internal_exchange_is_internal_sharing_both_ways():
    payload = _both_legs_payload(direction="outbound", peer_host="records-tool.team2.svc", self_id="agent-a")
    assert {leg: flow["event_type"] for leg, flow in payload["flows"].items()} == {
        "request": "internal_sharing",
        "response": "internal_sharing",
    }


def test_build_opa_input_inbound_caller_is_not_named_so_its_end_is_omitted():
    """Inbound facts name the workload that was reached, not who reached it.
    The request flow has a destination and no source; the response flow has a
    source and no destination, hence no event type either."""
    payload = _both_legs_payload(direction="inbound", peer_host="10.96.47.165:8080", self_id="agent-a")
    request, response = payload["flows"]["request"], payload["flows"]["response"]
    assert "data_sources" not in request
    assert request["data_destinations"][0]["data_destination_name"] == "agent-a"
    assert request["event_type"] == "internal_sharing"
    assert response["data_sources"][0]["data_source_name"] == "agent-a"
    assert "data_destinations" not in response
    assert "event_type" not in response
    _opa_input_validator().validate(payload)


# --- sentry: the catalogue is a parameter -------------------------------------------


def test_build_opa_input_needs_the_catalogue():
    with pytest.raises(TypeError, match="catalogue"):
        opa_input.build_opa_input(
            legs=[], span_ids=[], classifications={}, caller_entity_id=None, callee_entity_id=None
        )


def test_build_opa_input_reads_the_destination_from_the_catalogue_it_is_given():
    """A writer's entry (as a store would hold it) decides a host the operator's do not name."""
    written = destinations.validate_entry(
        {
            "host_pattern": "tool.example",
            "data_destination_types": ["webhook"],
            "data_destination_category": "external",
            "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
        },
        source="writer-a",
    )
    catalogue = destinations.Catalogue([*CATALOGUE.entries, written])
    payload = opa_input.build_opa_input(
        legs=[_leg("request")],
        span_ids=[],
        classifications={},
        caller_entity_id=None,
        callee_entity_id=None,
        catalogue=catalogue,
        anchor=opa_input.AnchorFacts(direction="outbound", peer_host="tool.example"),
    )
    (dest,) = _only_flow(payload)["data_destinations"]
    assert dest["data_destination_types"] == ["webhook", "unknown"]  # a written entry is unknown too
    assert dest["data_destination_categories"] == ["external"]
    assert _only_flow(payload)["event_type"] == "external_sharing"
    _opa_input_validator().validate(payload)


# The host cases of the whitelist tests above and of the catalogue's tests
# (tests/data_rules/test_destinations.py), each with the patterns it is tried on.
_WHITELIST_CASES = [
    ("https://svc.corp.internal/path", ["svc.corp.internal"]),
    ("https://foo.corp.internal", ["*.corp.internal"]),
    ("https://bar.baz.corp.internal", ["*.corp.internal"]),
    ("https://evil.example.com", ["*.corp.internal"]),
    ("https://svc.corp.internal", []),
    ("https://svc.other.internal", ["*.corp.internal", "*.other.internal"]),
    ("https://corp.internal", ["*.corp.internal"]),
    ("svc.corp.internal/path", ["*.corp.internal"]),
    ("https://SVC.CORP.INTERNAL", ["*.corp.internal"]),
    ("https://evil.svc.corp.internal.attacker.com", ["*.corp.internal"]),
    ("svc.corp.internal", ["*.CORP.Internal"]),
    ("10.96.3.4", ["10.96.0.0/16"]),
    ("10.97.3.4", ["10.96.0.0/16"]),
    ("10.96.evil.com", ["10.96.0.0/16", "10.96.*"]),
    ("10.96.3.4", ["10.96.*", "*"]),
    ("[::1]:8080", ["::1"]),
    ("127.0.0.1", ["127.0.0.1"]),
    ("API.Example.COM:443", ["api.example.com"]),
    ("records-tool.", ["records-tool"]),
    ("[v1.foo.svc]:8080", ["*"]),
    ("user@host.example", ["*"]),
    ("host.example:port", ["*"]),
]


@pytest.mark.parametrize(("host", "patterns"), _WHITELIST_CASES)
def test_the_whitelist_and_the_catalogue_classify_every_host_identically(host, patterns):
    """matches_internal_whitelist and Catalogue.resolve share one matcher: a host the
    whitelist matches is the one an operator entry of the same patterns names."""
    entries = [destinations.Entry(p, ("unknown",), "internal", "UNKNOWN") for p in patterns]
    named = destinations.Catalogue(entries).resolve(host).entry is not None
    assert opa_input.matches_internal_whitelist(host, patterns=patterns) is named


def test_severity_max_the_literal_unknown_risk_level_is_as_severe_as_critical():
    """Review round 8, finding 3: the literal "unknown", last in RISK_LEVEL_ORDER, ranked below
    "none", while an unrecognised string ranked as critical. It fails closed too: it beats every
    level but critical, ties an unrecognised one (the first is kept), and a trace whose only
    record is "unknown" rolls up to "unknown", never to the roll-up's start, "none"."""
    from sentry.data_rules import trace

    order = opa_input.RISK_LEVEL_ORDER
    for known in ("high", "medium", "low", "none"):
        assert opa_input.severity_max(known, "unknown", order=order) == "unknown", known
        assert opa_input.severity_max("unknown", known, order=order) == "unknown", known
    assert opa_input.severity_max("critical", "unknown", order=order) == "critical"
    assert opa_input.severity_max("unknown", "critical", order=order) == "critical"
    assert opa_input.severity_max("unknown", "totally-unknown", order=order) == "unknown"
    assert opa_input.severity_max("totally-unknown", "unknown", order=order) == "totally-unknown"
    assert trace._severity_max_reduce_risk_level(["unknown"], order) == "unknown"
    assert trace._severity_max_reduce_risk_level(["none", "unknown", "low"], order) == "unknown"
    assert trace._severity_max_reduce_risk_level([], order) == "none"


def test_strictest_of_no_decision_raises_a_typed_error():
    """Review round 8, finding 8: strictest([]) raised min()'s bare "arg is an empty sequence".
    No tier asked is nothing decided: a typed error (a ValueError, as before), never a decision
    made up that would be recorded as the policy's."""
    with pytest.raises(opa_input.NoTierDecided, match="no tier was asked"):
        opa_input.strictest([])
    assert issubclass(opa_input.NoTierDecided, ValueError)


def _severity_max_before_round_8(a, b, *, order):
    """severity_max as it was before review round 8, finding 9: the rank resolved per call."""
    from sentry.severity import enforcement_rank, rank_map, risk_level_rank

    order = tuple(order)
    if order == opa_input.ENFORCEMENT_ORDER:
        rank = enforcement_rank
    elif order == opa_input.RISK_LEVEL_ORDER:
        rank = risk_level_rank
    else:
        ranks = rank_map(order)

        def rank(value):
            return ranks.get(value, len(order)) if isinstance(value, str) else len(order)

    def ranked(value):
        return len(order) + 1 if value is None else rank(value)

    return a if ranked(a) <= ranked(b) else b


def test_severity_max_resolves_its_rank_once_per_order_with_identical_results():
    """Review round 8, finding 9: severity_max rebuilt the comparisons and the rank closures
    on every call (a roll-up calls it once per record). The built-in orders rank through one
    module function each (a list of the same values is the same order), and every result is
    the one before. (Round 10, finding 7: the per-order cache, which hashed the order, is
    gone; a caller's own order is ranked through rank_map.)"""
    custom = ("red", "amber", "green")
    odd = [None, "", "unknown", "totally-unknown", 3, ("x",), "critical", "block", "red"]
    for order in (
        opa_input.RISK_LEVEL_ORDER,
        list(opa_input.RISK_LEVEL_ORDER),
        opa_input.ENFORCEMENT_ORDER,
        list(opa_input.ENFORCEMENT_ORDER),
        custom,
        list(custom),
    ):
        values = [*order, *odd]
        for a in values:
            for b in values:
                got = opa_input.severity_max(a, b, order=order)
                assert got is _severity_max_before_round_8(a, b, order=order), (order[0], a, b)

    rank = opa_input._severity_rank
    assert rank(opa_input.RISK_LEVEL_ORDER) is rank(tuple(list(opa_input.RISK_LEVEL_ORDER)))
    assert rank(opa_input.ENFORCEMENT_ORDER) is rank(tuple(list(opa_input.ENFORCEMENT_ORDER)))
    assert rank(custom) is not rank(opa_input.ENFORCEMENT_ORDER)


# --- severity_max on an order that is not hashable (review round 9, finding 10) -------------


@pytest.mark.parametrize("order", [("high", ["x"], "low"), ["high", {"k": 1}, "low"], ("high", ("t", ["x"]), "low")])
def test_severity_max_on_an_order_with_an_unhashable_element_never_raises(order):
    """The rank cache hashed the order: a list or a dict in it raised TypeError, where
    severity_max never raises. It ranks such an order uncached, failing closed the same way:
    its strings by place, any other value after them, None after everything."""
    assert opa_input.severity_max("low", "high", order=order) == "high"
    assert opa_input.severity_max("high", "low", order=order) == "high"
    assert opa_input.severity_max("novel", "low", order=order) == "low"
    assert opa_input.severity_max(None, "novel", order=order) == "novel"
    assert opa_input.severity_max(["x"], "low", order=order) == "low"
    assert opa_input.severity_max("novel", "other", order=order) == "novel"  # a tie: a


# --- one ranking helper, no TypeError caught (review round 10, finding 7) -------------------


def test_severity_max_ranks_every_order_through_one_helper(monkeypatch):
    """_unhashable_rank and severity_max's TypeError catch are gone: rank_map tolerates an
    order that is not hashable, and severity_max ranks every order through _severity_rank."""
    from sentry import severity

    assert not hasattr(opa_input, "_unhashable_rank")
    asked = []
    real = severity.rank_map

    def spy(order):
        asked.append(order)
        return real(order)

    monkeypatch.setattr(opa_input, "rank_map", spy)
    order = ("high", ["x"], "low")
    assert opa_input.severity_max("low", "high", order=order) == "high"
    assert opa_input.severity_max("novel", "low", order=list(order)) == "low"
    assert asked == [order, order]
