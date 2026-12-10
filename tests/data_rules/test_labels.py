"""Labels carried between hops, into OPA's input, and the tiers of evidence. Moved from
dg's ``tests/risk/engine/test_inherited_labels.py`` and ``test_tiers.py``, the pure parts.

- Without an :class:`~sentry.data_rules.labels.Inherited` (dg's ``RISK_INHERITED_LABELS=off``),
  or with one that forwards nothing, the OPA input, the fingerprint and the classification
  summary are byte-identical to those built with no labels at all.
- ``on``: the labels that reached a leg's payload join that flow as ONE document-level data
  item; only whole values whose origin is in the trace.
- ``on`` with the cross switch (dg's ``LABEL_CROSS_CONVERSATION=on``): an edge whose value
  rests on a crossing joins the flow as a second item, and the flow states how surely in
  ``crossed``; with the cross switch off, everything is as under ``on`` alone.
- ``opa_input.strictest`` and ``labels.tiers``: the strictest decision of one snapshot asked
  tier by tier, and what each tier hands the policy.

dg's record is its own (``compute._record_params``): where dg's tests compared the record,
these compare the part of it sentry builds, ``opa_input.classification_summary``. What
stays in dg, with the database or dg's engine: reading the switches (``config``, the
leg-ready startup checks), ``gather_evidence`` reading the label tables, and the engine's
tier computation, caching and records (the rest of ``test_tiers.py``).
"""

from __future__ import annotations

import dataclasses
import json

import pytest

from sentry.classification import Verdict
from sentry.data_rules import destinations, labels, opa_input
from sentry.data_rules.labels import category_of
from tests.data_rules._schemas import opa_input_validator as _opa_input_validator

CLEAN = Verdict(
    sensitivity_level="PUBLIC",
    regulatory_tags=[],
    contains_identity_bundle=False,
    is_personalized=False,
    primary_domain=None,
    findings=[],
    model_version=1,
)
ANCHOR = opa_input.AnchorFacts(
    direction="outbound", peer_host="api.partner.example:8000", url_scheme="http", url_path="/mcp", self_id="lab-a"
)
CATALOGUE = destinations.default_catalogue(["*.svc"])


@dataclasses.dataclass(frozen=True)
class _Evidence:
    """The fields of dg's evidence.Evidence the input builder reads."""

    caller_entity_id: str | None
    callee_entity_id: str | None
    legs: list[opa_input.LegEvidence]
    span_ids: list[str]
    classifications: dict
    anchor: opa_input.AnchorFacts | None
    inherited: labels.Inherited | None


def _edge(**fields) -> labels.InheritedEdge:
    base = dict(
        trace_id="T",
        entity_type="SSN",
        regulatory_tags=("PII",),
        sensitivity_level="RESTRICTED",
        match_kind="whole",
        matched_text="123-45-6789",
        matched_start=20,
        matched_end=31,
    )
    return labels.InheritedEdge(**{**base, **fields})


def _evidence(inherited: labels.Inherited | None) -> _Evidence:
    return _Evidence(
        caller_entity_id="lab-a",
        callee_entity_id="partner",
        legs=[opa_input.LegEvidence("request", "h-req"), opa_input.LegEvidence("response", "h-res")],
        span_ids=["s1"],
        classifications={"request": CLEAN, "response": CLEAN},
        anchor=ANCHOR,
        inherited=inherited,
    )


def _artefacts(evidence: _Evidence) -> tuple[str, str, str]:
    """The OPA input, the fingerprint and the classification summary, serialized: the
    bytes the labels must not move when they forward nothing."""
    built = opa_input.build_opa_input(
        legs=evidence.legs,
        span_ids=evidence.span_ids,
        classifications=evidence.classifications,
        caller_entity_id=evidence.caller_entity_id,
        callee_entity_id=evidence.callee_entity_id,
        anchor=evidence.anchor,
        catalogue=CATALOGUE,
        inherited=evidence.inherited,
    )
    fp = opa_input.fingerprint(
        evidence.legs, evidence.classifications, evidence.anchor, evidence.inherited, catalogue=CATALOGUE
    )
    summary = opa_input.classification_summary(evidence.classifications, evidence.inherited)
    return json.dumps(built, sort_keys=True), fp, json.dumps(summary, sort_keys=True, default=str)


def _base(evidence: _Evidence) -> tuple[str, str, str]:
    """The same artefacts with no labels argument anywhere."""
    built = opa_input.build_opa_input(
        legs=evidence.legs,
        span_ids=evidence.span_ids,
        classifications=evidence.classifications,
        caller_entity_id=evidence.caller_entity_id,
        callee_entity_id=evidence.callee_entity_id,
        anchor=evidence.anchor,
        catalogue=CATALOGUE,
    )
    fp = opa_input.fingerprint(evidence.legs, evidence.classifications, evidence.anchor, catalogue=CATALOGUE)
    summary = opa_input.classification_summary(evidence.classifications)
    return json.dumps(built, sort_keys=True), fp, json.dumps(summary, sort_keys=True, default=str)


# --- off ---------------------------------------------------------------------------------------------


def test_off_input_fingerprint_and_record_are_byte_identical_to_the_base() -> None:
    evidence = _evidence(None)
    assert _artefacts(evidence) == _base(evidence)


def test_off_mode_forwards_nothing_even_when_edges_are_handed_over() -> None:
    off = _evidence(labels.Inherited(mode="off", by_leg={"request": [_edge()]}))
    assert _artefacts(off) == _base(off)


def test_on_with_nothing_inherited_is_byte_identical_too() -> None:
    evidence = _evidence(labels.Inherited(mode="on", by_leg={}))
    assert _artefacts(evidence) == _base(evidence)


# --- on ----------------------------------------------------------------------------------------------


def test_on_adds_one_document_level_item_to_the_flow_the_labels_reached() -> None:
    inherited = labels.Inherited(
        mode="on",
        by_leg={
            "request": [
                _edge(),
                _edge(),  # the same unit through a second carrier: one entity
                _edge(
                    entity_type="DOB",
                    regulatory_tags=("PI",),
                    sensitivity_level="INTERNAL",
                    matched_text="1987-03-14",
                    matched_start=40,
                    matched_end=50,
                ),
            ]
        },
    )
    built = json.loads(_artefacts(_evidence(inherited))[0])
    request, response = built["flows"]["request"], built["flows"]["response"]
    assert len(response["data_items"]) == 1
    (own, item) = request["data_items"]
    assert own["regulatory_tags"] == []
    assert item["regulatory_tags"] == ["PI", "PII"] and item["classification_level"] == "RESTRICTED"
    assert item["list_of_entities"] == ["SSN", "DOB"]
    assert item["entities"][0] == {
        "entity_type": "SSN",
        "domain": "person",
        "category": "person.govID",
        "data_type": "PID",
        "regulatory_tags": ["PII"],
        "classification_level": "RESTRICTED",
        "text": "123-45-6789",
        "start": 20,
        "end": 31,
    }


def test_on_the_labels_move_the_fingerprint_and_join_the_record() -> None:
    evidence = _evidence(labels.Inherited(mode="on", by_leg={"request": [_edge()]}))
    _, fp, record = _artefacts(evidence)
    _, base_fp, _ = _base(evidence)
    assert fp != base_fp
    summary = json.loads(record)
    assert summary["request"]["inherited"] == {
        "regulatory_tags": ["PII"],
        "max_level": "RESTRICTED",
        "kinds": ["whole"],
        "recombined": False,
        "count": 1,
    }
    assert "inherited" not in summary["response"]


@pytest.mark.parametrize(
    "changed",
    [
        {"entity_type": "PHONE"},
        {"matched_text": "another value"},
        {"matched_start": 21, "matched_end": 32},
    ],
)
def test_changed_inherited_entity_details_move_the_fingerprint(changed) -> None:
    before = labels.Inherited(mode="on", by_leg={"request": [_edge()]})
    after = labels.Inherited(mode="on", by_leg={"request": [_edge(**changed)]})
    assert labels.summary(before.forwarded("request")) == labels.summary(after.forwarded("request"))
    before_input, before_fp, _ = _artefacts(_evidence(before))
    after_input, after_fp, _ = _artefacts(_evidence(after))
    assert before_input != after_input
    assert before_fp != after_fp


@pytest.mark.parametrize(
    "edge",
    [
        _edge(origin_trace_id="another-trace"),  # an origin in another conversation
        _edge(match_kind="fragment"),  # anything but a whole value
        _edge(match_kind="semantic", matched_text=None, matched_start=None, matched_end=None),
    ],
)
def test_on_forwards_only_whole_values_from_this_trace(edge: labels.InheritedEdge) -> None:
    assert not labels.forwarded(edge, "on")
    evidence = _evidence(labels.Inherited(mode="on", by_leg={"request": [edge]}))
    assert _artefacts(evidence) == _base(evidence)


def test_an_origin_named_by_its_own_trace_id_is_this_trace() -> None:
    assert labels.forwarded(_edge(origin_trace_id="T"), "on")


# --- on, across conversations ----------------------------------------------------------------------


def _crossed(**fields) -> labels.InheritedEdge:
    return _edge(origin_trace_id="another-trace", crossed_level="value_only", ambiguous=True, **fields)


def test_cross_off_is_byte_identical_to_on_alone_even_when_crossed_rows_are_handed_over() -> None:
    """With the cross switch off, the level read beside an edge changes nothing: an edge of this trace is forwarded
    as today (a crossing inside one conversation, R7), one from another conversation is not."""
    edges = [
        _edge(crossed_level="corroborated"),
        _crossed(matched_start=60, matched_end=71),
        _edge(matched_start=80, matched_end=91),
    ]
    plain = [dataclasses.replace(e, crossed_level=None, ambiguous=False) for e in edges]
    assert _artefacts(_evidence(labels.Inherited(mode="on", by_leg={"request": edges}))) == _artefacts(
        _evidence(labels.Inherited(mode="on", by_leg={"request": plain}))
    )


def test_cross_on_with_nothing_crossed_is_byte_identical_too() -> None:
    by_leg = {"request": [_edge()]}
    assert _artefacts(_evidence(labels.Inherited(mode="on", by_leg=by_leg, cross=True))) == _artefacts(
        _evidence(labels.Inherited(mode="on", by_leg=by_leg))
    )


def test_cross_on_adds_the_crossed_item_and_the_flow_states_how_surely() -> None:
    inherited = labels.Inherited(
        mode="on",
        cross=True,
        by_leg={
            "request": [
                _edge(matched_start=80, matched_end=91),  # known inside the conversation
                _crossed(),
                _crossed(),  # one value, two origins
                _edge(
                    crossed_level="corroborated",
                    entity_type="MRN",
                    matched_text="MRN-4471",
                    matched_start=40,
                    matched_end=48,
                ),  # a crossing inside one conversation (R7)
            ]
        },
    )
    built = json.loads(_artefacts(_evidence(inherited))[0])
    request = built["flows"]["request"]
    own, inside, crossed = request["data_items"]
    assert [e["start"] for e in inside["entities"]] == [80]
    assert crossed == {
        "entities": [
            {
                "entity_type": "SSN",
                "domain": "person",
                "category": "person.govID",
                "data_type": "PID",
                "regulatory_tags": ["PII"],
                "classification_level": "RESTRICTED",
                "text": "123-45-6789",
                "start": 20,
                "end": 31,
            },
            {
                "entity_type": "MRN",
                **labels.table_fields("MRN"),
                "regulatory_tags": ["PII"],
                "classification_level": "RESTRICTED",
                "text": "MRN-4471",
                "start": 40,
                "end": 48,
            },
        ],
        "list_of_entities": ["SSN", "MRN"],
        "classification_level": "RESTRICTED",
        "regulatory_tags": ["PII"],
    }
    assert request["crossed"] == {
        "levels": ["corroborated", "value_only"],
        "ambiguous": True,
        "count": 3,
        "regulatory_tags": ["PII"],
        "max_level": "RESTRICTED",
    }
    assert "crossed" not in built["flows"]["response"]
    _opa_input_validator().validate(built)


def test_cross_on_moves_the_fingerprint_and_joins_the_record() -> None:
    off = _evidence(labels.Inherited(mode="on", by_leg={"request": [_crossed()]}))
    on = _evidence(labels.Inherited(mode="on", cross=True, by_leg={"request": [_crossed()]}))
    assert _artefacts(off) == _base(off)
    _, fp, record = _artefacts(on)
    assert fp != _base(on)[1]
    summary = json.loads(record)
    assert summary["request"]["crossed"] == {
        "levels": ["value_only"],
        "ambiguous": True,
        "count": 1,
        "regulatory_tags": ["PII"],
        "max_level": "RESTRICTED",
    }
    assert "inherited" not in summary["request"]


def test_inherited_labels_off_forwards_nothing_crossed() -> None:
    off = _evidence(labels.Inherited(mode="off", cross=True, by_leg={"request": [_crossed()]}))
    assert _artefacts(off) == _base(off)


def _d(enforcement: str | None, rule: str = "R") -> opa_input.PolicyDecision:
    return opa_input.PolicyDecision("high", enforcement, [], None, [rule], 0.5, "1")


# --- the strictest decision so far ------------------------------------------------------------------


@pytest.mark.parametrize(
    "tiers, decision, tier",
    [
        (["allow"], "allow", 0),
        (["block", "allow", "allow"], "block", 0),
        (["allow", "block", "allow"], "block", 1),
        (["allow", "allow", "block"], "block", 2),
        (["block", "block", "block"], "block", 0),
        (["redact", "allow"], "redact", 1),  # only a block is decided early
        (["allow", "warn", "redact"], "redact", 2),
        # An unknown type, or none, is restrictive (UNKNOWN_ENFORCEMENT_RANK): a later
        # permissive tier never replaces it; a restrictive one does (review round 5).
        ([None, "allow"], None, 1),
        (["unknown-to-the-catalog", "allow"], "unknown-to-the-catalog", 1),
        (["unknown-to-the-catalog", "warn", "notify"], "unknown-to-the-catalog", 2),
        (["allow", None], None, 1),
        (["allow", "unknown-to-the-catalog"], "unknown-to-the-catalog", 1),
        (["redact", None], "redact", 1),
        ([None, "escalate"], "escalate", 1),
        (["block", "unknown-to-the-catalog"], "block", 0),
    ],
)
def test_the_strictest_decision_and_the_tier_that_decided_it(tiers, decision, tier) -> None:
    got, at = opa_input.strictest([_d(e) for e in tiers])
    assert (got.enforcement_type, at) == (decision, tier)


def test_a_later_allow_never_replaces_a_block() -> None:
    for n in (1, 2, 3):
        for blocked in range(n):
            tiers = ["allow"] * n
            tiers[blocked] = "block"
            got, at = opa_input.strictest([_d(e) for e in tiers])
            assert (got.enforcement_type, at) == ("block", blocked), tiers


def test_among_equally_strict_decisions_the_highest_tier_s_is_carried() -> None:
    """So the record keeps the full evidence's rules when no lower tier was stricter."""
    got, at = opa_input.strictest([_d("block", "own"), _d("block", "own+inherited")])
    assert got.triggered_rules == ["own+inherited"] and at == 0


def test_stricter_follows_the_catalog_order() -> None:
    assert (
        opa_input.stricter("block", "allow") and opa_input.stricter("redact", None) and opa_input.stricter("block", "x")
    )
    assert not opa_input.stricter("allow", "block") and not opa_input.stricter("block", "block")
    # An unknown type, or none, is restrictive: stricter than every permissive type, less
    # strict than every restrictive one, and as strict as another unknown.
    from sentry.severity import PERMISSIVE_ENFORCEMENT, RESTRICTIVE_ENFORCEMENT

    for unknown in (None, "x", ""):
        for permissive in PERMISSIVE_ENFORCEMENT:
            assert opa_input.stricter(unknown, permissive) and not opa_input.stricter(permissive, unknown)
        for restrictive in RESTRICTIVE_ENFORCEMENT:
            assert opa_input.stricter(restrictive, unknown) and not opa_input.stricter(unknown, restrictive)
        assert not opa_input.stricter(unknown, "y") and not opa_input.stricter("y", unknown)


# --- what each tier hands the policy ----------------------------------------------------------------


def _tier_edge(start: int, *, level: str | None = None, origin: str | None = None) -> labels.InheritedEdge:
    return labels.InheritedEdge(
        trace_id="T",
        entity_type="SSN",
        regulatory_tags=("PII",),
        sensitivity_level="RESTRICTED",
        match_kind="whole",
        matched_text="123-45-6789",
        matched_start=start,
        matched_end=start + 11,
        origin_trace_id=origin,
        crossed_level=level,
    )


INSIDE = _tier_edge(10)
CROSSED = _tier_edge(40, level="value_only", origin="earlier")
R7 = _tier_edge(70, level="corroborated", origin="T")  # a crossing between two calls of this conversation


def test_off_is_one_tier_and_on_alone_two() -> None:
    on = labels.Inherited(mode="on", by_leg={"request": [INSIDE, R7]})
    assert labels.tiers(None) == [None]
    assert labels.tiers(on) == [None, on]


def test_with_the_cross_switch_tier_1_leaves_out_every_crossed_edge() -> None:
    full = labels.Inherited(mode="on", cross=True, by_leg={"request": [INSIDE, CROSSED, R7], "response": [CROSSED]})
    zero, one, two = labels.tiers(full)
    assert zero is None and two is full
    assert one.by_leg == {"request": [INSIDE], "response": []} and one.cross


# --- review round 11, finding 9: an inherited entity carries its category ------------------


def test_an_inherited_entity_carries_its_category_as_a_detected_one_does() -> None:
    phone = _edge(entity_type="PHONE", regulatory_tags=("PII",), matched_text="+1 555 0100", matched_start=0)
    item = labels.data_item([phone, _edge(entity_type="NOT_IN_THE_TABLE")])
    assert [e["category"] for e in item["entities"]] == ["person.contact", ""]
    assert category_of("PHONE") == "person.contact" and category_of("SSN") == "person.govID"


def _category_rule_policy():
    from sentry.data_rules import written

    body = {
        "policy": {"name": "Security policy", "version": "v1"},
        "scope": {"kind": "organisation"},
        "writer": "test",
        "rules": [
            {
                "rule_id": "R1",
                "source_text": "Contact details never leave for a partner.",
                "data_items": [{"entities": [{"category": "person.contact"}]}],
                "rule_decision": {"enforcement_type": "block"},
            }
        ],
        "unclear": [],
    }
    return written.compose_policy(written.check_write(body, scope_kind="organisation"), [])


def _inherited_phone_input():
    phone = _edge(
        entity_type="PHONE", regulatory_tags=("PII",), sensitivity_level="CONFIDENTIAL", matched_text="+1 555 0100"
    )
    evidence = _evidence(labels.Inherited(mode="on", by_leg={"request": [phone]}))
    return json.loads(_artefacts(evidence)[0])


def test_the_flow_hands_opa_an_inherited_phone_numbers_category() -> None:
    built = _inherited_phone_input()
    (_, inherited) = built["flows"]["request"]["data_items"]
    assert {"entity_type": "PHONE", "category": "person.contact"}.items() <= inherited["entities"][0].items()
    assert "org/R1" in _category_rule_policy().rego


@pytest.mark.opa
def test_a_category_rule_fires_on_an_inherited_phone_number(opa_url) -> None:
    """A FAIL-OPEN closed: an inherited entity had no category, so a written rule naming
    one (``entities: [{category: person.contact}]``) never fired on an inherited label."""
    from tests.data_rules._opa import Opa

    client = Opa(opa_url)
    try:
        assert client.put_policy(_category_rule_policy().rego).status_code == 200
        decision = client.decide(_inherited_phone_input())
        assert decision.triggered_rules == ["org/R1"] and decision.enforcement_type == "block"
        clean = json.loads(_artefacts(_evidence(None))[0])
        assert client.decide(clean).triggered_rules == ["0000"]
    finally:
        client.delete_policy()
        client.close()


# --- review round 12, finding 10: category_of reads the one entity metadata map -------------


def test_category_of_is_the_entity_metadatas_category_for_every_tag() -> None:
    """_categories built its own entity -> category map; category_of reads
    classification.config.load_entity_metadata, as carries does, with the same answers."""
    from sentry import vocabulary
    from sentry.classification.config import load_entity_metadata

    by_last_row = {record["tag"]: record["category"] for record in vocabulary.entity_records()}
    assert by_last_row  # the table is not empty
    for tag, category in by_last_row.items():
        assert category_of(tag) == category == load_entity_metadata()[tag]["category"]
    assert category_of("NOT_IN_THE_TABLE") == "" and category_of("") == ""
    assert not hasattr(labels, "_categories")


# --- review round 13, finding 1: an inherited entity carries every field from the table ------


def test_an_inherited_entity_carries_every_field_a_detected_one_takes_from_the_table() -> None:
    """A FAIL-OPEN closed: an inherited entity carried its category but not the domain and
    data type a detected one carries (opa_input._finding_to_entity), so a rule on either
    never fired on an inherited label. For every tag, and one the table does not name, the
    inherited entity's table fields are the detected entity's."""
    from sentry.classification.config import load_entity_metadata
    from sentry.classification.logic import build_finding

    metadata = load_entity_metadata()
    for tag in [*metadata, "NOT_IN_THE_TABLE"]:
        detected = opa_input._finding_to_entity(build_finding((0, 3, tag), "abc", metadata))
        (inherited,) = labels.data_item([_edge(entity_type=tag)])["entities"]
        for field in labels.TABLE_FIELDS:
            assert inherited.get(field) == detected.get(field), (tag, field)
    (ssn,) = labels.data_item([_edge(entity_type="SSN")])["entities"]
    assert (ssn["domain"], ssn["category"], ssn["data_type"]) == ("person", "person.govID", "PID")


def _entity_rule_policy(rule_id: str, entity: dict) -> str:
    """The shipped catalogue's envelope with one rule, blocking a flow with *entity*."""
    from sentry.data_rules import catalog, written

    policy = {key: value for key, value in catalog.load_rules_source().items() if key != "rules"}
    policy["rules"] = [
        {
            "rule_id": rule_id,
            "rule_name": rule_id.lower(),
            "rule_categories": ["pii_exposure"],
            "rule_sources": [],
            "event_type": "external_sharing",
            "data_items": [{"entities": [entity]}],
            "rule_decision": {
                "risk_level": "high",
                "enforcement_type": "block",
                "explanation": rule_id,
                "confidence": 1.0,
            },
        }
    ]
    return written.compile_composed(policy)


def _inherited_ssn_input():
    ssn = _edge(entity_type="SSN", regulatory_tags=("PII",), sensitivity_level="RESTRICTED")
    return json.loads(_artefacts(_evidence(labels.Inherited(mode="on", by_leg={"request": [ssn]})))[0])


@pytest.mark.opa
@pytest.mark.parametrize(
    ("rule_id", "entity"), [("R-DATA-TYPE", {"data_type": "PID"}), ("R-DOMAIN", {"domain": "person"})]
)
def test_a_data_type_or_domain_rule_fires_on_an_inherited_ssn(opa_url, rule_id, entity) -> None:
    from tests.data_rules._opa import Opa

    client = Opa(opa_url)
    try:
        assert client.put_policy(_entity_rule_policy(rule_id, entity)).status_code == 200
        decision = client.decide(_inherited_ssn_input())
        assert decision.triggered_rules == [rule_id] and decision.enforcement_type == "block"
        clean = json.loads(_artefacts(_evidence(None))[0])
        assert rule_id not in client.decide(clean).triggered_rules
    finally:
        client.delete_policy()
        client.close()
