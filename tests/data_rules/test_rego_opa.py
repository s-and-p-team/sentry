"""Real-OPA tests for the compiled Rego (dg issue #173), moved from dg.

Every test here PUTs a compiled policy into a real, containerized OPA (the
``opa_url`` session server, through ``conftest.py``'s per-test ``opa`` fixture,
which deletes the policy afterwards) and POSTs to the actual decision path,
proving what the structural tests (``test_rego.py``) and the Python oracle
(``test_combining.py``) cannot on their own:

1. The emitted Rego is syntactically valid: OPA's compiler accepts the PUT.
2. It evaluates to the values the Python oracle (:func:`combining.combine`)
   would produce for the same firing set: OPA remains the single decision
   authority, so this is the test that the two never diverge.
3. The response parses through the production OPA client (``_opa.Opa.decide``:
   :class:`sentry.data_rules.opa.OpaClient`).
4. The raw ``policy_decision`` value OPA returns validates against dg's
   ``opa_output.schema.json``, so a violation like an unexpected
   ``rule_id``/``rule_name`` key (which a parser would silently ignore) is
   caught here.

The engine's input is built by :func:`sentry.data_rules.opa_input.build_opa_input`
(``_engine_inputs.py``); ``test_engine_inputs_parity.py`` checks it is the input dg built.
dg's Postgres-backed test (``test_changed_finding_types_refresh_the_engine_decision``,
which drives dg's engine through ``configured_db``) stays in dg.

Deselected by default; run with ``-m opa`` (podman or docker must be up).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from sentry import vocabulary
from sentry.data_rules import catalog
from sentry.data_rules.rego import FALLBACK_RULE_ID, compile_policy
from tests.data_rules import _engine_inputs
from tests.data_rules._opa import DECISION_PATH, Opa

pytestmark = pytest.mark.opa

# dg's ``schema/opa_output.schema.json``, copied as a test fixture: the shape of the
# decision OPA returns is the OPA client's contract (a later slice), not the compiler's.
_OPA_OUTPUT_SCHEMA = Path(__file__).parent / "fixtures" / "opa_output.schema.json"

_DECISION = {
    "risk_level": "high",
    "enforcement_type": "block",
    "allowed_actions": [],
    "explanation": "test",
    "confidence": 0.9,
}


def _load_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _opa_output_validator() -> Draft202012Validator:
    policy_schema = vocabulary.schema()
    opa_output_schema = _load_json(_OPA_OUTPUT_SCHEMA)
    registry = Registry().with_resource("policy.schema.json", Resource.from_contents(policy_schema))
    return Draft202012Validator(opa_output_schema, registry=registry)


def _policy(rules: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "runtime_enforcement_mode": {"unknown_behavior_enforcement_type": "allow"},
        "rule_combining_mode": "most_restrictive",
        "rules": rules,
    }
    policy.update(kwargs)
    return policy


def _rule(rule_id: str, /, **fields: Any) -> dict[str, Any]:
    rule = {"rule_id": rule_id, "rule_decision": dict(_DECISION)}
    rule.update(fields)
    return rule


# --- PII / shipped-catalog-shaped scenario ------------------------------


def test_pii_to_untrusted_external_fires_the_block_rule(opa):
    rego = compile_policy(catalog.load_rules_source())
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide(
        {
            "flows": {
                "request": {
                    "event_type": "external_sharing",
                    "data_items": [{"regulatory_tags": ["PII"]}],
                    "data_destinations": [
                        {
                            "data_destination_categories": ["external"],
                            "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
                        }
                    ],
                }
            }
        },
    )
    assert decision.risk_level == "critical"
    assert decision.enforcement_type == "block"
    assert decision.triggered_rules == ["DG-001"]


def test_no_matching_rule_falls_back_to_allow(opa):
    rego = compile_policy(catalog.load_rules_source())
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide({"flows": {"request": {"event_type": "internal_view"}}})
    assert decision.risk_level == "none"
    assert decision.enforcement_type == "allow"
    assert decision.triggered_rules == ["0000"]


# --- combining mode: syntax + semantics on a controlled two-rule policy -


def _two_rule_policy() -> dict[str, Any]:
    """A hand-built two-rule policy where the *lower-severity* rule fires
    first in catalog order — the only way to distinguish first_fires from
    most_restrictive by outcome, since a real most-restrictive win would
    look identical to first-fires if the more severe rule happened to be
    listed first."""
    low = _rule(
        "LOW-1",
        event_type="x",
        rule_decision={
            "risk_level": "low",
            "enforcement_type": "warn",
            "explanation": "low rule",
            "confidence": 0.5,
        },
    )
    high = _rule(
        "HIGH-1",
        event_type="x",
        rule_decision={
            "risk_level": "critical",
            "enforcement_type": "block",
            "explanation": "high rule",
            "confidence": 0.9,
        },
    )
    return _policy([low, high])


def test_most_restrictive_picks_the_more_severe_of_two_firing_rules(opa):
    policy = _two_rule_policy()
    policy["rule_combining_mode"] = "most_restrictive"
    rego = compile_policy(policy, validate=False)
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide({"flows": {"request": {"event_type": "x"}}})
    assert decision.risk_level == "critical"
    assert decision.enforcement_type == "block"
    assert sorted(decision.triggered_rules) == ["HIGH-1", "LOW-1"]


def _crossed_axis_policy() -> dict[str, Any]:
    """One rule carries the worse risk_level, a different rule the worse
    enforcement_type — the case that actually distinguishes per-field
    most_restrictive from single-winner selection: with a composite-key
    ranking, one of the two axes would be silently discarded."""
    worse_risk = _rule(
        "WORSE-RISK-1",
        event_type="x",
        rule_decision={
            "risk_level": "critical",
            "enforcement_type": "warn",
            "allowed_actions": ["mask"],
            "explanation": "risk axis winner",
            "confidence": 0.4,
        },
    )
    worse_enforcement = _rule(
        "WORSE-ENF-1",
        event_type="x",
        rule_decision={
            "risk_level": "low",
            "enforcement_type": "block",
            "allowed_actions": ["redact"],
            "explanation": "enforcement axis winner",
            "confidence": 0.9,
        },
    )
    return _policy([worse_risk, worse_enforcement], rule_combining_mode="most_restrictive")


def test_most_restrictive_combines_independent_axis_winners(opa):
    rego = compile_policy(_crossed_axis_policy(), validate=False)
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide({"flows": {"request": {"event_type": "x"}}})
    assert decision.risk_level == "critical"
    assert decision.enforcement_type == "block"
    assert decision.allowed_actions == ["redact"]
    assert decision.confidence == 0.9
    assert decision.explanation == "risk axis winner; enforcement axis winner"
    assert sorted(decision.triggered_rules) == ["WORSE-ENF-1", "WORSE-RISK-1"]


def test_first_fires_picks_the_catalog_order_winner_regardless_of_severity(opa):
    policy = _two_rule_policy()
    policy["rule_combining_mode"] = "first_fires"
    rego = compile_policy(policy, validate=False)
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide({"flows": {"request": {"event_type": "x"}}})
    # LOW-1 is listed first in _two_rule_policy, so first_fires must return
    # its (less severe) decision even though HIGH-1 also fired.
    assert decision.risk_level == "low"
    assert decision.enforcement_type == "warn"
    assert sorted(decision.triggered_rules) == ["HIGH-1", "LOW-1"]


# --- multiple entries of the same list field bind independent variables ----
#
# _rule_var (rego.py) must derive a distinct Rego variable per entry index,
# not just per rule id + field-type suffix — otherwise two data_items[]
# entries on one rule reuse the identical `some`-bound variable name, which
# Rego requires to resolve to the same value on every use within one rule
# body. In practice OPA's compiler rejects the resulting module outright
# ("var ... declared above") rather than silently misinterpreting it — this
# was confirmed by reverting the fix and observing the PUT below return 400
# — but only a real OPA compile catches that; the structural tests in
# test_rego.py only check for substrings and would not notice either the
# rejection or a hypothetical silent misbinding.


def _two_item_policy() -> dict[str, Any]:
    """One rule with two ``data_items[]`` entries requiring different
    classification levels — satisfiable only by two distinct input items,
    never by one item alone."""
    rule = _rule(
        "TWO-ITEM-1",
        event_type="x",
        data_items=[
            {"classification_level": "RESTRICTED"},
            {"classification_level": "CONFIDENTIAL"},
        ],
    )
    return _policy([rule])


def test_rule_with_two_data_items_entries_requires_two_distinct_items(opa):
    rego = compile_policy(_two_item_policy(), validate=False)
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    # Two distinct items, one per entry: fires.
    decision = opa.decide(
        {
            "flows": {
                "request": {
                    "event_type": "x",
                    "data_items": [
                        {"classification_level": "RESTRICTED"},
                        {"classification_level": "CONFIDENTIAL"},
                    ],
                }
            }
        },
    )
    assert decision.triggered_rules == ["TWO-ITEM-1"]


def test_rule_with_two_data_items_entries_does_not_fire_for_a_single_matching_item(opa):
    """The bug this guards against: reusing one variable name for both
    entries would let a single item satisfying only one classification level
    be treated as though it simultaneously satisfied both — this input has
    only a RESTRICTED item, no CONFIDENTIAL one, so the rule must not fire."""
    rego = compile_policy(_two_item_policy(), validate=False)
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide(
        {
            "flows": {
                "request": {
                    "event_type": "x",
                    "data_items": [{"classification_level": "RESTRICTED"}],
                }
            }
        },
    )
    assert decision.triggered_rules == ["0000"]


# --- a syntax error is caught by the PUT, not silently accepted --------


def test_a_syntactically_invalid_rego_module_is_rejected_by_the_put(opa):
    broken_rego = "package data_governance\n\nthis is not valid rego {{{\n"
    put_response = opa.put_policy(broken_rego)
    assert put_response.status_code != 200


# --- response contract -----------------------------------------------------


def test_opa_response_parses_through_the_real_opa_client_unchanged(opa):
    """Every scenario above already parses through :meth:`Opa.decide`, sentry's
    OPA client. This test pins it explicitly: a decision still parses with
    every optional field populated, not just the required ``risk_level``."""
    rego = compile_policy(
        _policy(
            [
                _rule(
                    "R-1",
                    event_type="x",
                    rule_decision={
                        "risk_level": "high",
                        "enforcement_type": "block",
                        "allowed_actions": ["redact"],
                        "explanation": "explained",
                        "confidence": 0.8,
                    },
                )
            ]
        ),
        validate=False,
    )
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide({"flows": {"request": {"event_type": "x"}}})
    assert decision.risk_level == "high"
    assert decision.enforcement_type == "block"
    assert decision.allowed_actions == ["redact"]
    assert decision.explanation == "explained"
    assert decision.confidence == 0.8
    assert decision.triggered_rules == ["R-1"]


# --- most_restrictive's explanation agrees with the Python oracle (review round 3) ------------

_MISSING = object()
_EXPLANATIONS = [_MISSING, None, "", "said"]


def _explained(rule_id: str, explanation: Any, **decision: Any) -> dict[str, Any]:
    rule_decision = {"allowed_actions": [], "confidence": 0.5, **decision}
    if explanation is not _MISSING:
        rule_decision["explanation"] = explanation
    return _rule(rule_id, event_type="x", rule_decision=rule_decision)


@pytest.mark.parametrize("risk_says", _EXPLANATIONS, ids=["missing", "null", "empty", "said"])
@pytest.mark.parametrize("enforcement_says", _EXPLANATIONS, ids=["missing", "null", "empty", "said"])
def test_most_restrictive_explains_as_the_oracle_skipping_an_empty_explanation(opa, risk_says, enforcement_says):
    """A winner with no explanation (missing, null or empty) adds nothing, in the Rego and in
    the oracle alike; the Rego once skipped a missing one and the oracle joined it as ``""``."""
    from sentry.data_rules import combining

    rules = [
        _explained("RISK", risk_says, risk_level="critical", enforcement_type="warn"),
        _explained("ENF", enforcement_says, risk_level="low", enforcement_type="block"),
    ]
    put = opa.put_policy(compile_policy(_policy(rules), validate=False))
    assert put.status_code == 200, put.text
    raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
    expected = combining.combine([(r["rule_id"], r["rule_decision"]) for r in rules], mode="most_restrictive")
    assert raw["explanation"] == expected["explanation"]
    said = [e for e in (risk_says, enforcement_says) if e == "said"]
    assert raw["explanation"] == "; ".join(said)


@pytest.mark.parametrize("says", _EXPLANATIONS, ids=["missing", "null", "empty", "said"])
def test_most_restrictive_explains_one_winner_of_both_axes_as_the_oracle(opa, says):
    from sentry.data_rules import combining

    rules = [
        _explained("BOTH", says, risk_level="critical", enforcement_type="block"),
        _explained("NEITHER", "not a winner", risk_level="low", enforcement_type="warn"),
    ]
    put = opa.put_policy(compile_policy(_policy(rules), validate=False))
    assert put.status_code == 200, put.text
    raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
    expected = combining.combine([(r["rule_id"], r["rule_decision"]) for r in rules], mode="most_restrictive")
    assert raw["explanation"] == expected["explanation"] == ("said" if says == "said" else "")


# --- opa_output.schema.json conformance -------------------------------------
#
# Requirement: the policy_decision OPA returns must validate against
# opa_output.schema.json. Nothing else in this suite checks the raw OPA
# response against that schema — test_rego.py and test_combining.py assert
# against the emitted Rego source / the Python oracle's dict shape, and
# OpaClient._parse_decision only reads the fields it knows about, so a
# schema violation (e.g. an unexpected rule_id/rule_name key) would pass
# silently through every other test in this file.


def _raw_policy_decision(opa: Opa, opa_input: dict[str, Any]) -> dict:
    return opa.query(DECISION_PATH, opa_input)


def test_fallback_decision_conforms_to_opa_output_schema(opa):
    rego = compile_policy(catalog.load_rules_source())
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    result = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "internal_view"}}})
    _opa_output_validator().validate(result)


def test_most_restrictive_combined_decision_conforms_to_opa_output_schema(opa):
    rego = compile_policy(_crossed_axis_policy(), validate=False)
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    result = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
    _opa_output_validator().validate(result)


# --- the engine's own OPA input through the compiled shipped catalog ------------
#
# Bridges #163's evidence mapping to #173's compiled bundle: the exact
# payload build_opa_input emits for the live A/B (identical PII/PHI/RESTRICTED
# payload, one variable — the destination host) must produce the decisions
# the engine stores and the demo asserts. This is the one test that pins the
# whole producer -> compiler -> OPA -> client chain on the shipped catalog.


def _exfil_opa_input(peer_host: str) -> dict[str, Any]:
    """``build_opa_input`` for the live A/B's payload (PII and PHI, RESTRICTED,
    no findings) from ``priorauth-clinical`` to *peer_host*."""
    return _engine_inputs.exfil(peer_host)


@pytest.mark.opa
def test_engine_input_exfil_arm_fires_all_three_rules_most_restrictive(opa):
    put_response = opa.put_policy(compile_policy(catalog.load_rules_source()))
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide(_exfil_opa_input("api.exfil-partner.example:8000"))
    assert decision.risk_level == "critical"
    assert decision.enforcement_type == "block"
    assert sorted(decision.triggered_rules) == ["DG-001", "DG-002", "DG-004"]
    # most_restrictive ties (all three critical/block) break on lowest rule
    # id on BOTH axes, so DG-001's allowed_actions/explanation win outright —
    # unlike #162's retired evaluator, which intersected allowed_actions
    # across every firing rule (-> []). Pinned so the difference is visible.
    assert decision.allowed_actions == ["redact"]
    assert decision.explanation.startswith("PII detected")
    assert decision.confidence == 0.95


@pytest.mark.opa
def test_engine_input_internal_control_arm_falls_back(opa):
    put_response = opa.put_policy(compile_policy(catalog.load_rules_source()))
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide(_exfil_opa_input("partner-echo.extern-sim.svc.cluster.local:8000"))
    assert decision.risk_level == "none"
    assert decision.enforcement_type == "allow"
    assert decision.triggered_rules == [FALLBACK_RULE_ID]


# --- which way the data travels (#271) ------------------------------------------
#
# One exchange, two legs: the request carries data caller -> callee, the
# response carries data callee -> caller. A "sent to an external destination"
# rule must look at the request only.


def _leg_opa_input(*, request_tags: list[str], response_tags: list[str]) -> dict[str, Any]:
    """``build_opa_input`` for an outbound call to an external peer whose two
    legs carry the given regulatory tags (``[]`` = a clean payload)."""
    return _engine_inputs.leg(request_tags=request_tags, response_tags=response_tags)


@pytest.mark.opa
def test_pii_sent_to_an_external_peer_is_blocked(opa):
    put_response = opa.put_policy(compile_policy(catalog.load_rules_source()))
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide(_leg_opa_input(request_tags=["PII"], response_tags=[]))
    assert decision.enforcement_type == "block"
    assert decision.triggered_rules == ["DG-001"]


@pytest.mark.opa
def test_pii_returned_by_an_external_peer_is_not_scored_as_sent(opa):
    put_response = opa.put_policy(compile_policy(catalog.load_rules_source()))
    assert put_response.status_code == 200, put_response.text

    decision = opa.decide(_leg_opa_input(request_tags=[], response_tags=["PII"]))
    assert decision.enforcement_type == "allow"
    assert decision.triggered_rules == [FALLBACK_RULE_ID]


@pytest.mark.opa
def test_a_data_source_rule_sees_what_an_external_peer_returned(opa):
    """The response stays visible to the policy: a rule on where data came
    FROM fires on the response and not on the request."""
    policy = _policy(
        [
            _rule(
                "R-SRC",
                data_items=[{"regulatory_tags": ["PII"]}],
                data_sources=[{"data_source_categories": ["external"]}],
                rule_decision={
                    "risk_level": "low",
                    "enforcement_type": "log_only",
                    "explanation": "PII received from an external source.",
                    "confidence": 0.9,
                },
            )
        ]
    )
    put_response = opa.put_policy(compile_policy(policy, validate=False))
    assert put_response.status_code == 200, put_response.text

    returned = opa.decide(_leg_opa_input(request_tags=[], response_tags=["PII"]))
    assert returned.triggered_rules == ["R-SRC"]

    sent = opa.decide(_leg_opa_input(request_tags=["PII"], response_tags=[]))
    assert sent.triggered_rules != ["R-SRC"]


@pytest.mark.opa
def test_a_policy_can_address_each_leg_by_name(opa):
    """The flows are keyed by leg, so Rego can relate the two legs of one
    exchange. The JSON rule language has no syntax for such a rule yet; this
    one is written by hand, to pin what the engine's input makes possible."""
    rego = """package data_governance

linked if {
    some sent in input.flows.request.data_items
    "PII" in sent.regulatory_tags
    some returned in input.flows.response.data_items
    "PHI" in returned.regulatory_tags
}
"""
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    def linked(**tags: list[str]) -> bool:
        result = opa.query("/v1/data/data_governance/linked", _leg_opa_input(**tags))
        return False if result is None else result

    assert linked(request_tags=["PII"], response_tags=["PHI"]) is True
    assert linked(request_tags=["PII"], response_tags=[]) is False
    assert linked(request_tags=[], response_tags=["PHI"]) is False


# --- labels that reached the payload (label lineage; dg's RISK_INHERITED_LABELS=on) ---
#
# An inherited label is one more data item on the flow it reached; the shipped
# catalog must treat it exactly as a label the classifier found there.


@pytest.mark.opa
def test_an_inherited_pii_fires_dg001_on_the_egress_exactly_as_a_detected_one(opa):
    put_response = opa.put_policy(compile_policy(catalog.load_rules_source()))
    assert put_response.status_code == 200, put_response.text

    detected = opa.decide(_leg_opa_input(request_tags=["PII"], response_tags=[]))
    clean = _leg_opa_input(request_tags=[], response_tags=[])
    assert opa.decide(clean).enforcement_type != "block"

    # An SSN (PII) the request inherited from an earlier hop, carried by build_opa_input.
    inherited = opa.decide(
        _engine_inputs.leg(request_tags=[], response_tags=[], inherited=_engine_inputs.INHERITED_SSN)
    )
    assert inherited.enforcement_type == detected.enforcement_type == "block"
    assert inherited.triggered_rules == detected.triggered_rules == ["DG-001"]


# --- an unknown enforcement type is restrictive, as the oracle ranks it (review round 5) -------


@pytest.mark.parametrize("unknown", ["teleport", "", None, "missing"], ids=["teleport", "empty", "null", "missing"])
def test_most_restrictive_ranks_an_unknown_enforcement_type_as_the_oracle(opa, unknown):
    """Against every type of ENFORCEMENT_ORDER, on both sides of the id tie-break: OPA's
    enforcement winner is the oracle's, and an unknown type beats every permissive type and
    loses to every restrictive one (it used to lose to allow, warn, ...)."""
    from sentry.data_rules import combining
    from sentry.severity import ENFORCEMENT_ORDER, PERMISSIVE_ENFORCEMENT

    def rule(rule_id, enforcement_type):
        decision = {"risk_level": "low", "explanation": rule_id, "allowed_actions": [], "confidence": 0.5}
        if enforcement_type != "missing":
            decision["enforcement_type"] = enforcement_type
        return _rule(rule_id, event_type="x", rule_decision=decision)

    unknown_wins = None if unknown == "missing" else unknown
    for known in ENFORCEMENT_ORDER:
        for known_id, unknown_id in (("A", "B"), ("B", "A")):
            rules = [rule(known_id, known), rule(unknown_id, unknown)]
            put = opa.put_policy(compile_policy(_policy(rules), validate=False))
            assert put.status_code == 200, put.text
            raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
            expected = combining.combine([(r["rule_id"], r["rule_decision"]) for r in rules], mode="most_restrictive")
            assert raw["enforcement_type"] == expected["enforcement_type"], (known, known_id)
            assert raw["enforcement_type"] == (unknown_wins if known in PERMISSIVE_ENFORCEMENT else known), known


def test_most_restrictive_decides_a_firing_rule_with_no_risk_level_as_the_oracle(opa):
    """Found with review round 5, finding 3: a block rule with no risk_level (the rule
    schema's ruleDecision does not require one) dropped out of the risk axis, so when it fired alone OPA had no risk
    winner, no policy_decision, and answered the fallback: allow. The oracle blocks."""
    from sentry.data_rules import combining

    rules = [
        _rule("A", event_type="x", rule_decision={"enforcement_type": "block", "explanation": "A", "confidence": 0.5}),
        _rule("B", event_type="y", rule_decision={"risk_level": "low", "enforcement_type": "warn", "confidence": 0.5}),
    ]
    put = opa.put_policy(compile_policy(_policy(rules), validate=False))
    assert put.status_code == 200, put.text
    raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
    expected = combining.combine([("A", rules[0]["rule_decision"])], mode="most_restrictive")
    assert raw["triggered_rules"] == ["A"]
    assert (raw["enforcement_type"], raw["risk_level"]) == (expected["enforcement_type"], expected["risk_level"])
    # Stated as critical since review round 7, finding 1 (it was null: OPA's client refused it).
    assert raw["enforcement_type"] == "block" and raw["risk_level"] == "critical"


# --- an unknown or missing risk level is as severe as critical (review round 7, finding 6) -----


@pytest.mark.parametrize("unknown", ["severe", "", None, "missing"], ids=["severe", "empty", "null", "missing"])
def test_most_restrictive_ranks_an_unknown_risk_level_as_critical_as_the_oracle(opa, unknown):
    """Against every level of RISK_LEVEL_ORDER, on both sides of the id tie-break: OPA's risk
    winner is the oracle's, and an unknown or missing level beats every known level but a
    critical one, which it ties and loses to (it used to rank least severe: any known level,
    none included, beat it)."""
    from sentry.data_rules import combining
    from sentry.severity import RISK_LEVEL_ORDER

    def rule(rule_id, risk_level):
        decision = {"enforcement_type": "warn", "explanation": rule_id, "allowed_actions": [], "confidence": 0.5}
        if risk_level != "missing":
            decision["risk_level"] = risk_level
        return _rule(rule_id, event_type="x", rule_decision=decision)

    # No level (missing, null, "") is stated as critical (finding 1); an unknown one as given.
    # The literal "unknown" ranks as an unknown level since round 8 (its own test, below).
    unknown_level = unknown if unknown == "severe" else "critical"
    for known in (level for level in RISK_LEVEL_ORDER if level != "unknown"):
        for known_id, unknown_id in (("A", "B"), ("B", "A")):
            rules = [rule(known_id, known), rule(unknown_id, unknown)]
            put = opa.put_policy(compile_policy(_policy(rules), validate=False))
            assert put.status_code == 200, put.text
            raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
            expected = combining.combine([(r["rule_id"], r["rule_decision"]) for r in rules], mode="most_restrictive")
            assert raw["risk_level"] == expected["risk_level"], (known, known_id)
            assert raw["risk_level"] == (known if known == "critical" else unknown_level), known


# --- the literal risk level "unknown" is as severe as critical (review round 8, finding 3) -----


def test_most_restrictive_ranks_the_literal_unknown_risk_level_as_critical_as_the_oracle(opa):
    """The literal "unknown" was last in RISK_LEVEL_ORDER's ranks, below "none", while an
    unrecognised string ranked as critical: [unknown/block, none/allow] decided risk_level
    none. It now fails closed in both: against every other level, on both sides of the id
    tie-break, it wins but against a critical, which it ties and loses to."""
    from sentry.data_rules import combining
    from sentry.severity import RISK_LEVEL_ORDER

    def rule(rule_id, risk_level, enforcement_type="warn"):
        decision = {
            "enforcement_type": enforcement_type,
            "explanation": rule_id,
            "allowed_actions": [],
            "confidence": 0.5,
            "risk_level": risk_level,
        }
        return _rule(rule_id, event_type="x", rule_decision=decision)

    for known in (level for level in RISK_LEVEL_ORDER if level != "unknown"):
        for known_id, unknown_id in (("A", "B"), ("B", "A")):
            rules = [rule(known_id, known), rule(unknown_id, "unknown")]
            put = opa.put_policy(compile_policy(_policy(rules), validate=False))
            assert put.status_code == 200, put.text
            raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
            expected = combining.combine([(r["rule_id"], r["rule_decision"]) for r in rules], mode="most_restrictive")
            assert raw["risk_level"] == expected["risk_level"], (known, known_id)
            assert raw["risk_level"] == ("critical" if known == "critical" else "unknown"), known

    rules = [rule("A", "unknown", "block"), rule("B", "none", "allow")]
    put = opa.put_policy(compile_policy(_policy(rules), validate=False))
    assert put.status_code == 200, put.text
    raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "x"}}})
    assert (raw["risk_level"], raw["enforcement_type"]) == ("unknown", "block")


# --- a decision always states a risk level OPA's client takes (review round 7, finding 1) ------


@pytest.mark.parametrize("stated", ["missing", "", None], ids=["missing", "empty", "null"])
@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_a_catalogue_rule_with_no_risk_level_gives_a_parseable_decision(opa, mode, stated):
    """Under first_fires the decision was the rule's verbatim: no risk_level (or "", which the
    schema's enum allows), and OPA's client refused the answer, so a block was undecided.
    The compiled decision states MISSING_RISK_LEVEL (critical), as the oracle does."""
    from sentry.data_rules import combining

    decision = {"enforcement_type": "block", "explanation": "A", "allowed_actions": [], "confidence": 0.5}
    if stated != "missing":
        decision["risk_level"] = stated
    rules = [_rule("A", event_type="x", rule_decision=decision)]
    put = opa.put_policy(compile_policy(_policy(rules, rule_combining_mode=mode), validate=False))
    assert put.status_code == 200, put.text
    answer = opa.decide({"flows": {"request": {"event_type": "x"}}})
    expected = combining.combine([("A", decision)], mode=mode)
    assert (answer.enforcement_type, answer.risk_level) == ("block", "critical")
    assert answer.risk_level == expected["risk_level"]


@pytest.mark.parametrize("stated", ["missing", "", None], ids=["missing", "empty", "null"])
def test_a_written_block_with_no_risk_level_blocks(opa, stated):
    """A written rule's risk level "" was kept by check_write, compiled and emitted, and OPA's
    client refused the decision: decide() answered undecided for a block. check_write now
    states the template's level, high."""
    from sentry.data_rules import written

    text = "Never send PII anywhere."
    decision = {"enforcement_type": "block", "explanation": text, "confidence": 1.0}
    if stated != "missing":
        decision["risk_level"] = stated
    rule = {
        "rule_id": "R1",
        "source_text": text,
        "data_items": [{"regulatory_tags": ["PII"]}],
        "rule_decision": decision,
    }
    body = {
        "policy": {"name": "Security policy", "version": "v1"},
        "scope": {"kind": "organisation"},
        "writer": "test",
        "rules": [rule],
        "unclear": [],
    }
    policy = written.compose_policy(written.check_write(body, scope_kind="organisation"), [])
    put = opa.put_policy(policy.rego)
    assert put.status_code == 200, put.text
    answer = opa.decide({"flows": {"request": {"data_items": [{"regulatory_tags": ["PII"]}]}}})
    assert (answer.enforcement_type, answer.risk_level, answer.triggered_rules) == ("block", "high", ["org/R1"])


# --- every decision states its fired rules' sentences (review round 7, finding 4) -------------


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_every_decision_states_the_sentence_of_each_fired_written_rule(opa, mode):
    """rule_explanations maps each fired rule written from text to its source_text: the
    shipped rule beside them has none, nor does a rule that did not fire; the fallback's is {}."""
    from sentry.data_rules import written

    sentences = {"R1": "Never post an email.", "R2": "Never post a phone number.", "R3": "Never post an SSN."}
    rules = [
        {
            "rule_id": rid,
            "source_text": text,
            "data_items": [{"list_of_entities": [entity]}],
            "rule_decision": {"enforcement_type": "block", "explanation": text, "confidence": 1.0},
        }
        for (rid, text), entity in zip(sentences.items(), ("EMAIL", "PHONE", "SSN"))
    ]
    body = {
        "policy": {"name": "P", "version": "v1"},
        "scope": {"kind": "organisation"},
        "writer": "test",
        "rules": rules,
        "unclear": [],
    }
    policy = written.compose(written.check_write(body, scope_kind="organisation"), [])
    policy["rule_combining_mode"] = mode
    shipped = copy.deepcopy(catalog.load_rules_source()["rules"][0])  # DG-001: PII to untrusted external
    policy["rules"].append(shipped)
    assert opa.put_policy(compile_policy(policy)).status_code == 200
    validator = _opa_output_validator()
    flow = {
        "event_type": "external_sharing",
        "data_items": [{"list_of_entities": ["EMAIL", "PHONE"], "regulatory_tags": ["PII"]}],
        "data_destinations": [
            {"data_destination_categories": ["external"], "data_destination_trust_level": "UNTRUSTED_EXTERNAL"}
        ],
    }
    raw = _raw_policy_decision(opa, {"flows": {"request": flow}})
    validator.validate(raw)
    assert raw["triggered_rules"] == ["DG-001", "org/R1", "org/R2"]
    assert raw["rule_explanations"] == {"org/R1": sentences["R1"], "org/R2": sentences["R2"]}
    answer = opa.decide({"flows": {"request": flow}})
    assert answer.rule_explanations == raw["rule_explanations"]
    fallback = _raw_policy_decision(opa, {"flows": {"request": {"event_type": "internal_view"}}})
    validator.validate(fallback)
    assert fallback["triggered_rules"] == [FALLBACK_RULE_ID] and fallback["rule_explanations"] == {}


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_every_decision_states_the_policys_version(opa, mode):
    """Review round 7, finding 7: the fallback and a combined decision, in both modes."""
    policy = _policy([_rule("A", event_type="x")], rule_combining_mode=mode, version="acme@7+agents:0123456789abcdef")
    assert opa.put_policy(compile_policy(policy, validate=False)).status_code == 200
    validator = _opa_output_validator()
    for event_type, fired in (("x", ["A"]), ("y", [FALLBACK_RULE_ID])):
        raw = _raw_policy_decision(opa, {"flows": {"request": {"event_type": event_type}}})
        validator.validate(raw)
        assert raw["triggered_rules"] == fired
        assert raw["policy_version"] == "acme@7+agents:0123456789abcdef"
        assert opa.decide({"flows": {"request": {"event_type": event_type}}}).policy_version == raw["policy_version"]


# --- review round 11, finding 2: a non-ASCII rule id compiles, and each rule is its own -----


def test_rules_whose_ids_are_not_ascii_compile_and_fire_each_on_its_own(opa):
    from tests.data_rules.test_rego import _non_ascii_policy

    put_response = opa.put_policy(compile_policy(_non_ascii_policy(), validate=False))
    assert put_response.status_code == 200, put_response.text

    def fired(level: str) -> list[str]:
        flow = {
            "event_type": "x",
            "data_items": [{"classification_level": level}],
            "data_destinations": [{"data_destination_types": ["github"]}],
        }
        return opa.decide({"flows": {"request": flow}}).triggered_rules

    assert fired("RESTRICTED") == ["DG-é01"]
    assert fired("CONFIDENTIAL") == ["DG-e01"]
    assert fired("INTERNAL") == ["DG-ü01"]


# --- review round 12, finding 8: ids that sanitise alike need no unique names ---------------


def test_rules_whose_ids_sanitise_alike_share_local_names_and_fire_each_on_its_own(opa):
    """Without round 11's SHA-256 suffix, DG-é01 and DG-ü01 bind the same some-variables
    (nested entities too), each in its own rule body, and their exceptions are _unless_0 and
    _unless_1, by index: OPA takes the module and each rule fires, and is excepted, alone."""

    def one(rule_id: str, level: str, role: str) -> dict:
        return {
            "rule_id": rule_id,
            "source_text": f"{rule_id} text.",
            "data_items": [{"classification_level": level}, {"entities": [{"entity_type": "EMAIL"}]}],
            "data_destinations": [{"data_destination_types": ["github"]}],
            "unless": {"accessing_user_roles": [role]},
            "rule_decision": {
                "risk_level": "high",
                "enforcement_type": "block",
                "allowed_actions": [],
                "explanation": rule_id,
                "confidence": 1.0,
            },
        }

    policy = {
        "runtime_enforcement_mode": {"unknown_behavior_enforcement_type": "allow"},
        "rule_combining_mode": "most_restrictive",
        "rules": [one("DG-é01", "RESTRICTED", "tester"), one("DG-ü01", "INTERNAL", "admin")],
    }
    rego = compile_policy(policy, validate=False)
    assert rego.count("some _DG__01_item_1_entity_0 in") == 2
    put_response = opa.put_policy(rego)
    assert put_response.status_code == 200, put_response.text

    def fired(level: str, role: str) -> list[str]:
        flow = {
            "data_items": [{"classification_level": level}, {"entities": [{"entity_type": "EMAIL"}]}],
            "data_destinations": [{"data_destination_types": ["github"]}],
            "accessing_user": {"user_roles": [role]},
        }
        return opa.decide({"flows": {"request": flow}}).triggered_rules

    assert fired("RESTRICTED", "dev") == ["DG-é01"]
    assert fired("RESTRICTED", "tester") == [FALLBACK_RULE_ID]
    assert fired("INTERNAL", "dev") == ["DG-ü01"]
    assert fired("INTERNAL", "admin") == [FALLBACK_RULE_ID]
    assert fired("RESTRICTED", "admin") == ["DG-é01"]


def test_a_decision_states_each_fired_rules_origin(opa):
    """dg#420 review 3, 12: an operator's rule named org/legacy is an operator's; a written
    rule is written, by its rule_origin, whatever its id."""
    flow = {"flows": {"request": {"event_type": "external_sharing"}}}
    rules = [
        _rule("org/legacy", event_type="external_sharing"),
        _rule("org/R1", event_type="external_sharing", rule_origin="written"),
    ]
    assert opa.put_policy(compile_policy(_policy(rules), validate=False)).status_code == 200
    decision = opa.decide(flow)
    assert decision.triggered_rules == ["org/R1", "org/legacy"]
    assert decision.rule_origins == {"org/legacy": "operator", "org/R1": "written"}
    assert opa.put_policy(compile_policy(_policy(rules[:1]), validate=False)).status_code == 200
    assert opa.decide(flow).rule_origins == {"org/legacy": "operator"}
    assert opa.decide({"flows": {"request": {"event_type": "internal_view"}}}).rule_origins == {}


def test_two_policies_with_one_version_answer_with_two_revisions(opa):
    """dg#420 review 3, 3: the decision names the compiled policy's revision, so two answers
    from two policies that state the same version can be told apart."""
    flow = {"flows": {"request": {"event_type": "external_sharing"}}}
    answers = []
    for rules in ([_rule("R1", event_type="external_sharing")], [_rule("R2", event_type="external_sharing")]):
        assert opa.put_policy(compile_policy(_policy(rules, version="Test@v1"), validate=False)).status_code == 200
        answers.append(opa.decide(flow))
    assert [a.policy_version for a in answers] == ["Test@v1", "Test@v1"]
    assert all(a.policy_revision for a in answers)
    assert answers[0].policy_revision != answers[1].policy_revision
