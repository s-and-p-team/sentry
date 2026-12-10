"""Tests for ``data_governance.risk.rules.combining`` (issue #173).

:func:`combining.combine` is the exhaustively-tested Python oracle for the
policy-level rule-combining semantics; ``tests/risk/rules/test_rego_opa.py``
checks that the Rego :mod:`data_governance.risk.rules.rego` compiles agrees
with it on the same inputs. This file covers the oracle itself in isolation
— modes crossed with firing sets (empty, single, unranked values,
``first_fires`` ordering, and ``most_restrictive``'s independent per-field
axes) — so a disagreement surfaced by the OPA tests can be traced to either
side rather than debugged from scratch there.

``most_restrictive`` picks two winners independently — the firing decision
ranking most severe on ``RISK_LEVEL_ORDER`` (supplies ``risk_level``) and the
one ranking most severe on ``ENFORCEMENT_ORDER`` (supplies
``enforcement_type``, ``allowed_actions``, and ``confidence`` together, so
those three stay one rule's consistent judgment). ``explanation`` is the two
winners' explanations joined with ``"; "``, deduplicated to one when the same
rule wins both axes; a rule that fires but wins neither axis contributes
nothing beyond its id in ``triggered_rules``. Ties on either axis break on
rule id, lowest first — deterministic, not arbitrary.
"""

from __future__ import annotations

import pytest

from sentry.data_rules.combining import combine

# --- empty input -------------------------------------------------------------


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_empty_firing_decisions_raises(mode: str):
    """No rule fired: the caller must fall back to the policy's own default
    rule decision rather than get a fabricated result from this function,
    which has no fallback values of its own."""
    with pytest.raises(ValueError, match="empty"):
        combine([], mode=mode)


def test_unrecognized_mode_raises():
    decision = {"risk_level": "low", "enforcement_type": "warn"}
    with pytest.raises(ValueError, match="mode must be one of"):
        combine([("R-1", decision)], mode="bogus")


# --- single firing rule: both modes agree ------------------------------------


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
def test_single_firing_rule_is_returned_verbatim_plus_metadata(mode: str):
    decision = {
        "risk_level": "high",
        "enforcement_type": "block",
        "allowed_actions": ["redact"],
        "explanation": "because",
        "confidence": 0.9,
    }
    result = combine([("R-1", decision)], mode=mode)
    assert result["risk_level"] == "high"
    assert result["enforcement_type"] == "block"
    assert result["allowed_actions"] == ["redact"]
    assert result["explanation"] == "because"
    assert result["confidence"] == 0.9
    assert result["triggered_rules"] == ["R-1"]
    assert result["rule_combining_mode"] == mode


def test_missing_allowed_actions_defaults_to_empty_list():
    """A rule_decision with no allowed_actions key (schema does not require
    it) combines to ``[]``, not ``None`` or a KeyError."""
    decision = {"risk_level": "low", "enforcement_type": "warn"}
    result = combine([("R-1", decision)], mode="first_fires")
    assert result["allowed_actions"] == []


# --- first_fires: catalog order wins, regardless of severity ----------------


def test_first_fires_picks_the_first_rule_even_when_less_severe():
    low = {"risk_level": "low", "enforcement_type": "warn", "explanation": "low"}
    high = {"risk_level": "critical", "enforcement_type": "block", "explanation": "high"}
    result = combine([("LOW-1", low), ("HIGH-1", high)], mode="first_fires")
    assert result["explanation"] == "low"
    assert result["risk_level"] == "low"


def test_first_fires_respects_caller_supplied_order_not_id_sort():
    """``combine`` trusts the list order it is given (catalog order) — it
    does not re-sort by rule id. Rule id ``Z-1`` listed first still wins
    over ``A-1`` listed second."""
    first = {"risk_level": "low", "enforcement_type": "warn", "explanation": "first"}
    second = {"risk_level": "low", "enforcement_type": "warn", "explanation": "second"}
    result = combine([("Z-1", first), ("A-1", second)], mode="first_fires")
    assert result["explanation"] == "first"


def test_first_fires_reports_every_triggered_rule_sorted():
    """``triggered_rules`` is sorted regardless of which rule's decision
    fields won — sorting is about deterministic reporting, not selection."""
    a = {"risk_level": "low", "enforcement_type": "warn"}
    b = {"risk_level": "critical", "enforcement_type": "block"}
    result = combine([("Z-1", a), ("A-1", b)], mode="first_fires")
    assert result["triggered_rules"] == ["A-1", "Z-1"]


# --- most_restrictive: severity wins, regardless of order --------------------


def test_most_restrictive_picks_the_more_severe_risk_level_regardless_of_order():
    low = {"risk_level": "low", "enforcement_type": "warn", "explanation": "low"}
    critical = {
        "risk_level": "critical",
        "enforcement_type": "block",
        "explanation": "critical",
    }
    result = combine([("LOW-1", low), ("CRIT-1", critical)], mode="most_restrictive")
    # CRIT-1 also has the worse enforcement_type, so it wins both axes and
    # the explanation is not duplicated.
    assert result["explanation"] == "critical"
    assert result["risk_level"] == "critical"

    # Order reversed: same winner.
    result_reversed = combine([("CRIT-1", critical), ("LOW-1", low)], mode="most_restrictive")
    assert result_reversed["explanation"] == "critical"


def test_most_restrictive_enforcement_type_is_independent_of_risk_level():
    """Two rules at the same risk_level but different enforcement severity:
    enforcement_type, allowed_actions, and confidence all come from whichever
    ranks most severe on ENFORCEMENT_ORDER, independent of the risk_level
    axis."""
    block = {
        "risk_level": "high",
        "enforcement_type": "block",
        "allowed_actions": ["redact"],
        "confidence": 0.8,
        "explanation": "block",
    }
    warn = {
        "risk_level": "high",
        "enforcement_type": "warn",
        "allowed_actions": ["mask"],
        "confidence": 0.5,
        "explanation": "warn",
    }
    result = combine([("WARN-1", warn), ("BLOCK-1", block)], mode="most_restrictive")
    assert result["enforcement_type"] == "block"
    assert result["allowed_actions"] == ["redact"]
    assert result["confidence"] == 0.8
    # Both rules tie on risk_level ("high"): the risk winner breaks the tie
    # on rule id (BLOCK-1 < WARN-1), so both axes land on the same rule and
    # the explanation is not duplicated.
    assert result["explanation"] == "block"


def test_most_restrictive_fully_tied_decision_breaks_tie_on_lowest_rule_id():
    """Two rules tied on both risk_level and enforcement_type: the lower
    rule id wins each axis — a deterministic, not arbitrary, tie-break
    matching the Rego compiler's own ``sort([[rank, id], ...])[0]``
    construct."""
    first = {"risk_level": "high", "enforcement_type": "block", "explanation": "first"}
    second = {"risk_level": "high", "enforcement_type": "block", "explanation": "second"}
    result = combine([("B-1", second), ("A-1", first)], mode="most_restrictive")
    assert result["explanation"] == "first"


def test_most_restrictive_reports_every_triggered_rule_sorted():
    a = {"risk_level": "low", "enforcement_type": "warn"}
    b = {"risk_level": "critical", "enforcement_type": "block"}
    result = combine([("Z-1", a), ("A-1", b)], mode="most_restrictive")
    assert result["triggered_rules"] == ["A-1", "Z-1"]


def test_most_restrictive_across_three_rules_picks_the_most_severe_per_axis():
    low = {"risk_level": "low", "enforcement_type": "warn", "explanation": "low"}
    medium = {
        "risk_level": "medium",
        "enforcement_type": "notify",
        "explanation": "medium",
    }
    critical = {
        "risk_level": "critical",
        "enforcement_type": "block",
        "explanation": "critical",
    }
    result = combine(
        [("LOW-1", low), ("CRIT-1", critical), ("MED-1", medium)],
        mode="most_restrictive",
    )
    # CRIT-1 wins both axes (worst risk_level and worst enforcement_type):
    # its explanation is not duplicated, and MED-1/LOW-1 contribute nothing.
    assert result["explanation"] == "critical"
    assert result["risk_level"] == "critical"
    assert result["enforcement_type"] == "block"


# --- unranked values never crash the comparison ------------------------------


def test_most_restrictive_treats_an_unranked_risk_level_as_critical():
    """A risk_level not present in RISK_LEVEL_ORDER (e.g. a stray value from
    a data bug) fails closed: as severe as critical (review round 7, finding 6;
    it ranked after every recognized value, so any known level beat it)."""
    unranked = {
        "risk_level": "not_a_real_level",
        "enforcement_type": "warn",
        "explanation": "unranked",
    }
    recognized = {
        "risk_level": "low",
        "enforcement_type": "warn",
        "explanation": "recognized",
    }
    result = combine([("UNRANKED-1", unranked), ("LOW-1", recognized)], mode="most_restrictive")
    assert result["risk_level"] == "not_a_real_level"
    assert result["explanation"] == "unranked; recognized"  # LOW-1 wins the enforcement tie on id


def test_most_restrictive_treats_a_none_risk_level_as_critical():
    """A rule_decision missing risk_level entirely (``.get`` returns
    ``None``) fails closed too — exercised via the ``None`` case
    specifically since it's the shape a genuinely incomplete rule_decision
    produces."""
    missing = {"enforcement_type": "warn", "explanation": "missing"}
    recognized = {
        "risk_level": "low",
        "enforcement_type": "warn",
        "explanation": "recognized",
    }
    result = combine([("MISSING-1", missing), ("LOW-1", recognized)], mode="most_restrictive")
    # Stated as the compiled policy states it (review round 7, finding 1): critical.
    assert result["risk_level"] == "critical"
    assert result["explanation"] == "missing; recognized"


@pytest.mark.parametrize("mode", ["first_fires", "most_restrictive"])
@pytest.mark.parametrize("stated", ["missing", None, ""], ids=["missing", "null", "empty"])
def test_a_decision_that_states_no_risk_level_states_critical(mode, stated):
    """Review round 7, finding 1: under first_fires the decision was the rule's verbatim, with
    no risk level (or ""), which OPA's client refuses: a block was undecided. The compiled
    policy states MISSING_RISK_LEVEL, in both modes, and so does the oracle."""
    from sentry.severity import MISSING_RISK_LEVEL

    decision = {"enforcement_type": "block", "explanation": "x", "confidence": 1.0}
    if stated != "missing":
        decision["risk_level"] = stated
    assert MISSING_RISK_LEVEL == "critical"
    assert combine([("R", decision)], mode=mode)["risk_level"] == "critical"
    assert "risk_level" not in decision or decision["risk_level"] == stated, "the caller's decision is not changed"


def test_most_restrictive_both_axes_unranked_breaks_tie_on_lowest_rule_id():
    """Two decisions missing both risk_level and enforcement_type: neither
    axis can rank them apart, so the lower rule id wins both axes —
    deterministic, not arbitrary."""
    first = {"explanation": "first"}
    second = {"explanation": "second"}
    result = combine([("B-1", second), ("A-1", first)], mode="most_restrictive")
    assert result["explanation"] == "first"


def test_most_restrictive_risk_level_tied_unranked_enforcement_axis_independent():
    """Two decisions both missing risk_level (tied, unranked): the
    enforcement axis still picks its own independent winner per
    ENFORCEMENT_ORDER — ``notify`` outranks ``warn`` — regardless of the
    risk_level tie."""
    warn = {"enforcement_type": "warn", "explanation": "warn"}
    notify = {"enforcement_type": "notify", "explanation": "notify"}
    result = combine([("A-1", warn), ("B-1", notify)], mode="most_restrictive")
    assert result["enforcement_type"] == "notify"
    # risk_level axis ties (both unranked) and breaks on rule id (A-1 <
    # B-1); enforcement axis independently picks B-1 ("notify"). Different
    # winners on each axis -> merged explanation.
    assert result["explanation"] == "warn; notify"


# --- new coverage: per-field provenance and explanation merging -------------


def test_most_restrictive_allowed_actions_come_from_the_enforcement_winner():
    risk_winner = {
        "risk_level": "critical",
        "enforcement_type": "warn",
        "allowed_actions": ["mask"],
        "explanation": "risk",
    }
    enf_winner = {
        "risk_level": "low",
        "enforcement_type": "block",
        "allowed_actions": ["redact"],
        "explanation": "enf",
    }
    result = combine([("RISK-1", risk_winner), ("ENF-1", enf_winner)], mode="most_restrictive")
    assert result["allowed_actions"] == ["redact"]


def test_most_restrictive_confidence_comes_from_the_enforcement_winner():
    risk_winner = {
        "risk_level": "critical",
        "enforcement_type": "warn",
        "confidence": 0.4,
        "explanation": "risk",
    }
    enf_winner = {
        "risk_level": "low",
        "enforcement_type": "block",
        "confidence": 0.9,
        "explanation": "enf",
    }
    result = combine([("RISK-1", risk_winner), ("ENF-1", enf_winner)], mode="most_restrictive")
    assert result["confidence"] == 0.9


def test_most_restrictive_explanations_merge_in_risk_then_enforcement_order():
    risk_winner = {
        "risk_level": "critical",
        "enforcement_type": "warn",
        "explanation": "risk explains",
    }
    enf_winner = {
        "risk_level": "low",
        "enforcement_type": "block",
        "explanation": "enf explains",
    }
    result = combine([("ENF-1", enf_winner), ("RISK-1", risk_winner)], mode="most_restrictive")
    assert result["explanation"] == "risk explains; enf explains"


def test_most_restrictive_rule_winning_neither_axis_contributes_no_explanation():
    risk_winner = {
        "risk_level": "critical",
        "enforcement_type": "allow",
        "explanation": "risk",
    }
    enf_winner = {
        "risk_level": "low",
        "enforcement_type": "block",
        "explanation": "enf",
    }
    neither = {
        "risk_level": "medium",
        "enforcement_type": "warn",
        "explanation": "neither",
    }
    result = combine(
        [("RISK-1", risk_winner), ("ENF-1", enf_winner), ("NEITHER-1", neither)],
        mode="most_restrictive",
    )
    assert result["explanation"] == "risk; enf"
    assert "neither" not in result["explanation"]
    assert result["triggered_rules"] == ["ENF-1", "NEITHER-1", "RISK-1"]


def test_most_restrictive_same_rule_winning_both_axes_deduplicates_explanation():
    both = {
        "risk_level": "critical",
        "enforcement_type": "block",
        "explanation": "both",
    }
    loser = {
        "risk_level": "low",
        "enforcement_type": "allow",
        "explanation": "loser",
    }
    result = combine([("BOTH-1", both), ("LOSER-1", loser)], mode="most_restrictive")
    assert result["explanation"] == "both"


@pytest.mark.parametrize("empty", ["missing", None, ""])
def test_most_restrictive_skips_a_winner_with_no_explanation(empty):
    # Review round 3: the oracle joined a missing explanation as "", giving "; enforcement".
    risk = {"risk_level": "critical", "enforcement_type": "warn"}
    if empty != "missing":
        risk["explanation"] = empty
    enforcement = {"risk_level": "low", "enforcement_type": "block", "explanation": "enforcement"}
    result = combine([("RISK", risk), ("ENF", enforcement)], mode="most_restrictive")
    assert result["explanation"] == "enforcement"
    no_one = combine([("RISK", risk), ("ENF", {**enforcement, "explanation": ""})], mode="most_restrictive")
    assert no_one["explanation"] == ""


# --- an unknown enforcement type is restrictive (review round 5) ----------------------------

_UNKNOWN_ENFORCEMENT = ["teleport", "", None, "missing"]


def _enforcing(enforcement_type, explanation):
    decision = {"risk_level": "low", "explanation": explanation}
    if enforcement_type != "missing":
        decision["enforcement_type"] = enforcement_type
    return decision


@pytest.mark.parametrize("unknown", _UNKNOWN_ENFORCEMENT, ids=["teleport", "empty", "null", "missing"])
def test_most_restrictive_ranks_an_unknown_enforcement_type_before_every_permissive_one(unknown):
    """An enforcement type ENFORCEMENT_ORDER does not rank used to rank after allow, so an
    allow (or any permissive type) beat it. It now ranks just before the permissive ones:
    it beats every permissive type and loses to every restrictive one."""
    from sentry.severity import PERMISSIVE_ENFORCEMENT, RESTRICTIVE_ENFORCEMENT

    for known in PERMISSIVE_ENFORCEMENT:
        # The known rule sorts first by id, so only the rank can make the unknown win.
        result = combine(
            [("A", _enforcing(known, "known")), ("B", _enforcing(unknown, "unknown"))], mode="most_restrictive"
        )
        assert result["enforcement_type"] == (None if unknown == "missing" else unknown), known
    for known in RESTRICTIVE_ENFORCEMENT:
        result = combine(
            [("B", _enforcing(known, "known")), ("A", _enforcing(unknown, "unknown"))], mode="most_restrictive"
        )
        assert result["enforcement_type"] == known, known


# --- the literal risk level "unknown" is as severe as critical (review round 8, finding 3) -----


def test_most_restrictive_ranks_the_literal_unknown_risk_level_as_critical():
    """[unknown/block, none/allow] combined to risk_level none: the literal "unknown" ranked
    last, below none. It fails closed, as an unrecognised level does: it wins against every
    level but critical."""
    unknown = {"risk_level": "unknown", "enforcement_type": "block", "explanation": "unknown"}
    none = {"risk_level": "none", "enforcement_type": "allow", "explanation": "none"}
    result = combine([("A", unknown), ("B", none)], mode="most_restrictive")
    assert (result["risk_level"], result["enforcement_type"]) == ("unknown", "block")
    result = combine([("A", none), ("B", unknown)], mode="most_restrictive")
    assert result["risk_level"] == "unknown"
    critical = {**none, "risk_level": "critical"}
    assert combine([("A", unknown), ("B", critical)], mode="most_restrictive")["risk_level"] == "critical"
