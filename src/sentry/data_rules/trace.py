"""The trace roll-up: one trace's risk from its interactions' current risk records.
Moved from dg's ``data_governance/risk/engine/trace_aggregate.py`` (dg issue #102,
PRD-SENTRY-001 v8 §6.3, FR-DAS-021).

A plain function over a plain dataclass, no database: dg's ``trace_compute.py`` is the
I/O shell that gathers the trace's current (latest-version) interaction risk records
and hands them to :func:`aggregate_trace_risk`.

The roll-up mode for ``trace_risk_level``/``trace_enforcement_type`` is a parameter
(dg reads ``RISK_TRACE_AGGREGATION_RISK_LEVEL_MODE``/
``RISK_TRACE_AGGREGATION_ENFORCEMENT_TYPE_MODE`` and passes them), so a future
compounding strategy can replace ``severity_max`` without changing
:func:`aggregate_trace_risk`'s signature. ``"severity_max"`` (the highest value across
the trace's current interaction risk records, via
:func:`sentry.data_rules.opa_input.severity_max` over :data:`RISK_LEVEL_ORDER`/
``ENFORCEMENT_ORDER``) is the only mode implemented today, for both, and the default
(:data:`DEFAULT_MODE`). An unrecognized mode raises :class:`ValueError` rather than
silently falling back, so a configuration typo fails loudly. The resolved mode names are
carried on :class:`TraceRiskAggregate` so the write path can persist which mode produced
a given record.

Two aggregation rules are not spelled out by FR-DAS-021 (which only pins
``trace_risk_level``, ``trace_enforcement_type``, ``interaction_count``,
``policy_event_count`` and ``contributing_interaction_risk_ids``) but are
required by the §6.3 trace risk record shape, so they are inferred here and
called out explicitly rather than left undocumented:

  - ``all_entity_ids``: the union of every current record's
    ``caller_entity_id``/``callee_entity_id``, deduplicated and sorted.
  - ``triggered_rule_ids``: the union of every current record's fired rules, sorted.
    The policy's fallback rule (:data:`~sentry.data_rules.rego.FALLBACK_RULE_ID`,
    ``"0000"``: no rule fired) is kept when no rule fired anywhere, as for one
    interaction, and, once any rule fired, only when the fallback decides
    ``trace_enforcement_type``: a record that fired the fallback alone states an
    enforcement type as strict as the trace's (a default-deny fallback,
    ``unknown_behavior_enforcement_type=block``, beside rules that only warn, say), so the
    ids name what decided the trace. A trace where one interaction fired ``DG-001``
    (``block``) and another nothing (an allowing fallback) fired ``DG-001``, not
    ``DG-001`` and "nothing".
  - ``overall_confidence``: the mean of the current records' confidences
    that are actually present, quantized with the same
    :func:`sentry.data_rules.opa_input.quantize_confidence` helper
    #101 uses for the interaction-level value. A record with no confidence
    is excluded from the average rather than treated as 0, so a missing
    signal cannot silently drag the aggregate down.
"""

from __future__ import annotations

import dataclasses
import functools
from collections.abc import Callable
from decimal import Decimal

from sentry.data_rules.opa_input import quantize_confidence, severity_max
from sentry.data_rules.rego import FALLBACK_RULE_ID
from sentry.severity import ENFORCEMENT_ORDER, RISK_LEVEL_ORDER, enforcement_rank

__all__ = [
    "DEFAULT_MODE",
    "RISK_LEVEL_ORDER",
    "ENFORCEMENT_ORDER",
    "CurrentInteractionRisk",
    "TraceRiskAggregate",
    "aggregate_trace_risk",
]

#: The roll-up mode of both fields unless the caller names one (dg's default too).
DEFAULT_MODE = "severity_max"

# Mode name -> reducer over a value order tuple. Each reducer takes the
# records' values for one field (risk_level or enforcement_type) plus that
# field's severity order, and folds them into a single rolled-up value.
# "severity_max" is the only mode either config var can name today; adding a
# new compounding strategy is a matter of adding another entry here.
_RiskLevelReducer = Callable[[list[str], tuple[str, ...]], str]
_EnforcementTypeReducer = Callable[[list[str | None], tuple[str, ...]], str | None]


def _severity_max_reduce_risk_level(values: list[str], order: tuple[str, ...]) -> str:
    return functools.reduce(lambda a, b: severity_max(a, b, order=order), values, "none")


def _severity_max_reduce_enforcement_type(values: list[str | None], order: tuple[str, ...]) -> str | None:
    return functools.reduce(lambda a, b: severity_max(a, b, order=order), values, None)


_RISK_LEVEL_MODES: dict[str, _RiskLevelReducer] = {
    "severity_max": _severity_max_reduce_risk_level,
}

_ENFORCEMENT_TYPE_MODES: dict[str, _EnforcementTypeReducer] = {
    "severity_max": _severity_max_reduce_enforcement_type,
}


@dataclasses.dataclass(frozen=True)
class CurrentInteractionRisk:
    """The subset of one current (latest-version) ``interaction_risk_records``
    row needed for trace-level aggregation."""

    interaction_risk_id: str
    risk_level: str
    enforcement_type: str | None
    policy_event_count: int
    triggered_rule_ids: list[str]
    caller_entity_id: str | None
    callee_entity_id: str | None
    overall_confidence: Decimal | None


@dataclasses.dataclass(frozen=True)
class TraceRiskAggregate:
    """The computed FR-DAS-021 rollup for one trace, ready to be written as a
    ``trace_risk_records`` row.

    ``risk_level_mode``/``enforcement_type_mode`` record which mode actually
    produced ``trace_risk_level``/``trace_enforcement_type`` (the resolved
    param values, not just the config defaults), so the write path can
    persist them alongside the rest of the record.
    """

    trace_risk_level: str
    trace_enforcement_type: str | None
    interaction_count: int
    policy_event_count: int
    all_entity_ids: list[str]
    triggered_rule_ids: list[str]
    overall_confidence: Decimal | None
    contributing_interaction_risk_ids: list[str]
    risk_level_mode: str
    enforcement_type_mode: str


def _fallback_decides(records: list[CurrentInteractionRisk], trace_enforcement_type: str | None) -> bool:
    """Whether a record that fired the fallback alone states an enforcement type as strict as
    *trace_enforcement_type*, ranked as ``severity_max`` ranks it
    (:func:`~sentry.severity.enforcement_rank`: an unknown type is restrictive): the fallback
    is (one of) what decided the trace. A fallback with no enforcement type decides nothing."""
    if trace_enforcement_type is None:
        return False
    strictest = enforcement_rank(trace_enforcement_type)
    return any(
        r.enforcement_type is not None
        and set(r.triggered_rule_ids) == {FALLBACK_RULE_ID}
        and enforcement_rank(r.enforcement_type) == strictest
        for r in records
    )


def aggregate_trace_risk(
    records: list[CurrentInteractionRisk],
    *,
    risk_level_mode: str = DEFAULT_MODE,
    enforcement_type_mode: str = DEFAULT_MODE,
) -> TraceRiskAggregate:
    """FR-DAS-021: roll up a trace's current interaction risk records.

    ``trace_risk_level``/``trace_enforcement_type`` are computed by
    *risk_level_mode*/*enforcement_type_mode* (default: :data:`DEFAULT_MODE`). Today
    the only implemented mode for either param is ``"severity_max"`` — the
    highest/strictest value across *records*, via :func:`severity_max`, so an
    unranked or missing value never raises, and an unknown one fails closed (an
    unknown enforcement type is restrictive, an unknown risk level as severe as
    ``critical``). An empty *records* list (a trace
    with no interaction risk yet) rolls up to ``risk_level="none"``/no
    enforcement — the least-severe value, not an error.

    Raises :class:`ValueError` if either mode name is not recognized.
    """
    try:
        risk_level_reducer = _RISK_LEVEL_MODES[risk_level_mode]
    except KeyError:
        raise ValueError(
            f"unknown trace risk_level aggregation mode: {risk_level_mode!r} (known modes: {sorted(_RISK_LEVEL_MODES)})"
        ) from None
    try:
        enforcement_type_reducer = _ENFORCEMENT_TYPE_MODES[enforcement_type_mode]
    except KeyError:
        raise ValueError(
            f"unknown trace enforcement_type aggregation mode: "
            f"{enforcement_type_mode!r} (known modes: {sorted(_ENFORCEMENT_TYPE_MODES)})"
        ) from None

    interaction_count = len(records)
    trace_risk_level = risk_level_reducer([r.risk_level for r in records], RISK_LEVEL_ORDER)
    trace_enforcement_type = enforcement_type_reducer([r.enforcement_type for r in records], ENFORCEMENT_ORDER)
    policy_event_count = sum(r.policy_event_count for r in records)
    all_entity_ids = sorted(
        {entity_id for r in records for entity_id in (r.caller_entity_id, r.callee_entity_id) if entity_id is not None}
    )
    triggered = {rule_id for r in records for rule_id in r.triggered_rule_ids}
    fired = triggered - {FALLBACK_RULE_ID}
    if fired and _fallback_decides(records, trace_enforcement_type):
        fired.add(FALLBACK_RULE_ID)
    triggered_rule_ids = sorted(fired or triggered)
    confidences = [r.overall_confidence for r in records if r.overall_confidence is not None]
    overall_confidence = quantize_confidence(float(sum(confidences)) / len(confidences)) if confidences else None
    contributing_interaction_risk_ids = [r.interaction_risk_id for r in records]

    return TraceRiskAggregate(
        trace_risk_level=trace_risk_level,
        trace_enforcement_type=trace_enforcement_type,
        interaction_count=interaction_count,
        policy_event_count=policy_event_count,
        all_entity_ids=all_entity_ids,
        triggered_rule_ids=triggered_rule_ids,
        overall_confidence=overall_confidence,
        contributing_interaction_risk_ids=contributing_interaction_risk_ids,
        risk_level_mode=risk_level_mode,
        enforcement_type_mode=enforcement_type_mode,
    )
