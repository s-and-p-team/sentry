"""The severity orders of dg's risk levels and enforcement types, most severe first.

Copied from dg's ``data_governance/risk/rules/catalog.py``. This module imports nothing,
so any reader (a SQL query builder, a sort, a metric) can rank without loading the
schema.

- ``RISK_LEVEL_ORDER`` holds exactly the schema's ``$defs/riskLevelValues`` names, minus
  the empty-string placeholder.
- ``ENFORCEMENT_ORDER`` holds exactly the schema's ``$defs/enforcementTypeValues`` names,
  minus the empty-string placeholder. The schema's own listing order is not meaningful;
  this ranking was supplied explicitly. ``throttle``, from an earlier vocabulary, is
  deliberately absent.

A value outside a tuple ranks after every value in it (``len(order)``), so a missing or
unknown value never breaks a sort.

``ENFORCEMENT_ORDER`` splits in two at ``notify``:

- ``RESTRICTIVE_ENFORCEMENT`` (``block`` to ``escalate``): the outcomes that stop the data
  or change it before it goes;
- ``PERMISSIVE_ENFORCEMENT`` (``notify`` to ``allow``): the outcomes that let it go as it is.

A value in neither is unknown: a reader that must decide treats it as restrictive, never as
permissive. Combining (the Rego and its oracle) and the comparisons of
:mod:`sentry.data_rules.opa_input` (``severity_max``, ``stricter``, ``strictest``) rank it
:data:`UNKNOWN_ENFORCEMENT_RANK`, after every restrictive type and before every permissive
one, so a permissive decision never beats it (:func:`enforcement_rank`, the one statement
of the rule); ``severity_max`` ranks an unknown risk level as severe as ``critical``
(:func:`risk_level_rank`), and so does every decision the literal level ``unknown``, which
``RISK_LEVEL_ORDER`` lists last for sorting only. The rank after ``allow``, ``len(order)``, is only for sorting
(the catalogue's ``list_rules``).
"""

RISK_LEVEL_ORDER: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "none",
    "unknown",
)

ENFORCEMENT_ORDER: tuple[str, ...] = (
    "block",
    "quarantine",
    "require_approval",
    "redact",
    "mask",
    "anonymize",
    "encrypt",
    "escalate",
    "notify",
    "warn",
    "log_only",
    "audit",
    "allow",
)

RESTRICTIVE_ENFORCEMENT: tuple[str, ...] = ENFORCEMENT_ORDER[: ENFORCEMENT_ORDER.index("notify")]

PERMISSIVE_ENFORCEMENT: tuple[str, ...] = ENFORCEMENT_ORDER[ENFORCEMENT_ORDER.index("notify") :]

#: Each order's ranks (0 the most severe), built once: a reader ranks with ``.get(value,
#: len(order))``. Read-only by convention.
RISK_LEVEL_RANK: dict[str, int] = {value: rank for rank, value in enumerate(RISK_LEVEL_ORDER)}
ENFORCEMENT_RANK: dict[str, int] = {value: rank for rank, value in enumerate(ENFORCEMENT_ORDER)}

#: The rank a decision gives an enforcement type outside :data:`ENFORCEMENT_ORDER` (unknown,
#: ``""``, ``None`` or missing): between the last restrictive type and the first permissive
#: one, so it beats ``notify`` to ``allow`` and loses to ``block`` to ``escalate``.
UNKNOWN_ENFORCEMENT_RANK: float = len(RESTRICTIVE_ENFORCEMENT) - 0.5

#: The rank a decision gives a risk level outside :data:`RISK_LEVEL_ORDER`, and the literal
#: level ``"unknown"``: as severe as ``critical`` (0), after it only so a known critical is
#: kept on the tie.
UNKNOWN_RISK_LEVEL_RANK: float = 0.5

#: The literal risk level a decision may state for a level it does not know.
#: :data:`RISK_LEVEL_ORDER` lists it last (the schema's name, and the catalogue's sort), but a
#: decision ranks it fail closed, as it ranks an unrecognised level:
#: :data:`UNKNOWN_RISK_LEVEL_RANK`, as severe as ``critical`` (after it only on a tie), so
#: no known level beats it.
UNKNOWN_RISK_LEVEL = "unknown"

#: Each risk level's rank as a decision ranks it (lower is more severe): :data:`RISK_LEVEL_RANK`
#: but for :data:`UNKNOWN_RISK_LEVEL`, ranked :data:`UNKNOWN_RISK_LEVEL_RANK`. Read by
#: :func:`risk_level_rank` and emitted as the compiled Rego's ``_risk_level_rank``.
#: Read-only by convention.
RISK_LEVEL_DECISION_RANK: dict[str, float] = {
    **{value: rank for value, rank in RISK_LEVEL_RANK.items() if value != UNKNOWN_RISK_LEVEL},
    UNKNOWN_RISK_LEVEL: UNKNOWN_RISK_LEVEL_RANK,
}


def enforcement_rank(value: object) -> float:
    """*value*'s rank on :data:`ENFORCEMENT_ORDER` (lower is stricter), failing closed: an
    enforcement type the order does not rank (unknown, ``""``, ``None``, missing, not a
    string) is restrictive, :data:`UNKNOWN_ENFORCEMENT_RANK`: stricter than every
    permissive type, less strict than every restrictive one. The one statement of that
    rule, read by combining's oracle and :mod:`sentry.data_rules.opa_input`."""
    rank = ENFORCEMENT_RANK.get(value) if isinstance(value, str) else None
    return UNKNOWN_ENFORCEMENT_RANK if rank is None else rank


def stated_risk_level(value: object) -> object:
    """*value* as a decision states it: :data:`MISSING_RISK_LEVEL` for no level (missing,
    ``None``, ``""`` or not a string), else *value*, a level :data:`RISK_LEVEL_ORDER` may
    not rank (:func:`risk_level_rank` ranks that one). The compiled Rego states the same
    (:mod:`sentry.data_rules.rego`), and so does its oracle."""
    return value if isinstance(value, str) and value else MISSING_RISK_LEVEL


def risk_level_rank(value: object) -> float:
    """*value*'s rank on :data:`RISK_LEVEL_ORDER` (lower is more severe), failing closed: a
    risk level the order does not rank (or not a string), and the literal ``"unknown"``
    (:data:`UNKNOWN_RISK_LEVEL`), is as severe as ``critical``,
    :data:`UNKNOWN_RISK_LEVEL_RANK` (:data:`RISK_LEVEL_DECISION_RANK`)."""
    rank = RISK_LEVEL_DECISION_RANK.get(value) if isinstance(value, str) else None
    return UNKNOWN_RISK_LEVEL_RANK if rank is None else rank


#: The risk level a compiled decision states for a rule whose decision states none (missing,
#: ``""``, null or not a string): the most severe, as :func:`risk_level_rank` ranks such a
#: level, so the decision fails closed and OPA's answer always has a level its client takes.
MISSING_RISK_LEVEL = "critical"


_RANKS: dict[tuple[str, ...], dict[str, int]] = {
    RISK_LEVEL_ORDER: RISK_LEVEL_RANK,
    ENFORCEMENT_ORDER: ENFORCEMENT_RANK,
}


def rank_map(order: tuple[str, ...]) -> dict[str, int]:
    """*order*'s ranks: :data:`RISK_LEVEL_RANK` or :data:`ENFORCEMENT_RANK` for those
    orders (built once, never per call; an equal tuple is the same order), else built for
    *order*. Read-only. Tolerates an order that is not hashable (a list, or a tuple holding
    a list or a dict): the lookup is tried, and when it cannot hash the order the map is
    built, an element that is not hashable ranking nothing. Never a ``TypeError``."""
    try:
        known = _RANKS.get(order)
    except TypeError:  # the order, or an element of it, is not hashable
        known = None
    if known is not None:
        return known
    ranks: dict[str, int] = {}
    for rank, value in enumerate(order):
        try:
            ranks[value] = rank
        except TypeError:  # not hashable: no value looked up is it
            continue
    return ranks


__all__ = [
    "ENFORCEMENT_ORDER",
    "ENFORCEMENT_RANK",
    "MISSING_RISK_LEVEL",
    "PERMISSIVE_ENFORCEMENT",
    "RESTRICTIVE_ENFORCEMENT",
    "RISK_LEVEL_DECISION_RANK",
    "RISK_LEVEL_ORDER",
    "RISK_LEVEL_RANK",
    "UNKNOWN_ENFORCEMENT_RANK",
    "UNKNOWN_RISK_LEVEL",
    "UNKNOWN_RISK_LEVEL_RANK",
    "enforcement_rank",
    "rank_map",
    "risk_level_rank",
    "stated_risk_level",
]
