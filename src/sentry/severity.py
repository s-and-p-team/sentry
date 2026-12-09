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
permissive (its rank after ``allow`` is only for sorting).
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

__all__ = ["ENFORCEMENT_ORDER", "PERMISSIVE_ENFORCEMENT", "RESTRICTIVE_ENFORCEMENT", "RISK_LEVEL_ORDER"]
