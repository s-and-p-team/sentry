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

__all__ = ["ENFORCEMENT_ORDER", "RISK_LEVEL_ORDER"]
