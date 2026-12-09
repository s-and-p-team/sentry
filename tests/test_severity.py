"""``sentry.severity``: the two severity orders, in a module that imports nothing."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from importlib import resources

from sentry.severity import ENFORCEMENT_ORDER, RISK_LEVEL_ORDER


def test_module_has_no_imports() -> None:
    tree = ast.parse((resources.files("sentry") / "severity.py").read_text(encoding="utf-8"))
    assert [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))] == []


def test_importing_it_loads_neither_pydantic_nor_the_vocabulary() -> None:
    script = "import json, sys; import sentry.severity; print(json.dumps(sorted(sys.modules)))"
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    loaded = set(json.loads(out.stdout))
    assert {"pydantic", "sentry.vocabulary", "sentry.models"} & loaded == set()


def test_risk_levels_most_severe_first() -> None:
    assert RISK_LEVEL_ORDER == ("critical", "high", "medium", "low", "none", "unknown")


def test_enforcement_most_severe_first() -> None:
    assert ENFORCEMENT_ORDER[0] == "block"
    assert ENFORCEMENT_ORDER[-1] == "allow"
    assert "throttle" not in ENFORCEMENT_ORDER
    assert len(ENFORCEMENT_ORDER) == 13


def test_restrictive_and_permissive_split_the_order_at_notify() -> None:
    from sentry.severity import PERMISSIVE_ENFORCEMENT, RESTRICTIVE_ENFORCEMENT

    assert RESTRICTIVE_ENFORCEMENT + PERMISSIVE_ENFORCEMENT == ENFORCEMENT_ORDER
    assert RESTRICTIVE_ENFORCEMENT[-1] == "escalate"
    assert set(PERMISSIVE_ENFORCEMENT) == {"notify", "warn", "log_only", "audit", "allow"}


# --- the rank maps are built once (review round 3) -----------------------------------------


def test_the_rank_maps_are_module_level_and_read_through_rank_map():
    from sentry import severity

    assert severity.rank_map(severity.RISK_LEVEL_ORDER) is severity.RISK_LEVEL_RANK
    assert severity.rank_map(severity.ENFORCEMENT_ORDER) is severity.ENFORCEMENT_RANK
    assert severity.RISK_LEVEL_RANK == {v: r for r, v in enumerate(severity.RISK_LEVEL_ORDER)}
    assert severity.ENFORCEMENT_RANK == {v: r for r, v in enumerate(severity.ENFORCEMENT_ORDER)}
    # An equal order is the same map; another order still ranks.
    assert severity.rank_map(tuple(severity.RISK_LEVEL_ORDER)) is severity.RISK_LEVEL_RANK
    assert severity.rank_map(("b", "a")) == {"b": 0, "a": 1}


def test_severity_max_and_the_oracle_rank_through_the_module_maps(monkeypatch):
    from sentry import severity
    from sentry.data_rules import combining, opa_input

    asked = []
    real = severity.rank_map

    def spy(order):
        asked.append(order)
        return real(order)

    monkeypatch.setattr(opa_input, "rank_map", spy)
    monkeypatch.setattr(combining, "rank_map", spy)
    assert opa_input.severity_max("low", "high", order=severity.RISK_LEVEL_ORDER) == "high"
    assert opa_input.severity_max("novel", None, order=severity.RISK_LEVEL_ORDER) == "novel"
    assert opa_input.severity_max("b", "a", order=("a", "b")) == "a"
    decided = combining.combine(
        [
            ("A", {"risk_level": "low", "enforcement_type": "warn"}),
            ("B", {"risk_level": "high", "enforcement_type": "block"}),
        ],
        mode="most_restrictive",
    )
    assert decided["risk_level"] == "high" and decided["enforcement_type"] == "block"
    assert severity.RISK_LEVEL_ORDER in asked and severity.ENFORCEMENT_ORDER in asked
