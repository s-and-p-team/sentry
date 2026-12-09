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
