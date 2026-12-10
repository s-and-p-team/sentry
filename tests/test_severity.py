"""``sentry.severity``: the two severity orders, in a module that imports nothing."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from importlib import resources

import pytest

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

    ranked = []
    real_rank = severity.enforcement_rank

    def rank_spy(value):
        ranked.append(value)
        return real_rank(value)

    levels = []
    real_level = severity.risk_level_rank

    def level_spy(value):
        levels.append(value)
        return real_level(value)

    monkeypatch.setattr(opa_input, "rank_map", spy)
    monkeypatch.setattr(opa_input, "enforcement_rank", rank_spy)
    monkeypatch.setattr(combining, "enforcement_rank", rank_spy)
    monkeypatch.setattr(combining, "risk_level_rank", level_spy)
    assert opa_input.severity_max("low", "high", order=severity.RISK_LEVEL_ORDER) == "high"
    assert opa_input.severity_max("novel", None, order=severity.RISK_LEVEL_ORDER) == "novel"
    assert opa_input.severity_max("b", "a", order=("a", "b")) == "a"
    assert opa_input.severity_max("allow", "teleport", order=severity.ENFORCEMENT_ORDER) == "teleport"
    decided = combining.combine(
        [
            ("A", {"risk_level": "low", "enforcement_type": "warn"}),
            ("B", {"risk_level": "high", "enforcement_type": "block"}),
        ],
        mode="most_restrictive",
    )
    assert decided["risk_level"] == "high" and decided["enforcement_type"] == "block"
    assert opa_input.stricter("block", "warn")
    # An order of the caller's own ranks through rank_map; the enforcement order, in
    # severity_max, the oracle and stricter alike, through the one enforcement_rank; the
    # oracle's risk levels through risk_level_rank (review round 7, finding 6).
    assert ("a", "b") in asked
    assert {"allow", "teleport", "warn", "block"} <= set(ranked)
    assert {"low", "high"} <= set(levels)


_ODD_VALUES = ["", "teleport", "BLOCK", None, 0, 1.5, True, ("block",), ["block"]]


def test_one_enforcement_rank_ranks_as_the_three_it_replaces():
    """Review round 6, finding 9: "an unknown enforcement type is restrictive" was written
    three times (combining's, opa_input's _enforcement_rank and _severity_rank); now once,
    severity.enforcement_rank, with the same results for every value."""
    from sentry import severity
    from sentry.data_rules import opa_input

    unknown = severity.UNKNOWN_ENFORCEMENT_RANK
    order = severity.ENFORCEMENT_ORDER
    for value in [*order, *severity.RISK_LEVEL_ORDER, *_ODD_VALUES]:
        old = severity.ENFORCEMENT_RANK.get(value, unknown) if isinstance(value, str) else unknown
        assert severity.enforcement_rank(value) == old, value

    def old_severity_rank(value, order, unknown):
        # opa_input._severity_rank before the refactor, on a built-in order.
        if value is None:
            return len(order) + 1
        rank = severity.rank_map(order).get(value) if isinstance(value, str) else None
        if order == severity.RISK_LEVEL_ORDER and value == "unknown":
            rank = None  # review round 8, finding 3: the literal "unknown" fails closed too
        return unknown if rank is None else rank

    for order, unknown_rank in ((order, unknown), (severity.RISK_LEVEL_ORDER, 0.5)):
        values = [*order, *_ODD_VALUES]
        for a in values:
            for b in values:
                ranked_a = old_severity_rank(a, order, unknown_rank)
                expected = a if ranked_a <= old_severity_rank(b, order, unknown_rank) else b
                assert opa_input.severity_max(a, b, order=order) is expected, (order[0], a, b)


def test_risk_level_rank_is_as_severe_as_critical_for_an_unknown_level():
    from sentry import severity

    for value in severity.RISK_LEVEL_ORDER:
        if value != "unknown":
            assert severity.risk_level_rank(value) == severity.RISK_LEVEL_RANK[value]
    # Review round 8, finding 3: the literal "unknown" ranked 5, below "none" (4).
    assert severity.risk_level_rank("unknown") == severity.UNKNOWN_RISK_LEVEL_RANK == 0.5
    assert severity.RISK_LEVEL_DECISION_RANK["unknown"] == 0.5
    assert severity.RISK_LEVEL_RANK["unknown"] == 5, "the catalogue's sort keeps it last"
    for value in _ODD_VALUES:
        assert severity.risk_level_rank(value) == severity.UNKNOWN_RISK_LEVEL_RANK == 0.5


# --- rank_map tolerates an order that is not hashable (review round 10, finding 7) ---------


@pytest.mark.parametrize(
    ("order", "ranks"),
    [
        (("high", ["x"], "low"), {"high": 0, "low": 2}),
        (["high", {"k": 1}, "low"], {"high": 0, "low": 2}),
        (("high", ("t", ["x"]), "low"), {"high": 0, "low": 2}),
        (["b", "a"], {"b": 0, "a": 1}),
    ],
)
def test_rank_map_tolerates_an_order_that_is_not_hashable(order, ranks):
    from sentry import severity

    assert severity.rank_map(order) == ranks


# --- review round 11, finding 10: UNKNOWN_RISK_LEVEL's comment states only the fail-closed rank


def test_the_unknown_risk_levels_comment_describes_only_its_fail_closed_rank():
    import inspect

    from sentry import severity

    lines = inspect.getsource(severity).splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("UNKNOWN_RISK_LEVEL ="))
    start = at
    while lines[start - 1].startswith("#:"):
        start -= 1
    comment = " ".join(line[2:].strip() for line in lines[start:at])
    # It said the level ranks "least severe, below none", the opposite of what it does.
    assert "least severe" not in comment and "below ``none``" not in comment
    assert "UNKNOWN_RISK_LEVEL_RANK" in comment and "critical" in comment
    assert severity.risk_level_rank(severity.UNKNOWN_RISK_LEVEL) == severity.UNKNOWN_RISK_LEVEL_RANK
    assert severity.risk_level_rank(severity.UNKNOWN_RISK_LEVEL) < severity.risk_level_rank("high")
