"""Golden-file test: the shipped catalog compiles byte-for-byte to a
committed Rego file (dg issue #173).

The golden file is dg's ``tests/risk/rules/fixtures/rules_source.rego``, with two
changes: ``most_restrictive``'s explanation skips a winner with no explanation (review
round 3, as the Python oracle does), and an enforcement type ``ENFORCEMENT_ORDER`` does
not rank (unknown, empty, null or missing) ranks as restrictive, before every permissive
type (review round 5, ``_UNKNOWN_ENFORCEMENT``), a missing risk level or enforcement type
read through ``object.get``, and an unknown or missing risk level ranks as severe as
``critical`` (review round 7, ``_UNKNOWN_RISK_LEVEL``; review round 8: the literal
``"unknown"`` too, ranked 0.5 in ``_risk_level_rank``, not 5), and every decision carries
``rule_explanations`` (review round 7: ``_rule_explanations``, empty for the shipped rules)
and ``policy_version`` (review round 7: the catalogue's ``version``). The shipped rules all
have an explanation, a risk level and a ranked type, so they decide as under dg's Rego,
explanations included, with those two fields more.

This test detects **drift**, not correctness — it does not evaluate the
Rego in OPA (``test_rego_opa.py``'s ``@pytest.mark.opa`` suite does that
against a real container) and it does not re-derive the expected clauses
from first principles (``test_rego.py`` does that on isolated fixture
policies). It exists so that any change to ``rules_source.json`` or to the
compiler's output shape shows up as a PR diff against
``fixtures/rules_source.rego`` — a reviewer sees exactly what changed in
the emitted Rego, rather than the change being invisible until an OPA test
happens to catch it (or doesn't).

When the shipped catalog or the compiler's emitted Rego legitimately
changes, regenerate the golden file:

    uv run python3 -c "
    from sentry.data_rules import catalog
    from sentry.data_rules.rego import compile_policy
    policy = catalog.load_rules_source()
    rego = compile_policy(policy)
    open('tests/risk/rules/fixtures/rules_source.rego', 'w').write(rego)
    "

and review the resulting diff like any other code change.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sentry.data_rules import catalog
from sentry.data_rules.rego import compile_policy

_GOLDEN = Path(__file__).parent / "fixtures" / "rules_source.rego"


@pytest.fixture(autouse=True)
def _fresh_catalog():
    catalog.reload()
    yield
    catalog.reload()


def test_shipped_catalog_compiles_byte_for_byte_to_the_golden_file():
    policy = catalog.load_rules_source()
    rego = compile_policy(policy)
    expected = _GOLDEN.read_text(encoding="utf-8")
    assert rego == expected, (
        "Compiled Rego drifted from the golden file. If this is an "
        "intentional change (catalog edit or compiler change), regenerate "
        "fixtures/rules_source.rego per this module's docstring and review "
        "the diff."
    )


def test_golden_file_is_committed_and_non_empty():
    assert _GOLDEN.is_file()
    assert _GOLDEN.read_text(encoding="utf-8").strip()
