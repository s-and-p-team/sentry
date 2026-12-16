"""sentry's own contracts under ``docs/``, and the modules that cite them.

The written-rules contract (``docs/written-rules.md``) is sentry's: the modules that implement
it name it, not dg's ``docs/policy-text-rules.md``. Skipped where ``docs/`` is not beside the
tests (an sdist holds only the package, the tests and the README).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import sentry.data_rules.destinations
import sentry.data_rules.policy_text
import sentry.data_rules.written
import sentry.policy_split.dg_rules

DOCS = Path(__file__).parents[1] / "docs"
WRITTEN_RULES = DOCS / "written-rules.md"

pytestmark = pytest.mark.skipif(not DOCS.is_dir(), reason="docs/ is not beside the tests (an sdist)")


def test_the_written_rules_contract_is_sentrys():
    text = WRITTEN_RULES.read_text(encoding="utf-8")
    assert text.startswith("# Data rules written from a policy's text")
    assert "Contract as of sentry " in text


@pytest.mark.parametrize(
    "module",
    [
        sentry.data_rules.written,
        sentry.data_rules.policy_text,
        sentry.data_rules.destinations,
        sentry.policy_split.dg_rules,
    ],
    ids=lambda m: m.__name__,
)
def test_each_module_cites_sentrys_contract(module):
    assert "docs/written-rules.md" in module.__doc__
    assert "policy-text-rules.md" not in module.__doc__
