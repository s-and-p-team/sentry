"""Every probe of the 46 reviewed scenarios, decided by ``decide()`` and a real OPA, from a
**live split** of each scenario's sentence (issue #12's second criterion).

Each scenario's text is split with the real LLM (``LLM_*``) as
``tests/policy_split/test_policy_text_scenarios.py`` splits it; the split's data rules and
unclear sentences are its scope's write, composed and compiled
(:func:`sentry.data_rules.written.compose_policy`) and published to OPA; then each probe
goes through ``decide()`` as in ``test_scenarios.py``. The rules a live split writes are
numbered by the split, so the check is the outcome (OPA's enforcement type) and the
caller's verdict (its note and the sentences it quotes), not the rule ids.

Run: ``.venv/bin/pytest -m "llm and opa" tests/decide/test_scenarios_live.py``; it skips
without ``LLM_BASE_URL``, ``LLM_MODEL`` and ``LLM_API_KEY``, or without a container runtime.
"""

from __future__ import annotations

import json

import pytest

from tests.decide import _probes
from tests.decide.test_scenarios import decided
from tests.policy_split import scenarios

pytestmark = [pytest.mark.llm, pytest.mark.opa]


@pytest.fixture(scope="module")
def settings():
    from sentry.llm import load_llm_settings

    return load_llm_settings()


def _live_policy(scenario, settings):
    from sentry.policy_split import checked, split

    operations, agents, roles = scenarios.facts(scenario, _probes.FIXTURE["environment"])
    found = split(
        scenario["text"],
        operations,
        agents,
        roles,
        scope=scenario["scope"],
        policy_version=f"scenario-{scenario['id']}",
        settings=settings,
    )
    found = checked(found, operations, agents, roles)
    unclear = [{"text": u.text, "reason": u.reason} for u in found.unclear if u.text.strip() and u.reason.strip()]
    return found, _probes.composed(scenario, rules=found.data_rules, unclear=unclear)


@pytest.mark.parametrize("scenario", _probes.SCENARIOS, ids=lambda s: f"s{s['id']:02d}")
def test_every_probe_gets_its_expected_outcome_from_a_live_split(opa, settings, scenario):
    found, policy = _live_policy(scenario, settings)
    assert opa.put_policy(policy.rego).status_code == 200
    failures = []
    for n, probe in _probes.probes(scenario):
        decision = decided(probe, policy, opa.client)
        expected = probe["expected"]
        if decision.enforcement_type != expected["dg"]["enforcement_type"] or decision.verdict != expected["caller"]:
            failures.append(
                f"probe {n} ({probe['says']}): {decision.enforcement_type}, caller {decision.verdict}, "
                f"rules {list(decision.triggered_rules)}; expected {expected}"
            )
    assert not failures, "\n".join(failures) + "\nsplit: " + json.dumps(found.model_dump(), indent=1)
