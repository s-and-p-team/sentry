"""The reviewed policy-text scenarios of lab-data-governance #394, live: each scenario's sentence run
through the split with the real LLM (``LLM_*``) and the split's defaults: dg's vocabulary and
shipped catalogue as sentry ships them, read in-process. Its output is checked with the scenario's
``match`` (``scenario_match``).

Tagged ``llm``; skips cleanly without ``LLM_BASE_URL``, ``LLM_MODEL`` and ``LLM_API_KEY``. With
``POLICY_TEXT_RESULTS`` set to a directory, each scenario's output is written there as
``<id>.json``, for a run's report."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sentry.llm import load_llm_settings
from sentry.policy_split import checked, split
from tests.policy_split import scenarios
from tests.policy_split.scenario_match import mismatches

pytestmark = pytest.mark.llm

IDS = range(1, 47)


@pytest.fixture(scope="module")
def world():
    data = scenarios.fixture()
    return {
        "scenarios": {s["id"]: s for s in data["scenarios"]},
        "environment": data["environment"],
        "settings": load_llm_settings(),
    }


@pytest.mark.parametrize("scenario_id", IDS, ids=[f"s{i:02d}" for i in IDS])
def test_scenario(world, scenario_id):
    s = world["scenarios"][scenario_id]
    operations, agents, roles = scenarios.facts(s, world["environment"])
    # The scope the split writes for, and so the one its output is submitted with: the
    # scenario's, which the matcher checks it against.
    scope = s["scope"]
    found = split(
        s["text"],
        operations,
        agents,
        roles,
        scope=scope,
        policy_version=f"scenario-{scenario_id}",
        settings=world["settings"],
    )
    found = checked(found, operations, agents, roles)
    reported = [(u.text, u.reason) for u in found.unclear] + [(m.split(": ", 1)[-1], m) for m in found.unmatched]
    problems = mismatches(s["match"], s["scope"], scope, found.data_rules, reported, [r.text for r in found.role_rules])
    out = os.environ.get("POLICY_TEXT_RESULTS")
    if out:
        Path(out).mkdir(parents=True, exist_ok=True)
        (Path(out) / f"{scenario_id:02d}.json").write_text(
            json.dumps(
                {
                    "id": scenario_id,
                    "text": s["text"],
                    "passed": not problems,
                    "problems": problems,
                    "split": found.model_dump(),
                },
                indent=1,
            )
        )
    assert problems == [], json.dumps(found.model_dump(), indent=1)
