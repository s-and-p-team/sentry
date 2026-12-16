"""The reviewed policy-text scenarios of lab-data-governance #394, and the facts the split is given
for them. The fixture is sentry's package data (``sentry/data/policy_text/scenarios.json``,
:func:`sentry.data_rules.policy_text.load_scenarios`, shared with the data rules' checker tests;
its format is ``docs/written-rules.md`` section 5); dg's rule schema, entity list and shipped
catalogue are sentry's own too (``sentry.data``), read as the split reads them by default.

dg still holds a copy, byte for byte (``tests/risk/rules/fixtures/policy_text/scenarios.json``),
until its tests read sentry's; change both together until then. It names each agent as dg stores it,
``team1:<agent>``; dg's write-side tests put it in dg's HTTP form, ``team1/<agent>``, at the
boundary, and submit every scenario's expected output to dg's write endpoint. Since the checker
holds an output to the write's check (:func:`sentry.data_rules.policy_text.write_problems`), every
expected output that passes here is one dg's write takes."""

from __future__ import annotations

from sentry.data_rules import policy_text
from sentry.policy_split import shipped_catalogue

# A GitHub MCP server's operations, as in test_split, so that an access-control sentence has its
# operations.
OPERATIONS = {
    "GitHub.issue_read": "Get information about a specific issue in a GitHub repository.",
    **{
        f"GitHub.issue_write.{op}": f"{op} through issue_write"
        for op in ("close", "reopen", "assign", "label", "edit", "create")
    },
    "GitHub.add_issue_comment": "Add a comment to a specific issue in a GitHub repository.",
}
# The fixture's agents, with a description each (the fixture names them only), as the fixture
# names them: <namespace>:<name>, dg's stored form (dg#420 review 3, 11; sentry also takes a bare
# name). Every agent the fixture names has one (test_every_fixture_agent_is_described_and_named_as_dg_stores_it).
AGENT_DESCRIPTIONS = {
    "team1:qa-signoff": (
        "Final QA review: reads an issue and its history, posts the sign-off comment and closes the issue."
    ),
    "team1:issue-workbench": "Helps the team work on issues: reads, summarizes and comments on issues.",
    "team1:support-bot": "The support agent: answers customers' support requests.",
}


def fixture() -> dict:
    return policy_text.load_scenarios()


def catalogue() -> dict:
    """dg's shipped catalogue, as the split is given it by default."""
    return shipped_catalogue()


def facts(scenario: dict, environment: dict) -> tuple[dict, dict, list[str]]:
    """The operations, agents and roles the split is given for a scenario: for an agent's policy, that
    agent alone."""
    roles = sorted({r for p in environment["people"].values() for r in p["user_roles"]})
    names = scenario["scope"].get("processing_agents") or environment["agents"]
    return OPERATIONS, {n: AGENT_DESCRIPTIONS.get(n, n) for n in names}, roles
