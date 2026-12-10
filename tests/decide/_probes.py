"""The 46 reviewed policy-text scenarios' probes, as calls :func:`sentry.decide.decide` takes.

A probe gives its data as classifier findings (the request flow's ``data_items``), not as
raw text a model would read. Each is fed to ``decide()`` as follows:

- **Findings** (103 probes): the arguments are the data item's ``text``, a bare string,
  which classification projects verbatim, so the findings' offsets hold; a stub
  :class:`~sentry.classification.Detector` (:class:`Findings`) returns each finding's
  ``(start, end, entity_type)``. The real classification logic then derives the tags, the
  level and the domain from sentry's entity table, as for a model's findings
  (``test_decide_inputs`` holds the result to the probe's ``data_items``, field by field).
- **A labelled document** (8 probes, "a document labelled RESTRICTED"): a level with no
  finding, which no detector can give (classification derives the level from the
  findings). These go through :func:`sentry.decide.decide_classified` with the
  :class:`~sentry.classification.Verdict` built directly from the data item.

The host is the destination's name, resolved in the scenarios' destination catalogue
(``environment.destination_catalogue``); the agent is the probe's processing agent, else
:data:`NO_AGENT` (named by no rule); the people are the probe's ``accessing_users``, else
its ``accessing_user``, else nobody.

Two probes are not run (:data:`NOT_A_CALL`): they state a ``data_lineage`` of ``MASKED``,
which a call's arguments cannot state (``decide()`` reads them as raw, as dg reads a
payload seen on the wire, and states no lineage, which the compiled policy reads as
``RAW``). The probe stating ``RAW`` (34/0) is run.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sentry.classification import Verdict
from sentry.data_rules import destinations, policy_text, written
from sentry.data_rules.rego import FALLBACK_RULE_ID

FIXTURE = policy_text.load_fixture(Path(__file__).parents[1] / "fixtures" / "policy_text" / "scenarios.json")
SCENARIOS = FIXTURE["scenarios"]

#: The processing agent of a probe that names none: no rule names it.
NO_AGENT = "probe-agent"
#: (scenario id, probe index) of the probes ``decide()`` cannot be given (module docstring).
NOT_A_CALL = {
    (s["id"], n)
    for s in SCENARIOS
    for n, p in enumerate(s["probes"])
    if (p["opa_input"]["flows"]["request"].get("data_lineage") or {}).get("transformations", ["RAW"]) != ["RAW"]
}

CATALOGUE = destinations.Catalogue(
    destinations.validate_entry({k: v for k, v in e.items() if k != "reviewed_as"}, source=destinations.OPERATOR)
    for e in FIXTURE["environment"]["destination_catalogue"]
)


class Findings:
    """A stub detector: the findings it was given, for any text."""

    def __init__(self, annotations: list[tuple[int, int, str]]) -> None:
        self.annotations = annotations

    def detect(self, text: str) -> list[tuple[int, int, str]]:
        return list(self.annotations)


def write(scenario: dict[str, Any], rules: list[dict[str, Any]] | None = None, unclear=None):
    """The scenario's rules (its expected ones, unless given) as its scope's write, and the
    organisation's (empty for an agent's scenario, so the shipped catalogue is not in force)."""
    body = {
        "policy": {"name": "Security policy", "version": f"scenario-{scenario['id']}"},
        "scope": scenario["scope"],
        "writer": "fixture",
        "rules": scenario["expected_rules"] if rules is None else rules,
        "unclear": scenario["expected_unclear"] if unclear is None else unclear,
    }
    if scenario["scope"]["kind"] == "organisation":
        return written.check_write(body, scope_kind="organisation"), []
    agent = scenario["scope"]["processing_agents"][0]
    empty = written.check_write(
        {**body, "scope": {"kind": "organisation"}, "rules": [], "unclear": []}, scope_kind="organisation"
    )
    return empty, [written.check_write(body, scope_kind="agent", agent_name=agent)]


def composed(scenario: dict[str, Any], rules=None, unclear=None) -> written.ComposedPolicy:
    org, agents = write(scenario, rules, unclear)
    return written.compose_policy(org, agents)


def probes(scenario: dict[str, Any]):
    """``(index, probe)`` for each probe of *scenario* that ``decide()`` can be given."""
    return [(n, p) for n, p in enumerate(scenario["probes"]) if (scenario["id"], n) not in NOT_A_CALL]


def flow(probe: dict[str, Any]) -> dict[str, Any]:
    return probe["opa_input"]["flows"]["request"]


def item(probe: dict[str, Any]) -> dict[str, Any]:
    (only,) = flow(probe)["data_items"]
    return only


def is_labelled_document(probe: dict[str, Any]) -> bool:
    """A level with no finding: only a directly built verdict states it."""
    data = item(probe)
    return not data["entities"] and data["classification_level"] != "PUBLIC"


def verdict_of(probe: dict[str, Any]) -> Verdict:
    data = item(probe)
    return Verdict(
        sensitivity_level=data["classification_level"],
        regulatory_tags=list(data["regulatory_tags"]),
        contains_identity_bundle=False,
        is_personalized=False,
        primary_domain=None,
        findings=[],
        model_version=1,
    )


def call(probe: dict[str, Any]) -> dict[str, Any]:
    """The call's facts: ``host``, ``agent``, ``people``."""
    request = flow(probe)
    (destination,) = request["data_destinations"]
    agents = request.get("processing_agents") or [{"agent_name": NO_AGENT}]
    user = request.get("accessing_user")
    users = request.get("accessing_users", [user] if user else [])
    people = [{"username": u["username"], "roles": u["user_roles"]} for u in users]
    return {"host": destination["data_destination_name"], "agent": agents[0]["agent_name"], "people": people}


def arguments_and_detector(probe: dict[str, Any]) -> tuple[str, Findings]:
    data = item(probe)
    return data["text"], Findings([(e["start"], e["end"], e["entity_type"]) for e in data["entities"]])


def local(rule_key: str) -> str:
    return rule_key.rsplit("/", 1)[-1]


def fired(triggered_rules) -> list[str]:
    """The fired rules as the fixture names them: their local ids, the fallback left out."""
    return sorted(local(k) for k in triggered_rules if k != FALLBACK_RULE_ID)
