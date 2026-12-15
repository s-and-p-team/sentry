"""What ``decide()`` asks OPA, offline: for every probe of the 46 scenarios, the request flow
``decide()`` builds is the probe's own ``opa_input``, field by field, but for what a call
always states and the probes leave out (the agent as the data's source and as the
processing agent) and the destination's URL. So a probe decided through ``decide()`` is
decided on the input it was reviewed with."""

from __future__ import annotations

import copy

import pytest

from sentry.decide import decide, decide_classified
from tests.decide import _probes
from tests.decide._fake_opa import FakeOpa

PROBES = [(s, n, p) for s in _probes.SCENARIOS for n, p in _probes.probes(s)]


def test_every_probe_but_the_two_masked_ones_is_run():
    assert len(_probes.SCENARIOS) == 46
    assert _probes.NOT_A_CALL == {(11, 2), (34, 1)}
    assert len(PROBES) == sum(len(s["probes"]) for s in _probes.SCENARIOS) - 2 == 109
    assert sum(_probes.is_labelled_document(p) for _, _, p in PROBES) == 8


def _comparable(flow: dict, agent: str) -> dict:
    flow = copy.deepcopy(flow)
    for item in flow["data_items"]:
        item.pop("text", None)
    for destination in flow["data_destinations"]:
        destination.pop("data_destination_url", None)
    flow.setdefault("processing_agents", [{"agent_name": agent}])
    flow.setdefault("data_sources", [{"data_source_name": agent, "data_source_categories": ["internal"]}])
    # The fixture names an agent as dg stores it, <namespace>:<name> (dg#420 review 3, 11), and
    # its probes name the data's source by the workload's name alone, as dg's evidence does;
    # decide() names it by the agent it was given. The name compared is the workload's.
    for source in flow["data_sources"]:
        if isinstance(source.get("data_source_name"), str):
            source["data_source_name"] = source["data_source_name"].rpartition(":")[2]
    return flow


@pytest.mark.parametrize(("scenario", "n", "probe"), PROBES, ids=[f"s{s['id']:02d}-p{n}" for s, n, _ in PROBES])
def test_decide_asks_opa_about_the_probes_own_input(scenario, n, probe):
    fake = FakeOpa()
    facts = _probes.call(probe)
    common = {**facts, "catalogue": _probes.CATALOGUE, "opa": fake.client}
    if _probes.is_labelled_document(probe):
        decide_classified(_probes.verdict_of(probe), **common)
    else:
        arguments, detector = _probes.arguments_and_detector(probe)
        decide(arguments, detector=detector, **common)
    (asked,) = fake.inputs
    assert set(asked["flows"]) == {"request"}
    expected = _comparable(_probes.flow(probe), facts["agent"])
    if expected.get("data_lineage") == {"transformations": ["RAW"]}:
        del expected["data_lineage"]  # RAW is what a flow that states none reads as (34/0)
    assert _comparable(fake.request_flow, facts["agent"]) == expected
