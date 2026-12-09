"""Every probe of the 46 reviewed scenarios, decided by ``decide()`` and a real OPA, from the
scenario's expected rules composed into a :class:`~sentry.data_rules.written.ComposedPolicy`
(issue #12's first criterion). How each probe's findings reach ``decide()`` is
``_probes``'s docstring: a stub detector for findings, a built verdict for the eight
labelled documents.

The decision must be the probe's ``expected.dg`` (the outcome and the rules that fired)
and its caller's verdict ``expected.caller``; a refusal quotes the sentences, and says
what the data carries."""

from __future__ import annotations

import pytest

from sentry.decide import ALLOW, BLOCK, UNDECIDED, decide, decide_classified
from tests.decide import _probes

pytestmark = pytest.mark.opa


def decided(probe, policy, opa_client):
    facts = _probes.call(probe)
    common = {**facts, "policy": policy, "catalogue": _probes.CATALOGUE, "opa": opa_client}
    if _probes.is_labelled_document(probe):
        return decide_classified(_probes.verdict_of(probe), **common)
    arguments, detector = _probes.arguments_and_detector(probe)
    return decide(arguments, detector=detector, **common)


def failures_of(scenario, policy, opa_client) -> list[str]:
    failures = []
    for n, probe in _probes.probes(scenario):
        decision = decided(probe, policy, opa_client)
        got = {
            "enforcement_type": decision.enforcement_type,
            "triggered_rules": _probes.fired(decision.triggered_rules),
        }
        expected = probe["expected"]
        if got != expected["dg"] or decision.verdict != expected["caller"]:
            failures.append(f"probe {n} ({probe['says']}): dg {got}, caller {decision.verdict}; expected {expected}")
        elif decision.outcome != (BLOCK if expected["caller"]["verdict"] == "block" else ALLOW):
            failures.append(f"probe {n} ({probe['says']}): outcome {decision.outcome}")
        elif decision.outcome == BLOCK and not decision.carries:
            failures.append(f"probe {n} ({probe['says']}): a block that says nothing of the data")
    return failures


@pytest.mark.parametrize("scenario", _probes.SCENARIOS, ids=lambda s: f"s{s['id']:02d}")
def test_every_probe_gets_its_expected_outcome(opa, scenario):
    policy = _probes.composed(scenario)
    assert opa.put_policy(policy.rego).status_code == 200
    failures = failures_of(scenario, policy, opa.client)
    assert not failures, "\n".join(failures)


def _scenario(sid):
    return next(s for s in _probes.SCENARIOS if s["id"] == sid)


BOB = {"username": "bob", "roles": ["tester"]}
CAROL = {"username": "carol", "roles": ["tester", "developer"]}
ALICE = {"username": "alice", "roles": ["developer"]}
DAVE = {"username": "dave", "roles": ["admin"]}


def _decide_38(opa, people, *, roles=None):
    """Scenario 38's first probe (an email address to GitHub) for *people*, under its
    rule, or with *roles* in place of its exception's ``[tester]``."""
    scenario = _scenario(38)
    rules = None
    if roles is not None:
        (rule,) = scenario["expected_rules"]
        rules = [{**rule, "unless": {"accessing_user_roles": roles}}]
    policy = _probes.composed(scenario, rules=rules)
    assert opa.put_policy(policy.rego).status_code == 200
    _, probe = _probes.probes(scenario)[0]
    arguments, detector = _probes.arguments_and_detector(probe)
    return decide(
        arguments,
        host="api.github.com",
        agent=_probes.NO_AGENT,
        people=people,
        policy=policy,
        catalogue=_probes.CATALOGUE,
        detector=detector,
        opa=opa.client,
    )


@pytest.mark.parametrize(
    ("people", "outcome"),
    [
        ([BOB], ALLOW),
        ([BOB, CAROL], ALLOW),
        ([BOB, ALICE], BLOCK),
        ([ALICE, BOB], BLOCK),
        ([ALICE], BLOCK),
        ([], BLOCK),
    ],
    ids=["a-tester", "two-testers", "a-tester-and-a-developer", "the-other-order", "a-developer", "nobody"],
)
def test_an_exception_for_a_role_holds_only_when_every_person_holds_it(opa, people, outcome):
    """Scenario 38, "Only testers may send personal data to GitHub.": its exception for
    testers is met only when each person the call is made for is a tester; nobody is no tester."""
    decision = _decide_38(opa, people)
    assert decision.outcome == outcome
    if outcome == BLOCK:
        assert decision.sentences == ("Only testers may send personal data to GitHub.",)
        assert decision.carries == "personal contact details"


@pytest.mark.parametrize(
    ("people", "outcome"),
    [
        ([BOB, DAVE], ALLOW),
        ([DAVE], ALLOW),
        ([BOB, DAVE, CAROL], ALLOW),
        ([BOB, DAVE, ALICE], BLOCK),
        ([ALICE], BLOCK),
        ([], BLOCK),
    ],
    ids=[
        "a-tester-and-an-admin",
        "an-admin",
        "a-tester-an-admin-and-a-tester",
        "one-holds-none",
        "a-developer",
        "nobody",
    ],
)
def test_an_exception_for_several_roles_holds_when_every_person_holds_one_of_them(opa, people, outcome):
    """An exception for testers and admins (``unless: [tester, admin]``) is met when each
    person holds one of the two, not necessarily the same one: a tester with an admin is
    allowed; a developer beside them, who holds neither, is not; nobody never meets it."""
    decision = _decide_38(opa, people, roles=["tester", "admin"])
    assert decision.outcome == outcome


def test_with_no_policy_in_opa_the_call_is_undecided(opa):
    scenario = _scenario(1)
    _, probe = _probes.probes(scenario)[0]
    arguments, detector = _probes.arguments_and_detector(probe)
    decision = decide(
        arguments,
        host="api.github.com",
        agent=_probes.NO_AGENT,
        people=[],
        policy=_probes.composed(scenario),
        catalogue=_probes.CATALOGUE,
        detector=detector,
        opa=opa.client,
    )
    assert decision.outcome == UNDECIDED


# --- an empty host is an unknown destination (review round 4) ------------------------------


@pytest.mark.parametrize("host", ["", None, "a@b"])
def test_an_ssn_to_an_empty_or_unparseable_host_is_blocked(opa, host):
    """An empty host was no destination and no event type: no shipped rule matched it, and
    the fallback allowed an SSN through. It is now an unknown destination, and DG-001 fires."""
    from sentry.data_rules.written import compose_policy

    policy = compose_policy(None, [])
    assert opa.put_policy(policy.rego).status_code == 200
    text = "The SSN is 123-45-6789."
    at = text.index("123")
    decision = decide(
        text,
        host=host,
        agent=_probes.NO_AGENT,
        people=[],
        policy=policy,
        catalogue=_probes.CATALOGUE,
        detector=_probes.Findings([(at, at + len("123-45-6789"), "SSN")]),
        opa=opa.client,
    )
    assert decision.outcome == BLOCK
    assert "DG-001" in decision.triggered_rules
