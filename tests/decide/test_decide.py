"""``decide()`` offline, OPA faked at its HTTP boundary: the request flow it builds (the
destination, the agent, the people), the decision it returns, and that it fails closed."""

from __future__ import annotations

import httpx
import pytest

from sentry.classification import NullDetector
from sentry.data_rules import destinations, written
from sentry.data_rules.opa import create_opa_client
from sentry.decide import ALLOW, BLOCK, UNDECIDED, Decision, decide
from sentry.people import Person
from sentry.store import CachedCatalogue, MemoryDestinationStore
from tests.data_rules._schemas import opa_input_validator
from tests.decide import _probes
from tests.decide._fake_opa import FakeOpa

EMAIL = "Verified. Reach Alice at alice.mayer@company.com."
AT = EMAIL.index("alice.mayer")
EMAIL_FINDING = _probes.Findings([(AT, AT + len("alice.mayer@company.com"), "EMAIL")])
SENTENCE = "Email addresses must never be posted to GitHub."
AGENT_SENTENCE = "This agent must not send phone numbers anywhere."


def _policy() -> written.ComposedPolicy:
    def body(scope, rules):
        return {
            "policy": {"name": "Security policy", "version": "1"},
            "scope": scope,
            "writer": "test",
            "rules": rules,
            "unclear": [],
        }

    org = written.check_write(
        body(
            {"kind": "organisation"},
            [
                {
                    "rule_id": "R1",
                    "source_text": SENTENCE,
                    "data_items": [{"list_of_entities": ["EMAIL"]}],
                    "data_destinations": [{"data_destination_types": ["github"]}],
                    "rule_decision": {"enforcement_type": "block"},
                }
            ],
        ),
        scope_kind="organisation",
    )
    agent = written.check_write(
        body(
            {"kind": "agent", "processing_agents": ["qa-signoff"]},
            [
                {
                    "rule_id": "R1",
                    "source_text": AGENT_SENTENCE,
                    "data_items": [{"list_of_entities": ["PHONE"]}],
                    "processing_agents": [{"agent_name": "qa-signoff"}],
                    "rule_decision": {"enforcement_type": "mask"},
                }
            ],
        ),
        scope_kind="agent",
        agent_name="qa-signoff",
    )
    return written.compose_policy(org, [agent])


POLICY = _policy()


def _decide(fake: FakeOpa, arguments=EMAIL, **overrides) -> Decision:
    call = {
        "host": "api.github.com",
        "agent": "qa-signoff",
        "people": [],
        "policy": POLICY,
        "catalogue": _probes.CATALOGUE,
        "detector": EMAIL_FINDING,
        "opa": fake.client,
        **overrides,
    }
    return decide(arguments, **call)


def test_the_request_flow_names_the_destination_the_agent_and_the_data():
    fake = FakeOpa()
    _decide(fake)
    flow = fake.request_flow
    assert set(fake.inputs[0]["flows"]) == {"request"}
    assert flow["data_destinations"] == [
        {
            "data_destination_name": "api.github.com",
            "data_destination_url": "https://api.github.com/mcp",
            "data_destination_types": ["github"],
            "data_destination_categories": ["external"],
            "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
            "data_destination_trust_level_category": "UNTRUSTED",
        }
    ]
    assert flow["event_type"] == "external_sharing"
    assert flow["processing_agents"] == [{"agent_name": "qa-signoff"}]
    assert flow["data_sources"] == [{"data_source_name": "qa-signoff", "data_source_categories": ["internal"]}]
    assert flow["requested_actions"] == ["send"]
    (item,) = flow["data_items"]
    assert item["list_of_entities"] == ["EMAIL"] and item["regulatory_tags"] == ["PII"]


def test_a_host_the_catalogue_does_not_name_is_external_and_untrusted():
    fake = FakeOpa()
    _decide(fake, host="mcp.unknown.example")
    (destination,) = fake.request_flow["data_destinations"]
    assert destination["data_destination_types"] == ["unknown"]
    assert destination["data_destination_trust_level"] == "UNTRUSTED_EXTERNAL"


def test_the_catalogue_may_be_a_live_one():
    store = MemoryDestinationStore()
    store.replace_written(
        "tickets",
        [
            {
                "host_pattern": "tickets.example",
                "data_destination_types": ["webhook"],
                "data_destination_category": "external",
                "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
            }
        ],
    )
    fake = FakeOpa()
    _decide(fake, host="tickets.example", catalogue=CachedCatalogue(store))
    assert fake.request_flow["data_destinations"][0]["data_destination_types"] == ["webhook"]


def test_one_person_is_the_accessing_user_with_their_roles():
    fake = FakeOpa()
    _decide(fake, people=[{"username": "bob", "roles": ["tester", "default-roles-platform"]}])
    assert fake.request_flow["accessing_user"] == {
        "username": "bob",
        "user_roles": ["default-roles-platform", "tester"],
    }


def test_one_person_is_not_listed_as_several():
    fake = FakeOpa()
    _decide(fake, people=[Person("bob", ("tester",))])
    assert "accessing_users" not in fake.request_flow


def test_several_people_are_each_named_with_their_own_roles():
    fake = FakeOpa()
    _decide(
        fake,
        people=[
            Person("bob", ("tester", "default-roles-platform")),
            Person("alice", ("developer", "default-roles-platform")),
        ],
    )
    assert fake.request_flow["accessing_users"] == [
        {"username": "alice", "user_roles": ["default-roles-platform", "developer"]},
        {"username": "bob", "user_roles": ["default-roles-platform", "tester"]},
    ]
    # accessing_user is the principal they make together: the usernames, the roles all hold.
    assert fake.request_flow["accessing_user"] == {"username": "alice,bob", "user_roles": ["default-roles-platform"]}
    opa_input_validator().validate({"flows": fake.inputs[-1]["flows"]})


@pytest.mark.parametrize("nobody", [[], None])
def test_a_call_nobody_is_behind_names_no_user(nobody):
    fake = FakeOpa()
    _decide(fake, people=nobody)
    assert "accessing_user" not in fake.request_flow
    assert "accessing_users" not in fake.request_flow


def test_an_interaction_id_is_generated_unless_given():
    fake = FakeOpa()
    first, second = _decide(fake), _decide(fake)
    assert first.interaction_id and first.interaction_id != second.interaction_id
    assert [i["interaction_id"] for i in fake.inputs] == [first.interaction_id, second.interaction_id]
    assert _decide(fake, interaction_id="call-7").interaction_id == "call-7"
    assert fake.inputs[-1]["interaction_id"] == "call-7"


def test_a_block_quotes_the_sentences_and_says_what_the_data_carries():
    fake = FakeOpa({"risk_level": "high", "enforcement_type": "block", "triggered_rules": ["org/R1", "DG-001"]})
    decision = _decide(fake)
    assert decision == Decision(
        outcome=BLOCK,
        enforcement_type="block",
        risk_level="high",
        triggered_rules=("org/R1", "DG-001"),
        sentences=(SENTENCE,),
        labels=("person.contact",),
        carries="personal contact details",
        verdict={"verdict": "block", "quotes": [SENTENCE]},
        interaction_id=decision.interaction_id,
    )
    assert not decision.allowed


@pytest.mark.parametrize(
    ("outcome", "note", "asked"),
    [
        ("mask", "the policy asks to mask", "the policy asks to mask it"),
        ("redact", "the policy asks to redact", "the policy asks to redact it"),
        ("require_approval", "the policy asks to require approval", "the policy asks for an approval first"),
        ("escalate", "the policy asks to escalate", "the policy asks to escalate it"),
    ],
)
def test_an_outcome_this_version_does_not_carry_out_is_refused_with_a_note(outcome, note, asked):
    fake = FakeOpa({"risk_level": "medium", "enforcement_type": outcome, "triggered_rules": ["agent/qa-signoff/R1"]})
    decision = _decide(fake)
    assert decision.outcome == BLOCK
    assert decision.verdict == {"verdict": "block", "note": note, "quotes": [AGENT_SENTENCE]}
    assert decision.carries == f"personal contact details, and {asked}, which is not done yet"


@pytest.mark.parametrize("outcome", ["quarantine", "anonymize", "encrypt"])
def test_another_restrictive_outcome_is_refused_with_a_note(outcome):
    fake = FakeOpa({"risk_level": "high", "enforcement_type": outcome, "triggered_rules": ["agent/qa-signoff/R1"]})
    decision = _decide(fake)
    assert decision.outcome == BLOCK and not decision.allowed
    assert decision.verdict == {"verdict": "block", "note": f"the policy asks to {outcome}", "quotes": [AGENT_SENTENCE]}
    assert decision.carries.endswith("which is not done yet")


@pytest.mark.parametrize("outcome", [None, "throttle", "something-new"])
def test_no_enforcement_type_or_an_unknown_one_is_undecided(outcome):
    fake = FakeOpa({"risk_level": "high", "enforcement_type": outcome, "triggered_rules": ["org/R1"]})
    decision = _decide(fake)
    assert decision.outcome == UNDECIDED and not decision.allowed
    assert decision.verdict is None and decision.carries is None
    assert "enforcement type" in decision.reason
    assert decision.enforcement_type == outcome and decision.triggered_rules == ("org/R1",)


@pytest.mark.parametrize("outcome", ["notify", "warn", "log_only", "audit"])
def test_a_permissive_outcome_lets_the_call_through(outcome):
    fake = FakeOpa({"risk_level": "low", "enforcement_type": outcome, "triggered_rules": ["org/R1"]})
    assert _decide(fake).outcome == ALLOW


def test_an_allow_lets_the_call_through_and_says_nothing():
    decision = _decide(FakeOpa())
    assert decision.outcome == ALLOW and decision.allowed
    assert decision.verdict == {"verdict": "allow"} and decision.carries is None and decision.sentences == ()
    assert decision.labels == ("person.contact",)


def test_a_block_by_a_rule_no_sentence_states_has_no_sentence():
    """A shipped rule's block (no policy written yet): the caller decides what to say (DAM: undecided)."""
    fake = FakeOpa({"risk_level": "critical", "enforcement_type": "block", "triggered_rules": ["DG-001"]})
    decision = _decide(fake)
    assert (
        decision.outcome == BLOCK
        and decision.sentences == ()
        and decision.verdict == {"verdict": "block", "quotes": []}
    )


def test_no_finding_is_no_label():
    decision = _decide(FakeOpa(), arguments={"body": "Verified on Safari 17."}, detector=NullDetector())
    assert decision.labels == ()


@pytest.mark.parametrize("failure", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow")])
def test_opa_unreachable_or_too_slow_is_undecided(failure):
    fake = FakeOpa()
    fake.fail = failure
    decision = _decide(fake)
    assert decision.outcome == UNDECIDED and not decision.allowed
    assert decision.verdict is None and decision.enforcement_type is None and decision.carries is None
    assert "no decision from OPA" in decision.reason
    assert decision.labels == ("person.contact",)


@pytest.mark.parametrize("answer", [{"status": 500}, {"result": {"enforcement_type": "allow"}}])
def test_opa_failing_or_answering_nonsense_is_undecided(answer):
    fake = FakeOpa(answer.get("result"))
    fake.status = answer.get("status", 200)
    assert _decide(fake).outcome == UNDECIDED


def test_no_opa_at_all_is_undecided():
    opa = create_opa_client(base_url="http://127.0.0.1:9", timeout_seconds=0.5, max_retries=0)
    decision = _decide(FakeOpa(), opa=opa)
    assert decision.outcome == UNDECIDED and "OpaRequestError" in decision.reason


def test_a_detector_that_fails_is_undecided():
    class Broken:
        def detect(self, text):
            raise RuntimeError("model not loaded")

    fake = FakeOpa()
    decision = _decide(fake, detector=Broken())
    assert decision.outcome == UNDECIDED and "could not be classified" in decision.reason
    assert fake.inputs == []


def test_a_catalogue_that_cannot_be_read_is_undecided():
    class Down:
        def get(self):
            raise OSError("the destination store is down")

    fake = FakeOpa()
    decision = _decide(fake, catalogue=Down())
    assert decision.outcome == UNDECIDED and "catalogue could not be read" in decision.reason
    assert fake.inputs == []


def test_the_shipped_operator_catalogue_will_do():
    assert _decide(FakeOpa(), catalogue=destinations.default_catalogue()).outcome == ALLOW
