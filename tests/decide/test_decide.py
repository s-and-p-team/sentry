"""``decide()`` offline, OPA faked at its HTTP boundary: the request flow it builds (the
destination, the agent, the people), the decision it returns, and that it fails closed."""

from __future__ import annotations

import datetime

import httpx
import pytest

from sentry.classification import NullDetector
from sentry.data_rules import destinations, written
from sentry.data_rules.opa import create_opa_client
from sentry.decide import ALLOW, BLOCK, NO_CLASSIFIER, UNDECIDED, Decision, decide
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
# The version OPA states when it serves POLICY itself (the compiled policy_version).
VERSION = POLICY.policy["version"]


def _decide(fake: FakeOpa, arguments=EMAIL, **overrides) -> Decision:
    call = {
        "host": "api.github.com",
        "agent": "qa-signoff",
        "people": [],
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
    assert fake.request_flow["data_destinations"][0]["data_destination_types"] == ["webhook", "unknown"]


class _AuditSpy:
    """An audit sender that records the facts it was given."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def record(self, **facts):
        self.calls.append(facts)
        return None


@pytest.mark.parametrize(
    ("host", "name", "types"),
    [
        ("api.github.com", "api.github.com", ["github"]),
        ("https://api.github.com", "api.github.com", ["github"]),
        ("https://API.GitHub.com/mcp", "api.github.com", ["github"]),
        ("https://api.github.com:8443/mcp?x=1", "api.github.com:8443", ["github"]),
        ("api.github.com:8443", "api.github.com:8443", ["github"]),
        ("api.github.com/mcp", "api.github.com", ["github"]),
        ("[::1]:8443", "[::1]:8443", ["unknown"]),
        ("http://[2001:DB8::1]/mcp", "[2001:db8::1]", ["unknown"]),
        ("mcp.unknown.example.", "mcp.unknown.example", ["unknown"]),
    ],
)
def test_a_host_given_as_a_url_is_reduced_to_host_and_port(host, name, types):
    # Review round 3: a URL was the destination's name, and its URL https://https://...
    fake, audit = FakeOpa(), _AuditSpy()
    _decide(fake, host=host, audit=audit)
    (destination,) = fake.request_flow["data_destinations"]
    assert destination["data_destination_name"] == name
    assert destination["data_destination_url"] == f"https://{name}/mcp"
    assert destination["data_destination_types"] == types
    assert [call["host"] for call in audit.calls] == [name]


def test_request_input_reduces_a_url_too():
    from sentry.decide import request_input

    flow = request_input(
        _verdict(), host="https://api.github.com:8443/mcp", agent="qa-signoff", catalogue=_probes.CATALOGUE
    )["flows"]["request"]
    (destination,) = flow["data_destinations"]
    assert destination["data_destination_name"] == "api.github.com:8443"
    assert destination["data_destination_url"] == "https://api.github.com:8443/mcp"


def test_a_host_that_is_not_host_and_port_is_kept_as_given():
    fake, audit = FakeOpa(), _AuditSpy()
    _decide(fake, host="a@b.example", audit=audit)
    (destination,) = fake.request_flow["data_destinations"]
    assert destination["data_destination_name"] == "a@b.example"
    assert destination["data_destination_trust_level"] == "UNTRUSTED_EXTERNAL"
    assert [call["host"] for call in audit.calls] == ["a@b.example"]


_UNKNOWN_DESTINATION = {
    "data_destination_types": ["unknown"],
    "data_destination_categories": ["external"],
    "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
    "data_destination_trust_level_category": "UNTRUSTED",
}


@pytest.mark.parametrize(("host", "name"), [("", ""), (None, ""), ("a@b.example", "a@b.example"), ("[x", "[x")])
def test_an_empty_missing_or_unparseable_host_is_an_unknown_destination(host, name):
    # Review round 4: an empty host was no destination and no event type, so no rule
    # matched it and the fallback allowed it.
    fake, audit = FakeOpa(), _AuditSpy()
    _decide(fake, host=host, audit=audit)
    flow = fake.request_flow
    (destination,) = flow["data_destinations"]
    assert destination["data_destination_name"] == name
    assert {k: v for k, v in destination.items() if k in _UNKNOWN_DESTINATION} == _UNKNOWN_DESTINATION
    assert flow["event_type"] == "external_sharing"
    opa_input_validator().validate({"flows": fake.inputs[0]["flows"]})
    assert [call["host"] for call in audit.calls] == [name]


@pytest.mark.parametrize("host", ["", None, "a@b.example"])
def test_request_input_makes_an_empty_or_unparseable_host_an_unknown_destination(host):
    from sentry.decide import request_input

    flow = request_input(_verdict(), host=host, agent="qa-signoff", catalogue=_probes.CATALOGUE)["flows"]["request"]
    (destination,) = flow["data_destinations"]
    assert {k: v for k, v in destination.items() if k in _UNKNOWN_DESTINATION} == _UNKNOWN_DESTINATION
    assert flow["event_type"] == "external_sharing"


def test_an_empty_host_is_unknown_whatever_the_catalogue_names():
    # An operator '*' entry matches no empty host: the destination is still the unknown one.
    catalogue = destinations.Catalogue(
        [*_probes.CATALOGUE.entries, destinations.Entry("*", ("internal_api",), "internal", "TRUSTED_INTERNAL")]
    )
    fake = FakeOpa()
    _decide(fake, host="", catalogue=catalogue)
    (destination,) = fake.request_flow["data_destinations"]
    assert destination["data_destination_trust_level"] == "UNTRUSTED_EXTERNAL"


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


def test_a_call_for_a_person_with_no_name_names_them_by_their_roles():
    # Review round 6, finding 4: a nameless contractor was nobody, in the flow and on the
    # span, so "block when contractor" never fired and the span carried no roles.
    from tests.decide import _otlp

    fake = FakeOpa()
    audit, post = _audited()
    _decide(fake, people=[{"username": "", "roles": ["contractor"]}], audit=audit)
    assert fake.request_flow["accessing_user"] == {"username": "", "user_roles": ["contractor"]}
    assert audit.flush(5)
    attributes = _otlp.spans(post.exports[0])[0]["attributes"]
    assert attributes["lineage.principal.sub"] == ""
    assert attributes["lineage.principal.roles"] == ["contractor"]


def test_an_interaction_id_is_generated_unless_given():
    fake = FakeOpa()
    first, second = _decide(fake), _decide(fake)
    assert first.interaction_id and first.interaction_id != second.interaction_id
    assert [i["interaction_id"] for i in fake.inputs] == [first.interaction_id, second.interaction_id]
    assert _decide(fake, interaction_id="call-7").interaction_id == "call-7"
    assert fake.inputs[-1]["interaction_id"] == "call-7"


def test_a_block_quotes_the_sentences_and_says_what_the_data_carries():
    fake = FakeOpa(
        {
            "risk_level": "high",
            "enforcement_type": "block",
            "triggered_rules": ["org/R1", "DG-001"],
            "rule_explanations": {"org/R1": SENTENCE},
        }
    )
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
    ("outcome", "note"),
    [
        ("mask", "the policy asks to mask"),
        ("redact", "the policy asks to redact"),
        ("require_approval", "the policy asks to require approval"),
        ("escalate", "the policy asks to escalate"),
    ],
)
def test_an_outcome_this_version_does_not_carry_out_is_refused_with_a_note(outcome, note):
    fake = FakeOpa(
        {
            "risk_level": "medium",
            "enforcement_type": outcome,
            "triggered_rules": ["agent/qa-signoff/R1"],
            "rule_explanations": {"agent/qa-signoff/R1": AGENT_SENTENCE},
        }
    )
    decision = _decide(fake)
    assert decision.outcome == BLOCK
    assert decision.verdict == {"verdict": "block", "note": note, "quotes": [AGENT_SENTENCE]}
    assert decision.carries == f"personal contact details, and {note}, which is not done yet"


@pytest.mark.parametrize("outcome", ["quarantine", "anonymize", "encrypt"])
def test_another_restrictive_outcome_is_refused_with_a_note(outcome):
    fake = FakeOpa(
        {
            "risk_level": "high",
            "enforcement_type": outcome,
            "triggered_rules": ["agent/qa-signoff/R1"],
            "rule_explanations": {"agent/qa-signoff/R1": AGENT_SENTENCE},
        }
    )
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


def test_the_sentences_are_opas_alone_never_a_local_policys():
    """Review round 7, finding 4: the sentences came from the local ComposedPolicy, but
    another replica's write renumbers the rule ids, so org/R1 may be another rule in the
    policy OPA serves. Review round 9, finding 7: the local policy was still read for a
    fired rule OPA's answer gave no sentence for, when the answer's policy_version matched,
    and that version names the policy's name@version only, not its rules. Sentences are
    OPA's answer's alone: a fired rule it gives none for has none, whatever the version."""
    theirs = "Another replica's org/R1: never post a phone number."
    for version in (VERSION, None):
        answer = {
            "risk_level": "high",
            "enforcement_type": "block",
            "triggered_rules": ["DG-001", "agent/qa-signoff/R1", "org/R1"],
            "rule_explanations": {"org/R1": theirs},
        }
        if version is not None:
            answer["policy_version"] = version
        decision = _decide(FakeOpa(answer))
        assert decision.sentences == (theirs,)
        assert decision.outcome == BLOCK and decision.verdict == {"verdict": "block", "quotes": [theirs]}

        answer = {**answer, "triggered_rules": ["agent/qa-signoff/R1"], "rule_explanations": {}}
        decision = _decide(FakeOpa(answer))
        assert decision.outcome == BLOCK and decision.sentences == ()
        assert decision.verdict == {"verdict": "block", "quotes": []}


def test_decide_reads_no_local_policy():
    """The policy is not read: a decision is the same with it, with none, or with one that
    fails on any read."""

    class Unreadable:
        def __getattr__(self, name):
            raise AssertionError(f"decide read the local policy's {name}")

    answer = {
        "risk_level": "high",
        "enforcement_type": "block",
        "triggered_rules": ["org/R1", "agent/qa-signoff/R1"],
        "rule_explanations": {"org/R1": SENTENCE},
        "policy_version": VERSION,
    }
    with pytest.warns(DeprecationWarning, match="decide\\(policy=...\\) is deprecated"):
        decisions = [_decide(FakeOpa(answer), policy=p, interaction_id="call-1") for p in (POLICY, None, Unreadable())]
    assert decisions[0] == decisions[1] == decisions[2] == _decide(FakeOpa(answer), interaction_id="call-1")
    assert decisions[0].sentences == (SENTENCE,)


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


# --- every failure is undecided, never an exception and never an allow (review round 2) ------


def _audited():
    from sentry.audit import AuditSender
    from tests.decide.test_audit import Recorder

    post = Recorder()
    return AuditSender("http://receiver.test/v1/traces", namespace="dam", post=post), post


@pytest.mark.parametrize(
    "people",
    [
        Person("bob", ("tester",)),
        {"username": "bob", "roles": ["tester"]},
        "bob",
        ["bob", "alice"],
        7,
        [{"username": "bob", "roles": "admin"}],
        [{"username": "bob", "roles": ["tester", 3]}],
        [Person("bob", "admin")],
    ],
    ids=[
        "a-single-person",
        "a-single-mapping",
        "a-string",
        "a-list-of-strings",
        "a-number",
        "roles-as-a-string",
        "a-role-not-a-string",
        "a-person-with-roles-as-a-string",
    ],
)
def test_people_of_the_wrong_shape_are_undecided_and_opa_is_not_asked(people):
    from sentry.decide import decide_classified

    fake = FakeOpa()
    audit, post = _audited()
    decision = _decide(fake, people=people, audit=audit)
    assert decision.outcome == UNDECIDED and not decision.allowed
    assert decision.reason == "the people could not be read (TypeError)"
    assert fake.inputs == []
    assert decision.audit is not None and audit.flush(5) and len(post.exports) == 1  # refused, and audited
    classified = decide_classified(
        _verdict(), host="api.github.com", agent="qa-signoff", people=people,
        catalogue=_probes.CATALOGUE, opa=fake.client,
    )  # fmt: skip
    assert classified.outcome == UNDECIDED and classified.reason == "the people could not be read (TypeError)"


def test_people_of_the_wrong_shape_beside_a_detector_that_fails_are_undecided():
    class Broken:
        def detect(self, text):
            raise RuntimeError("model not loaded")

    audit, _ = _audited()
    decision = _decide(FakeOpa(), people=Person("bob", ("tester",)), detector=Broken(), audit=audit)
    assert decision.outcome == UNDECIDED


def test_a_detector_that_fails_is_undecided_and_audited_with_the_people():
    from tests.decide import _otlp

    class Broken:
        def detect(self, text):
            raise RuntimeError("model not loaded")

    audit, post = _audited()
    decision = _decide(FakeOpa(), people=[Person("bob", ("tester",))], detector=Broken(), audit=audit)
    assert decision.outcome == UNDECIDED and decision.audit is not None
    assert audit.flush(5)
    request = _otlp.spans(post.exports[0])[0]
    assert request["attributes"]["lineage.principal.sub"] == "bob"


def _verdict(findings=()):
    from sentry.classification import Verdict

    return Verdict(
        sensitivity_level="CONFIDENTIAL",
        regulatory_tags=[],
        contains_identity_bundle=False,
        is_personalized=False,
        primary_domain=None,
        findings=list(findings),
        model_version=1,
    )


def test_a_finding_value_json_cannot_encode_is_undecided():
    """A finding whose value is not JSON (a Decimal, a numpy int) fails httpx's json= encoding:
    the call is refused, not raised."""
    from decimal import Decimal

    from sentry.decide import decide_classified

    finding = {"entity_type": "EMAIL", "start": Decimal(0), "end": Decimal(5), "text": "a@b.c", "category": "person"}
    decision = decide_classified(
        _verdict([finding]), host="api.github.com", agent="qa-signoff", people=[],
        catalogue=_probes.CATALOGUE, opa=FakeOpa().client,
    )  # fmt: skip
    assert decision.outcome == UNDECIDED and decision.reason == "no decision from OPA (TypeError)"
    assert decision.labels == ("person",)


def test_an_invalid_url_from_the_http_client_is_undecided():
    fake = FakeOpa()
    fake.fail = httpx.InvalidURL("Invalid URL")
    decision = _decide(fake)
    assert decision.outcome == UNDECIDED and decision.reason == "no decision from OPA (InvalidURL)"


def test_a_programming_error_building_the_input_is_undecided_and_logged_with_its_type(monkeypatch, caplog):
    import sentry.decide as decide_module

    def broken(*args, **kwargs):
        raise AttributeError("'NoneType' object has no attribute 'x'")

    monkeypatch.setattr(decide_module, "_request_input", broken)
    fake = FakeOpa()
    with caplog.at_level("WARNING", logger="sentry.decide"):
        decision = _decide(fake)
    assert decision.outcome == UNDECIDED and decision.reason == "OPA's input could not be built (AttributeError)"
    assert fake.inputs == []
    assert "AttributeError" in caplog.text and "NoneType" not in caplog.text  # the type, never the message


def test_sentences_that_cannot_be_mapped_are_undecided(monkeypatch):
    import sentry.decide as decide_module

    def broken(answer):
        raise KeyError("org/R1")

    monkeypatch.setattr(decide_module, "_sentences", broken)
    fake = FakeOpa({"risk_level": "high", "enforcement_type": "allow", "triggered_rules": ["org/R1"]})
    decision = _decide(fake)
    assert decision.outcome == UNDECIDED
    assert decision.reason == "OPA's decision could not be mapped to its sentences (KeyError)"


def test_any_other_failure_of_the_decision_is_undecided(monkeypatch):
    import sentry.decide as decide_module

    def broken(*args, **kwargs):
        raise RuntimeError("a bug")

    monkeypatch.setattr(decide_module, "_decided", broken)
    decision = _decide(FakeOpa())
    assert decision.outcome == UNDECIDED and decision.reason == "the call could not be decided (RuntimeError)"


@pytest.mark.parametrize("people", [[Person("bob", ("tester",))], "bob"])
def test_an_audit_that_raises_changes_no_decision_on_any_path(people):
    class Raising:
        def record(self, **kwargs):
            raise RuntimeError("encoding failed")

    decision = _decide(FakeOpa(), people=people, audit=Raising())
    assert decision.outcome == (ALLOW if not isinstance(people, str) else UNDECIDED) and decision.audit is None


# --- the arguments are serialised once (review round 2) ---------------------------------------


class _Counted:
    """A value JSON has no form for: each serialisation of the arguments calls its str once."""

    def __init__(self) -> None:
        self.serialised = 0

    def __str__(self) -> str:
        self.serialised += 1
        return "counted"


@pytest.mark.parametrize("people", [[], "bob"])
def test_decide_serialises_the_arguments_once_for_the_hash_the_classification_and_the_span(people):
    from tests.decide import _otlp

    counted = _Counted()
    audit, post = _audited()
    decision = _decide(FakeOpa(), arguments={"body": EMAIL, "x": counted}, audit=audit, people=people)
    assert decision.audit is not None and audit.flush(5)
    assert counted.serialised == 1
    value = _otlp.spans(post.exports[0])[0]["attributes"]["input.value"]
    assert value == f'{{"body": "{EMAIL}", "x": "counted"}}'


@pytest.mark.parametrize(
    "arguments",
    [
        {"body": EMAIL, "n": 3, "nested": {"z": [1, "é"], "a": None}},
        [EMAIL, {"k": "v"}],
        {"messages": [{"message.content": EMAIL}]},
        {"messages": [{"message.role": "tool"}]},
        {"messages": [{"message.content": EMAIL}], "other": "x"},
        EMAIL,
        "",
        None,
        42,
        {"when": datetime.date(2026, 12, 9)},
    ],
    ids=[
        "a-dict",
        "a-list",
        "the-envelope",
        "an-envelope-with-no-text",
        "an-envelope-with-a-sibling",
        "a-string",
        "an-empty-string",
        "none",
        "a-number",
        "a-date",
    ],
)
def test_the_text_decide_passes_to_the_classification_is_its_projection_or_none(arguments):
    from sentry.audit import arguments_json
    from sentry.classification import classify, project
    from sentry.decide import _classifiable_text

    text = _classifiable_text(arguments, arguments_json(arguments))
    assert text is None or text == project(arguments)
    assert classify("h", arguments, EMAIL_FINDING, text=text) == classify("h", arguments, EMAIL_FINDING)


# --- the verdict's generation is the detector's (review round 4) ---------------------------


class _VersionedFindings(_probes.Findings):
    def __init__(self, annotations, model_version):
        super().__init__(annotations)
        self.model_version = model_version


def _verdicts_decided(monkeypatch) -> list:
    import sentry.decide as decide_module

    seen = []
    real = decide_module._request_input

    def spy(verdict, **kwargs):
        seen.append(verdict)
        return real(verdict, **kwargs)

    monkeypatch.setattr(decide_module, "_request_input", spy)
    return seen


def test_the_verdict_carries_the_detectors_model_version(monkeypatch):
    # decide() called classify() without model_version: a real model's verdicts were
    # stamped with the stub's generation, 1.
    seen = _verdicts_decided(monkeypatch)
    _decide(FakeOpa(), detector=_VersionedFindings(EMAIL_FINDING.annotations, 7))
    (verdict,) = seen
    assert verdict.model_version == 7 and verdict.findings


@pytest.mark.parametrize("detector", [NullDetector(), EMAIL_FINDING])
def test_a_detector_with_no_model_version_is_the_stubs_generation(monkeypatch, detector):
    from sentry.classification import STUB_MODEL_VERSION

    seen = _verdicts_decided(monkeypatch)
    _decide(FakeOpa(), detector=detector)
    assert [v.model_version for v in seen] == [STUB_MODEL_VERSION]


@pytest.mark.parametrize("version", ["2", 2.0, True, None])
def test_a_model_version_that_is_not_an_integer_is_undecided(version):
    fake = FakeOpa()
    decision = _decide(fake, detector=_VersionedFindings(EMAIL_FINDING.annotations, version))
    assert decision.outcome == UNDECIDED and fake.inputs == []


def test_the_model_detectors_generation_is_dgs():
    # The class attribute only: building a ModelDetector loads torch and the weights.
    from sentry.classification import detector_model_version
    from sentry.classification.model import MODEL_VERSION, ModelDetector

    assert ModelDetector.model_version == MODEL_VERSION == 2
    assert detector_model_version(ModelDetector.__new__(ModelDetector)) == 2


# --- a reason never quotes OPA's answer (review round 8, finding 4) --------------------------

_ECHO = "jane.doe@example.com"  # what an OPA answer may echo from the call's input


@pytest.mark.parametrize(
    "answer",
    [{"status": 400}, {"status": 500}, {"result": {"risk_level": 7, "echo": _ECHO}}],
    ids=["400", "500", "malformed"],
)
def test_no_decision_from_opa_states_the_errors_type_never_opas_answer(answer, caplog):
    """The reason embedded str(OpaError), which quoted up to 300 characters of OPA's body or
    decision: whatever the input echoed. It is the error's type and a fixed phrase, as
    _failed's, and so is the log line."""
    fake = FakeOpa(answer.get("result"))
    fake.status = answer.get("status", 200)
    if "status" in answer:
        fake.result = {"echo": _ECHO}  # the error body OPA sends back
    with caplog.at_level("DEBUG"):
        decision = _decide(fake)
    assert decision.outcome == UNDECIDED
    assert decision.reason in ("no decision from OPA (OpaRequestError)", "no decision from OPA (OpaResponseError)")
    assert not any(_ECHO in r.getMessage() for r in caplog.records)


# --- the unused policy parameter is deprecated (review round 10, finding 8) -----------------


@pytest.mark.parametrize("policy", [POLICY, None], ids=["a-policy", "none"])
def test_passing_policy_to_decide_or_decide_classified_is_deprecated(policy):
    """decide() and decide_classified() took a policy they never read. It is still taken (the
    DAM extension passes it), but passing it, None included, warns that it will be removed."""
    import warnings

    from sentry.decide import POLICY_DEPRECATED, decide_classified

    answer = {"risk_level": "high", "enforcement_type": "block", "triggered_rules": ["org/R1"]}
    with pytest.warns(DeprecationWarning) as warned:
        passed = _decide(FakeOpa(answer), policy=policy, interaction_id="call-1")
        classified = decide_classified(
            _verdict(), host="api.github.com", agent="qa-signoff", people=[], policy=policy,
            catalogue=_probes.CATALOGUE, opa=FakeOpa(answer).client, interaction_id="call-1",
        )  # fmt: skip
    assert [str(w.message) for w in warned] == [POLICY_DEPRECATED, POLICY_DEPRECATED]
    assert all(w.filename == __file__ for w in warned)  # the caller's line, not sentry's

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        assert _decide(FakeOpa(answer), interaction_id="call-1") == passed
        assert classified == decide_classified(
            _verdict(), host="api.github.com", agent="qa-signoff", people=[],
            catalogue=_probes.CATALOGUE, opa=FakeOpa(answer).client, interaction_id="call-1",
        )  # fmt: skip


# --- review round 11, finding 3: no detector is no classifier, never the no-op one ---------


def test_no_detector_is_undecided_never_classified_by_the_no_op_detector():
    # detector=None classified with NullDetector: every call found nothing and, under a
    # policy that blocks only what it finds, was allowed. A fail-open.
    fake = FakeOpa()  # answers allow
    decision = _decide(fake, detector=None)
    assert decision.outcome == UNDECIDED and decision.verdict is None
    assert decision.reason == NO_CLASSIFIER == "no classifier configured"
    assert fake.inputs == []  # OPA is never asked


def test_no_detector_is_audited_as_refused():
    from tests.decide import _otlp

    audit, post = _audited()
    decision = _decide(FakeOpa(), detector=None, audit=audit)
    assert decision.outcome == UNDECIDED and decision.audit is not None
    assert audit.flush(5)
    assert len(_otlp.spans(post.exports[0])) == 2  # the request, and the denied response


def test_the_no_op_detector_given_explicitly_classifies_with_nothing_found():
    fake = FakeOpa()
    decision = _decide(fake, detector=NullDetector())
    assert decision.outcome == ALLOW
    (item,) = fake.request_flow["data_items"]
    assert item["list_of_entities"] == []
