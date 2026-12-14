"""Store, then publish (dg's ``written.write`` and ``publish_stored``): a write reaches
OPA in the step it is kept, or is not kept.

The offline half answers for OPA with ``httpx.MockTransport``; the ``opa`` half
(dg's ``test_written_rules_api.py`` decisions) publishes to a real OPA and asks it.
"""

from __future__ import annotations

import types

import httpx
import pytest

from sentry.data_rules.opa import OpaClient
from sentry.data_rules.rego import FALLBACK_RULE_ID
from sentry.data_rules.written import ORGANISATION, WriteRefused
from sentry.store import PublishFailed, publish, publish_stored, republish_if_stale, write_and_publish
from tests.store._writes import agent_scope, flow, rule, write

AGENT = "agent"


def _mock_opa(status: int, seen: list[httpx.Request]) -> OpaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, text="" if status == 200 else "rego_parse_error")

    http = httpx.Client(base_url="http://opa.test", transport=httpx.MockTransport(handler))
    return OpaClient(http_client=http, decision_path="/unused", max_retries=0)


def test_a_published_write_puts_the_compiled_policy(rule_store):
    seen: list[httpx.Request] = []
    composed = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, seen))
    assert [(r.method, r.url.path) for r in seen] == [("PUT", "/v1/policies/data_governance")]
    assert seen[0].content.decode() == composed.rego
    assert seen[0].headers["content-type"] == "text/plain"
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"


def test_a_write_opa_refuses_changes_nothing(rule_store):
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    seen: list[httpx.Request] = []
    with pytest.raises(PublishFailed, match="refused the policy \\(400\\)") as failed:
        write_and_publish(
            rule_store, write(rule("R2"), version="v2"), scope_kind=ORGANISATION, opa=_mock_opa(400, seen)
        )
    assert failed.value.refused
    assert len(seen) == 1, "a clear refusal: OPA serves what it had, nothing is put back"
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"


class _AppliesThenFails:
    """A mock OPA that applies each PUT it is sent; the first PUT after *arm()* then fails
    (a timeout, a transport error or a 5xx), so the writer cannot know OPA took it."""

    def __init__(self, failure: str) -> None:
        self.failure = failure
        self.serving: str | None = None
        self.puts: list[str] = []
        self.armed = False

    def arm(self) -> None:
        self.armed = True

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.serving = request.content.decode()
        self.puts.append(self.serving)
        if self.armed:
            self.armed = False
            if self.failure == "timeout":
                raise httpx.ReadTimeout("read timed out", request=request)
            if self.failure == "transport":
                raise httpx.RemoteProtocolError("server disconnected", request=request)
            return httpx.Response(503, text="unavailable")
        return httpx.Response(200)

    def client(self) -> OpaClient:
        http = httpx.Client(base_url="http://opa.test", transport=httpx.MockTransport(self.handler))
        return OpaClient(http_client=http, decision_path="/unused", max_retries=0)


@pytest.mark.parametrize("failure", ["timeout", "transport", "5xx"])
def test_a_publish_that_fails_after_opa_applied_it_puts_the_stored_policy_back(rule_store, failure, caplog):
    """Review round 7, finding 2: OPA applied the PUT, then the answer timed out (or the
    connection dropped, or a 5xx came back). The write rolled back, and nothing published
    again: OPA served a policy that is not stored. Any failure but a clear refusal (4xx)
    now puts the stored policy back, under the store's lock, then raises."""
    opa = _AppliesThenFails(failure)
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.client())
    stored = rule_store.composed().rego
    opa.arm()
    with caplog.at_level("WARNING"):
        with pytest.raises(PublishFailed) as failed:
            write_and_publish(rule_store, write(rule("R2"), version="v2"), scope_kind=ORGANISATION, opa=opa.client())
    assert not failed.value.refused
    assert len(opa.puts) == 3 and "org/R2" in opa.puts[1]
    assert opa.serving == stored == rule_store.composed().rego  # v1, put back
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"
    assert any("publish failed" in r.getMessage() for r in caplog.records)


def test_a_failed_put_back_after_a_failed_publish_is_logged_and_the_publish_failure_raised(rule_store, caplog):
    calls: list[str] = []

    def before_commit(composed):
        calls.append(composed.rego)
        raise PublishFailed("OPA did not respond to the policy PUT")

    with caplog.at_level("WARNING"):
        with pytest.raises(PublishFailed, match="did not respond"):
            rule_store.replace(write(rule()), scope_kind=ORGANISATION, before_commit=before_commit)
    assert len(calls) == 2 and "org/R1" in calls[0] and "org/R1" not in calls[1]  # the shipped catalogue's
    assert any("publishing the stored policy again failed" in r.getMessage() for r in caplog.records)
    assert rule_store.stored(ORGANISATION) is None


def test_a_write_opa_cannot_be_reached_for_changes_nothing(rule_store):
    with pytest.raises(PublishFailed, match="could not be reached"):
        write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa="http://127.0.0.1:9")
    assert rule_store.stored(ORGANISATION) is None


def test_a_refused_write_is_not_published(rule_store):
    seen: list[httpx.Request] = []
    with pytest.raises(WriteRefused):
        write_and_publish(rule_store, write(rule(source_text="")), scope_kind=ORGANISATION, opa=_mock_opa(200, seen))
    assert seen == []


def test_a_write_kept_while_publish_stored_runs_is_not_overwritten_in_opa(rule_store):
    """Review of the aiac and dg PRs: publish_stored composed and published without the
    store's write lock, so a write kept between its compose and its PUT was overwritten in
    OPA by the policy stored before it. A mock OPA applies a PUT when its request ends; while
    the start-up PUT is in flight, a writer writes v2. Under the lock the writer waits, and
    OPA ends up serving what is stored."""
    import threading

    serving: list[str] = []
    writer: list[threading.Thread] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if not writer:  # the start-up publish: a writer comes in while its PUT is in flight
            thread = threading.Thread(
                target=write_and_publish,
                args=(rule_store, write(rule("R2"), version="v2")),
                kwargs={"scope_kind": ORGANISATION, "opa": opa},
            )
            writer.append(thread)
            thread.start()
            thread.join(timeout=1.0)  # the writer, unlocked, would finish here
        serving.append(request.content.decode())
        return httpx.Response(200)

    opa = OpaClient(
        http_client=httpx.Client(base_url="http://opa.test", transport=httpx.MockTransport(handler)),
        decision_path="/unused",
        max_retries=0,
    )
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    publish_stored(rule_store, opa)
    writer[0].join(timeout=10)
    assert rule_store.stored(ORGANISATION).policy["version"] == "v2"
    # The writer's PUT is the last: OPA serves v2 (org/R2), never the policy stored before it.
    assert len(serving) == 2 and "org/R2" not in serving[0] and "org/R2" in serving[-1]


def test_publish_stored_puts_what_is_stored(rule_store):
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    seen: list[httpx.Request] = []
    composed = publish_stored(rule_store, _mock_opa(200, seen), policy_id="custom")
    assert seen[0].url.path == "/v1/policies/custom" and seen[0].content.decode() == composed.rego
    with pytest.raises(PublishFailed):
        publish_stored(rule_store, _mock_opa(500, []))


# --- against a real OPA (dg's decisions) -------------------------------------------


@pytest.mark.opa
def test_a_write_is_published_and_decides(rule_store, opa):
    composed = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.base_url)
    decision = opa.decide(flow())
    assert decision.enforcement_type == "block" and decision.triggered_rules == ["org/R1"]
    assert decision.explanation == "Email addresses must never be posted to GitHub."
    assert composed.sentences(decision.triggered_rules) == [decision.explanation]


@pytest.mark.opa
def test_once_written_the_organisations_rules_replace_the_shipped_catalogue(rule_store, opa):
    """DG-001 would block an email to Slack (untrusted external)."""
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.client)
    assert opa.decide(flow(types=("slack",))).triggered_rules == [FALLBACK_RULE_ID]


@pytest.mark.opa
def test_until_then_the_shipped_catalogue_applies_with_the_agents_rules(rule_store, opa):
    write_and_publish(
        rule_store,
        write(rule(), scope=agent_scope("qa-signoff")),
        scope_kind=AGENT,
        agent_name="qa-signoff",
        opa=opa.base_url,
    )
    assert opa.decide(flow(types=("slack",))).triggered_rules == ["DG-001"]
    assert set(opa.decide(flow(agent="qa-signoff")).triggered_rules) == {"DG-001", "agent/qa-signoff/R1"}
    assert opa.decide(flow(agent="issue-workbench")).triggered_rules == ["DG-001"]


@pytest.mark.opa
def test_a_write_replaces_its_scopes_rules_in_opa(rule_store, opa):
    ssn = [{"list_of_entities": ["SSN"]}]
    write_and_publish(
        rule_store, write(rule("R1"), rule("R2", data_items=ssn)), scope_kind=ORGANISATION, opa=opa.base_url
    )
    write_and_publish(
        rule_store, write(rule("R3", data_items=ssn), version="v2"), scope_kind=ORGANISATION, opa=opa.base_url
    )
    assert opa.decide(flow()).triggered_rules == [FALLBACK_RULE_ID]
    assert opa.decide(flow(entity="SSN")).triggered_rules == ["org/R3"]
    write_and_publish(rule_store, write(version="v3"), scope_kind=ORGANISATION, opa=opa.base_url)
    assert opa.decide(flow(entity="SSN")).triggered_rules == [FALLBACK_RULE_ID]


@pytest.mark.opa
def test_the_organisation_and_each_agent_are_kept_apart_in_opa(rule_store, opa):
    ssn = [{"list_of_entities": ["SSN"]}]
    write_and_publish(
        rule_store,
        write(rule(), scope=agent_scope("qa-signoff")),
        scope_kind=AGENT,
        agent_name="qa-signoff",
        opa=opa.base_url,
    )
    write_and_publish(
        rule_store,
        write(rule(data_items=ssn), scope=agent_scope("support-bot")),
        scope_kind=AGENT,
        agent_name="support-bot",
        opa=opa.base_url,
    )
    write_and_publish(rule_store, write(), scope_kind=ORGANISATION, opa=opa.base_url)
    assert opa.decide(flow(agent="qa-signoff")).triggered_rules == ["agent/qa-signoff/R1"]
    assert opa.decide(flow(entity="SSN", agent="support-bot")).triggered_rules == ["agent/support-bot/R1"]
    assert opa.decide(flow(entity="SSN", agent="qa-signoff")).triggered_rules == [FALLBACK_RULE_ID]


@pytest.mark.opa
def test_a_bad_write_leaves_opa_serving_what_it_had(rule_store, opa):
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.base_url)
    with pytest.raises(WriteRefused):
        write_and_publish(
            rule_store,
            write(rule("R9", data_items=[{"list_of_entities": ["SSN"]}]), rule("R10", source_text=""), version="v2"),
            scope_kind=ORGANISATION,
            opa=opa.base_url,
        )
    assert opa.decide(flow()).triggered_rules == ["org/R1"]
    assert opa.decide(flow(entity="SSN")).triggered_rules == [FALLBACK_RULE_ID]


@pytest.mark.opa
def test_the_stored_rules_are_published_again(rule_store, opa):
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.base_url)
    assert opa.delete_policy().status_code == 200  # OPA restarted with no policy
    publish_stored(rule_store, opa.base_url)
    assert opa.decide(flow()).triggered_rules == ["org/R1"]


@pytest.mark.opa
def test_publish_takes_a_client_or_a_base_url(opa):
    from sentry.data_rules.written import compose_policy

    rego = compose_policy(None, []).rego
    publish(rego, opa.client)
    publish(rego, opa.base_url + "/")
    assert opa.decide(flow(types=("slack",))).triggered_rules == ["DG-001"]


@pytest.mark.opa
def test_a_replicas_sentences_are_the_policy_opa_serves(rule_store, opa):
    """Review round 7, finding 4: replica A holds the policy it published; replica B's write
    renumbers the rules (its R1 is another sentence) and OPA serves B's. A decided with its
    own stale sentence for org/R1; it now reads the sentence from OPA's answer."""
    from sentry.data_rules import destinations
    from sentry.decide import BLOCK, decide
    from tests.decide._probes import Findings

    held_by_a = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.client)
    theirs = "SSNs must never be posted to GitHub."
    ssn = [{"list_of_entities": ["SSN"]}]
    write_and_publish(
        rule_store,
        write(rule("R1", text=theirs, data_items=ssn), version="v2"),
        scope_kind=ORGANISATION,
        opa=opa.client,
    )
    text = "The SSN is 123-45-6789."
    at = text.index("123")
    with pytest.warns(DeprecationWarning):  # the stale policy is passed, and not read
        decision = decide(
            text,
            host="api.github.com",
            agent="support-bot",
            people=[],
            policy=held_by_a,
            catalogue=destinations.default_catalogue(),
            detector=Findings([(at, at + len("123-45-6789"), "SSN")]),
            opa=opa.client,
        )
    assert decision.outcome == BLOCK and decision.triggered_rules == ("org/R1",)
    assert decision.sentences == (theirs,)
    assert held_by_a.sentences(["org/R1"]) == ["Email addresses must never be posted to GitHub."]


@pytest.mark.opa
def test_every_decision_states_the_version_an_agents_write_changes(rule_store, opa):
    """Review round 7, finding 7: OpaDecision.policy_version was always None (the policy never
    emitted one). Every decision, the fallback included, states the composed version, and an
    agent's write changes it."""
    org = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.client)
    assert org.policy["version"] == "Security policy@v1"
    assert opa.decide(flow()).policy_version == "Security policy@v1"
    assert opa.decide(flow(entity="SSN")).triggered_rules == [FALLBACK_RULE_ID]
    assert opa.decide(flow(entity="SSN")).policy_version == "Security policy@v1"
    versions = set()
    for version in ("v1", "v2"):
        composed = write_and_publish(
            rule_store,
            write(rule(), scope=agent_scope("qa-signoff"), version=version),
            scope_kind=AGENT,
            agent_name="qa-signoff",
            opa=opa.client,
        )
        stated = composed.policy["version"]
        assert stated.startswith("Security policy@v1+agents:")
        for asked in (flow(), flow(entity="SSN"), flow(agent="qa-signoff")):
            assert opa.decide(asked).policy_version == stated
        versions.add(stated)
    assert len(versions) == 2, "each agent's write, its own version"


# --- a commit that fails after OPA took the policy (review round 5) -----------------------


_FAIL_AT_COMMIT = """
CREATE FUNCTION fail_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'commit refused'; END $$;
CREATE CONSTRAINT TRIGGER fail_at_commit AFTER INSERT OR UPDATE ON written_rules
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_at_commit();
"""


def _fail_commits(pool) -> None:
    """Every later commit that wrote written_rules fails at COMMIT, after the upsert and
    after before_commit ran: a deferred constraint trigger that raises."""
    with pool.connection() as conn, conn.transaction():
        conn.execute(_FAIL_AT_COMMIT)


@pytest.mark.postgres
def test_a_commit_that_fails_after_the_put_puts_the_stored_policy_back(postgres_pool, caplog):
    import psycopg

    from sentry.store.postgres import PostgresRuleStore

    store = PostgresRuleStore(postgres_pool)
    write_and_publish(store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    _fail_commits(postgres_pool)
    seen: list[httpx.Request] = []
    with caplog.at_level("WARNING", logger="sentry.store.postgres.rules"):
        with pytest.raises(psycopg.Error, match="commit refused"):
            write_and_publish(store, write(rule("R2"), version="v2"), scope_kind=ORGANISATION, opa=_mock_opa(200, seen))
    puts = [r.content.decode() for r in seen]
    assert len(puts) == 2 and "org/R2" in puts[0]
    assert puts[1] == store.composed().rego  # the policy stored before, published again
    assert store.stored(ORGANISATION).policy["version"] == "v1"
    assert any("commit" in r.getMessage() for r in caplog.records if r.name == "sentry.store.postgres.rules")


@pytest.mark.postgres
def test_a_failed_put_back_is_logged_and_the_commit_failure_raised(postgres_pool, caplog):
    import psycopg

    from sentry.store.postgres import PostgresRuleStore

    store = PostgresRuleStore(postgres_pool)
    write_and_publish(store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    _fail_commits(postgres_pool)
    calls: list[str] = []

    def before_commit(composed):
        calls.append(composed.rego)
        if len(calls) > 1:
            raise PublishFailed("OPA could not be reached")

    with caplog.at_level("WARNING", logger="sentry.store.postgres.rules"):
        with pytest.raises(psycopg.Error, match="commit refused"):
            store.replace(write(rule("R2"), version="v2"), scope_kind=ORGANISATION, before_commit=before_commit)
    assert len(calls) == 2
    assert any("PublishFailed" in r.getMessage() for r in caplog.records if r.name == "sentry.store.postgres.rules")


_FAIL_V2_AT_COMMIT = """
CREATE FUNCTION fail_v2_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.policy_version = 'v2' THEN RAISE EXCEPTION 'commit refused'; END IF; RETURN NULL; END $$;
CREATE CONSTRAINT TRIGGER fail_v2_at_commit AFTER INSERT OR UPDATE ON written_rules
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_v2_at_commit();
"""


@pytest.mark.postgres
def test_a_put_back_never_overwrites_a_writer_that_committed_in_between(postgres_pool):
    """Review round 6, finding 3: the put-back published the snapshot read before the
    failed COMMIT, after the lock was let go. Writer A's v2 is published and its COMMIT
    fails; before A puts back, writer B commits v3 and publishes it. A's put-back must
    publish what is stored then (v3), not v1 over B's."""
    import logging

    import psycopg

    from sentry.store.postgres import PostgresRuleStore

    store = PostgresRuleStore(postgres_pool)
    write_and_publish(store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    with postgres_pool.connection() as conn, conn.transaction():
        conn.execute(_FAIL_V2_AT_COMMIT)
    published: list[str] = []

    def put(composed):
        published.append(composed.rego)

    class WriterB(logging.Handler):
        """Writer B, run when A's commit has failed and before A puts back."""

        def emit(self, record):
            if "commit failed" in record.getMessage():
                store.replace(write(rule("R3"), version="v3"), scope_kind=ORGANISATION, before_commit=put)

    logger = logging.getLogger("sentry.store.postgres.rules")
    handler = WriterB()
    logger.addHandler(handler)
    try:
        with pytest.raises(psycopg.Error, match="commit refused"):
            store.replace(write(rule("R2"), version="v2"), scope_kind=ORGANISATION, before_commit=put)
    finally:
        logger.removeHandler(handler)
    assert store.stored(ORGANISATION).policy["version"] == "v3"
    assert len(published) == 3 and "org/R2" in published[0] and "org/R3" in published[1]
    assert published[-1] == store.composed().rego  # A's put-back is B's policy, not v1


@pytest.mark.postgres
@pytest.mark.opa
def test_after_a_failed_commit_opa_serves_the_stored_policy(postgres_pool, opa):
    from sentry.store.postgres import PostgresRuleStore

    store = PostgresRuleStore(postgres_pool)
    write_and_publish(store, write(rule()), scope_kind=ORGANISATION, opa=opa.base_url)
    _fail_commits(postgres_pool)
    with pytest.raises(Exception, match="commit refused"):
        write_and_publish(
            store,
            write(rule("R2", data_items=[{"list_of_entities": ["SSN"]}]), version="v2"),
            scope_kind=ORGANISATION,
            opa=opa.base_url,
        )
    assert opa.decide(flow()).triggered_rules == ["org/R1"]
    assert opa.decide(flow(entity="SSN")).triggered_rules == [FALLBACK_RULE_ID]


def test_the_memory_store_keeps_what_it_publishes_with_no_copy_that_could_fail(monkeypatch):
    """The memory store's keep is an assignment: nothing that can fail happens after
    before_commit, so OPA never takes a policy the store did not keep. Since round 11
    (finding 7) the keep copies nothing at all: the write check's Write is the store's own,
    so a deepcopy that fails (here, every one) cannot stop a write OPA took."""
    from sentry.store import MemoryRuleStore, memory

    store = MemoryRuleStore()
    write_and_publish(store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    seen: list[httpx.Request] = []

    def deepcopy(value, *args, **kwargs):
        raise MemoryError("no room")

    # The store module's own copies only (compose's, in written, are not the keep's).
    monkeypatch.setattr(memory, "copy", types.SimpleNamespace(deepcopy=deepcopy))
    published = write_and_publish(
        store, write(rule("R2"), version="v2"), scope_kind=ORGANISATION, opa=_mock_opa(200, seen)
    )
    assert len(seen) == 1
    assert store.composed().rego == published.rego
    monkeypatch.undo()
    assert store.stored(ORGANISATION).policy["version"] == "v2"


def test_a_publish_failure_never_quotes_opas_answer_its_detail_does(rule_store):
    """Review round 8, finding 4: PublishFailed carried str(OpaError), OPA's body in it."""
    with pytest.raises(PublishFailed) as failed:
        write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(400, []))
    assert "rego_parse_error" not in str(failed.value)
    assert "rego_parse_error" in failed.value.detail


class _ServingOpa:
    """A mock OPA serving *serving* (``None``: no policy, 404) to a GET, applying each PUT;
    *status* answers every GET instead when it is given."""

    def __init__(self, serving: str | None, status: int | None = None) -> None:
        self.serving, self.status, self.seen = serving, status, []

    def client(self) -> OpaClient:
        def handler(request: httpx.Request) -> httpx.Response:
            self.seen.append(request.method)
            if request.method == "PUT":
                self.serving = request.content.decode()
                return httpx.Response(200)
            if self.status is not None:
                return httpx.Response(self.status, text="busy")
            if self.serving is None:
                return httpx.Response(404, json={"code": "resource_not_found"})
            return httpx.Response(200, json={"result": {"id": "data_governance", "raw": self.serving}})

        http = httpx.Client(base_url="http://opa.test", transport=httpx.MockTransport(handler))
        return OpaClient(http_client=http, decision_path="/unused", max_retries=0)


def test_republish_if_stale_publishes_when_opa_has_no_policy(rule_store):
    composed = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    opa = _ServingOpa(None)
    assert republish_if_stale(rule_store, opa.client()) is True
    assert opa.seen == ["GET", "PUT"] and opa.serving == composed.rego


def test_republish_if_stale_leaves_opa_serving_the_stored_policy(rule_store):
    composed = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    opa = _ServingOpa(composed.rego + "\n")
    assert republish_if_stale(rule_store, opa.client()) is False
    assert opa.seen == ["GET"]


def test_republish_if_stale_puts_the_stored_policy_over_another_one(rule_store):
    """dg#419 re-review: a write reported as failed whose put back failed too leaves OPA
    serving a policy that is not stored, and OPA answers 200. That is stale too."""
    composed = write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    opa = _ServingOpa("package data_governance\n# the failed write's policy\n")
    assert republish_if_stale(rule_store, opa.client()) is True
    assert opa.seen == ["GET", "PUT"] and opa.serving == composed.rego
    assert republish_if_stale(rule_store, opa.client()) is False


def test_republish_if_stale_raises_when_opa_cannot_say_what_it_serves(rule_store):
    opa = _ServingOpa(None, status=503)
    with pytest.raises(PublishFailed, match="503"):
        republish_if_stale(rule_store, opa.client())
    assert opa.seen == ["GET"]


@pytest.mark.opa
def test_republish_if_stale_restores_the_stored_policy_in_opa(rule_store, opa):
    write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa=opa.base_url)
    from sentry.data_rules.written import compose_policy

    assert opa.put_policy(compose_policy(None, []).rego).status_code == 200  # another policy, 200
    assert opa.decide(flow()).triggered_rules != ["org/R1"]
    assert republish_if_stale(rule_store, opa.base_url) is True
    assert opa.decide(flow()).triggered_rules == ["org/R1"]
    assert republish_if_stale(rule_store, opa.base_url) is False
    assert opa.delete_policy().status_code == 200
    assert republish_if_stale(rule_store, opa.base_url) is True
    assert opa.decide(flow()).triggered_rules == ["org/R1"]


class _Refused(Exception):
    pass


def test_may_replace_sees_the_scopes_stored_writer_and_can_refuse(rule_store):
    """dg's write ownership: checked under the store's write lock, on the store's connection."""
    seen: list = []

    def owned_by(writer):
        def check(stored_writer):
            seen.append(stored_writer)
            if stored_writer not in (None, writer):
                raise _Refused(stored_writer)

        return check

    write_and_publish(
        rule_store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []), may_replace=owned_by("sentry")
    )
    other = {**write(rule("R2"), version="v2"), "writer": "other"}
    puts: list[httpx.Request] = []
    with pytest.raises(_Refused):
        write_and_publish(
            rule_store, other, scope_kind=ORGANISATION, opa=_mock_opa(200, puts), may_replace=owned_by("other")
        )
    assert puts == [], "refused before anything was published"
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"
    assert seen == [None, "sentry"]


@pytest.mark.postgres
def test_a_write_and_its_ownership_check_take_one_connection(postgres_database):
    """dg#419 re-review: with a pool of one connection, a write whose ownership is checked in
    may_replace completes (the check runs on the store's own connection)."""
    from sentry.store.postgres import PostgresRuleStore, create_pool, migrate

    migrate(postgres_database)
    pool = create_pool(postgres_database, max_size=1, timeout=2)
    try:
        store = PostgresRuleStore(pool)
        write_and_publish(
            store, write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []), may_replace=lambda w: None
        )
        with pool.connection() as conn, conn.transaction():
            composed = store.composed(conn)  # read on the caller's connection: no second one
        assert [r["rule_id"] for r in composed.policy["rules"]] == ["org/R1"]
    finally:
        pool.close()


def test_a_store_written_before_may_replace_takes_a_write_without_it():
    """A consumer's RuleStore (or its test double, as DAM's) whose replace() takes no may_replace keeps
    working: write_and_publish passes it only when given."""
    from sentry.store.memory import MemoryRuleStore

    class _Before(MemoryRuleStore):
        def replace(self, body, *, scope_kind, agent_name="", before_commit=None):  # no may_replace
            return super().replace(body, scope_kind=scope_kind, agent_name=agent_name, before_commit=before_commit)

    composed = write_and_publish(_Before(), write(rule()), scope_kind=ORGANISATION, opa=_mock_opa(200, []))
    assert composed.stored(ORGANISATION) is not None
