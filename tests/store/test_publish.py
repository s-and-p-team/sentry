"""Store, then publish (dg's ``written.write`` and ``publish_stored``): a write reaches
OPA in the step it is kept, or is not kept.

The offline half answers for OPA with ``httpx.MockTransport``; the ``opa`` half
(dg's ``test_written_rules_api.py`` decisions) publishes to a real OPA and asks it.
"""

from __future__ import annotations

import httpx
import pytest

from sentry.data_rules.opa import OpaClient
from sentry.data_rules.rego import FALLBACK_RULE_ID
from sentry.data_rules.written import ORGANISATION, WriteRefused
from sentry.store import PublishFailed, publish, publish_stored, write_and_publish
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
    with pytest.raises(PublishFailed, match="refused the policy \\(400\\)"):
        write_and_publish(rule_store, write(rule("R2"), version="v2"), scope_kind=ORGANISATION, opa=_mock_opa(400, []))
    assert rule_store.stored(ORGANISATION).policy["version"] == "v1"


def test_a_write_opa_cannot_be_reached_for_changes_nothing(rule_store):
    with pytest.raises(PublishFailed, match="could not be reached"):
        write_and_publish(rule_store, write(rule()), scope_kind=ORGANISATION, opa="http://127.0.0.1:9")
    assert rule_store.stored(ORGANISATION) is None


def test_a_refused_write_is_not_published(rule_store):
    seen: list[httpx.Request] = []
    with pytest.raises(WriteRefused):
        write_and_publish(rule_store, write(rule(source_text="")), scope_kind=ORGANISATION, opa=_mock_opa(200, seen))
    assert seen == []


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
