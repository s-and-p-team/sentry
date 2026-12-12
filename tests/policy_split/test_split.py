"""Unit tests for the Company Policy Splitter (``sentry.policy_split``).

No live LLM in the unit lane: the split's seam (``split._split_call``) is patched, as a fake LLM,
to observe the messages it is handed and to answer with chosen rules (``Draft``) and, for a quote's
retry, chosen quotes (``Quote``). ``test_split_the_story_policy`` calls the real LLM (``LLM_*``), is tagged
``llm`` and skips cleanly without it. The data rules' own tests are in ``test_data_rules.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sentry import policy_split
from sentry.llm import LLMSettings
from sentry.policy_split import (
    DataRule,
    RoleRule,
    Split,
    checked,
    classified,
    quoted,
    refused,
    split,
    unclear,
)
from sentry.policy_split.models import Draft, Quote, Unclear
from sentry.policy_split.prompts import INSTRUCTIONS, REQUOTE_INSTRUCTIONS, build_split_messages
from tests.policy_split.vocabulary import DG_001, VOCABULARY

_SEAM = "sentry.policy_split.split._split_call"

# A GitHub MCP server's operations, as a platform would name them: issue_write decided per operation.
OPS = {
    "GitHub.issue_read": "Get information about a specific issue in a GitHub repository.",
    **{
        f"GitHub.issue_write.{op}": f"{op} through issue_write"
        for op in ("close", "reopen", "assign", "label", "edit", "create")
    },
    "GitHub.add_issue_comment": "Add a comment to a specific issue in a GitHub repository.",
    "GitHub.search_issues": "Search for issues in GitHub repositories.",
    "GitHub.delete_repository": "Delete a GitHub repository.",
}
AGENTS = {
    "issue-workbench": "Helps the team work on issues in the s-and-p-team demo repositories. It reads and summarizes issues, posts comments, and hands an issue back and forth between the developer and the tester with its labels, ready for testing or needs a fix. It never closes issues.",  # noqa: E501
    "qa-signoff": "Final QA review. It reads an issue and its history, posts the sign-off comment, and closes the issue as completed, or as not planned. It never relabels issues and never changes what an issue says.",  # noqa: E501
}
ROLES = ["developer", "tester"]
# dg's catalogue as fetch_dg_catalogue gives it.
CATALOGUE = {"DG-001": DG_001}
FACTS = (OPS, AGENTS, ROLES, CATALOGUE, VOCABULARY)
STORY = (
    "Developers and testers may read issues, comment on them and label them. Only testers close an issue, "
    "and the QA sign-off agent is used by testers only. Personal data and restricted data must not be sent "
    "to an untrusted external destination."
)


def test_a_rule_naming_what_does_not_exist_is_not_enforced_in_part():
    written = {"source_text": "PII stays inside.", "data_items": [{"regulatory_tags": ["PII"]}]}
    found = Split(
        role_rules=[
            RoleRule(
                text="Only testers close an issue.",
                kind="restrict",
                operations=["GitHub.issue_write.close"],
                roles=["tester"],
            ),
            RoleRule(
                text="Only admins delete.", kind="restrict", operations=["GitHub.delete_repository"], roles=["admin"]
            ),
            RoleRule(text="Bots never merge.", kind="restrict", operations=["GitHub.merge"], roles=["tester"]),
            RoleRule(text="QA is for testers.", kind="restrict", agents=["qa-bot"], roles=["tester"]),
            RoleRule(text="Anyone comments.", kind="restrict", operations=["GitHub.add_issue_comment"], roles=[]),
        ],
        data_rules=[written],
        unmatched=["Be kind."],
    )
    out = checked(found, OPS, AGENTS, ROLES)
    assert [r.text for r in out.role_rules] == ["Only testers close an issue."]
    assert out.data_rules == [written], "data rules were checked by the split"
    assert out.unmatched == [
        "Be kind.",
        "Only admins delete.",
        "Bots never merge.",
        "QA is for testers.",
        "Anyone comments.",
    ]


def test_an_empty_policy_is_no_rules_without_an_llm_call():
    with patch(_SEAM) as seam:
        assert split("  ", *FACTS) == Split()
    seam.assert_not_called()


def test_split_hands_the_seam_the_policy_and_its_facts():
    answer = Draft(unclear=[Unclear(text=STORY, reason="r")])
    with patch(_SEAM, return_value=answer) as seam:
        assert split(STORY, *FACTS) == Split(unclear=[Unclear(text=STORY, reason="r")])
    (messages,) = seam.call_args.args
    assert messages == build_split_messages(STORY, *FACTS, policy_split.ORGANISATION)


def test_the_prompt_lists_the_facts_the_catalogue_by_id_and_dgs_vocabulary():
    system, human = build_split_messages(STORY, *FACTS, policy_split.agent_scope("qa-signoff"))
    assert system.content == INSTRUCTIONS
    facts_text, policy = human.content.removeprefix("Facts:\n").split("\n\nPolicy:\n")
    assert policy == STORY
    facts = json.loads(facts_text)
    assert facts["operations"] == OPS and facts["agents"] == AGENTS and facts["roles"] == ROLES
    assert facts["policy_scope"] == {"kind": "agent", "processing_agents": ["qa-signoff"]}
    assert facts["data_governance_catalogue"] == [{"id": "DG-001", **DG_001}]
    # The vocabulary is the one given, as data: its values, not a list kept in the prompt.
    assert facts["dg_vocabulary"] == {
        **VOCABULARY.for_prompt(),
        "outcomes": ["block", "mask", "redact", "require_approval", "escalate"],
    }


def test_the_component_exports_its_models_and_calls():
    assert set(policy_split.__all__) == {
        "GRANT_NAMES_NOTHING",
        "KIND_UNCLEAR",
        "NOT_A_DG_RULE",
        "NOT_SPLIT",
        "NOT_VERBATIM",
        "ORGANISATION",
        "OUTCOMES",
        "DataRule",
        "DgCatalogueUnavailable",
        "DgVocabulary",
        "DgVocabularyUnavailable",
        "RoleRule",
        "Split",
        "Unclear",
        "agent_scope",
        "blanket",
        "catalogue_of",
        "checked",
        "classified",
        "errors_of",
        "fetch_dg_catalogue",
        "fetch_dg_vocabulary",
        "quoted",
        "refused",
        "shipped_catalogue",
        "shipped_vocabulary",
        "split",
        "template",
        "unclear",
        "vocabulary_of",
        "written",
    }


COMPOUND = "Only testers close an issue, and the QA sign-off agent is used by testers only."
CLOSE = RoleRule(
    text="Only testers close an issue", kind="restrict", operations=["GitHub.issue_write.close"], roles=["tester"]
)
QA = RoleRule(
    text="the QA sign-off agent is used by testers only.", kind="restrict", agents=["qa-signoff"], roles=["tester"]
)


def fake_llm(*rules: RoleRule | DataRule, unclear: list[Unclear] | None = None, quotes: list[str] = ()):
    """The split's LLM seam answering the split with these rules and each quote's retry, in turn,
    with these quotes."""
    answer = Draft(
        role_rules=[r for r in rules if isinstance(r, RoleRule)],
        data_rules=[r for r in rules if isinstance(r, DataRule)],
        unclear=unclear or [],
    )
    retries = iter(quotes)

    def call(messages, schema=Draft, *, settings=None):
        return answer if schema is Draft else Quote(text=next(retries))

    return patch(_SEAM, side_effect=call)


def retries(seam) -> list:
    """The messages of each quote's retry the seam was handed."""
    return [c.args[0] for c in seam.call_args_list if c.args[1:] == (Quote,)]


def test_two_rules_from_one_compound_sentence_keep_their_own_clauses():
    with fake_llm(CLOSE, QA):
        found = split(STORY, *FACTS)
    assert [r.text for r in found.role_rules] == [
        "Only testers close an issue",
        "the QA sign-off agent is used by testers only.",
    ]


def test_a_verbatim_clause_is_kept_with_no_retry():
    data = DataRule(
        text="Personal data and restricted data must not be sent to an untrusted external destination.",
        regulatory_tags=["PII"],
        destination_categories=["external"],
        destination_trust_level="UNTRUSTED_EXTERNAL",
        outcome="block",
    )
    with fake_llm(CLOSE, data) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [CLOSE] and [r["source_text"] for r in found.data_rules] == [data.text]
    assert seam.call_count == 1 and retries(seam) == []


def test_a_clause_differing_only_in_whitespace_is_quoted_as_the_policy_writes_it_with_no_retry():
    policy = "Only testers close\nan issue, and the QA sign-off agent is used by testers only."
    with fake_llm() as seam:
        (rule,) = quoted(Split(role_rules=[CLOSE]), policy).role_rules
    assert rule.text == "Only testers close\nan issue"
    seam.assert_not_called()


def test_a_clause_not_verbatim_is_asked_for_again_and_the_retry_kept_its_pieces_inside_one_statement_add_up():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    with fake_llm(paraphrase, QA, quotes=["Only testers close an issue"]) as seam:
        found = split(COMPOUND, *FACTS)
    assert found.role_rules == [CLOSE, QA] and found.unmatched == [] and found.unclear == []
    # One retry, for that rule alone, handed the policy and the text that was not verbatim.
    (retry,) = retries(seam)
    system, human = retry
    assert system.content == REQUOTE_INSTRUCTIONS
    assert COMPOUND in human.content and "Issues may be closed only by testers" in human.content
    assert "GitHub.issue_write.close" in human.content and "qa-signoff" not in human.content


def test_a_retry_that_is_still_not_verbatim_refuses_the_rule_and_reports_it():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    data = DataRule(
        text="No PII leaves.", regulatory_tags=["PII"], destination_categories=["external"], outcome="block"
    )
    with fake_llm(paraphrase, QA, data, quotes=["Testers alone close issues", "PII never leaves"]) as seam:
        found = split(COMPOUND, *FACTS)
    assert found.role_rules == [QA] and found.data_rules == []
    assert found.unmatched == ["not quoted verbatim: Issues may be closed only by testers"]
    assert [(u.text, u.reason.split(":")[0]) for u in found.unclear] == [
        ("No PII leaves.", "not quoted verbatim"),
        (COMPOUND, "not split"),  # its first clause is in no rule: the refused quote is not verbatim
    ]
    assert refused("x") == "not quoted verbatim: x"
    # Once more per rule, never a second retry.
    assert len(retries(seam)) == 2


def test_an_empty_retry_refuses_the_rule():
    invented = RoleRule(text="Admins merge.", kind="grant", operations=["GitHub.delete_repository"], roles=["tester"])
    with fake_llm(CLOSE, invented, quotes=[""]):
        found = split(STORY, *FACTS)
    assert found.role_rules == [CLOSE] and found.unmatched == ["not quoted verbatim: Admins merge."]


def test_no_sentence_is_ever_guessed():
    source = "".join(p.read_text() for p in Path(policy_split.__file__).parent.glob("*.py"))
    for gone in ("_sentence_of", "_sentences", "_stem", "_words", "whole_sentence"):
        assert gone not in source
    assert "whole_sentence" not in json.dumps(Split.model_json_schema())


LABEL = RoleRule(
    text="Developers and testers may read issues, comment on them and label them",
    kind="grant",
    operations=["GitHub.issue_read", "GitHub.add_issue_comment", "GitHub.issue_write.label"],
    roles=["developer", "tester"],
)


def test_each_role_rule_keeps_the_kind_the_model_classified():
    with fake_llm(LABEL, CLOSE, QA):
        found = split(STORY, *FACTS)
    assert [(r.text, r.kind) for r in found.role_rules] == [
        ("Developers and testers may read issues, comment on them and label them", "grant"),
        ("Only testers close an issue", "restrict"),
        ("the QA sign-off agent is used by testers only.", "restrict"),
    ]
    assert found.unmatched == []


def test_a_rule_whose_kind_is_unclear_is_refused_and_reported_never_guessed():
    vague = RoleRule(
        text="Only testers close an issue", kind="unclear", operations=["GitHub.issue_write.close"], roles=["tester"]
    )
    kindless = RoleRule(text="the QA sign-off agent is used by testers only.", agents=["qa-signoff"], roles=["tester"])
    with fake_llm(LABEL, vague, kindless) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [LABEL]
    assert found.unmatched == [
        "kind unclear: Only testers close an issue",
        "kind unclear: the QA sign-off agent is used by testers only.",
    ]
    assert seam.call_count == 1, "no retry for a kind: it is refused"
    assert unclear("x") == "kind unclear: x"


def test_a_kind_the_model_answers_with_another_word_is_unclear():
    assert RoleRule.model_validate({"text": "t", "kind": "deny", "roles": ["tester"]}).kind == "unclear"
    assert RoleRule.model_validate({"text": "t", "kind": None, "roles": ["tester"]}).kind == "unclear"
    assert RoleRule.model_validate({"text": "t", "roles": ["tester"]}).kind == "unclear"
    assert RoleRule.model_validate({"text": "t", "kind": "grant", "roles": ["tester"]}).kind == "grant"
    assert RoleRule.model_validate({"text": "t", "kind": "grants", "roles": ["tester"]}).kind == "unclear"


def test_a_kind_is_read_in_any_case():
    assert RoleRule.model_validate({"text": "t", "kind": "Grant", "roles": ["tester"]}).kind == "grant"
    assert RoleRule.model_validate({"text": "t", "kind": " RESTRICT ", "roles": ["tester"]}).kind == "restrict"
    assert RoleRule.model_validate({"text": "t", "kind": "Unclear", "roles": ["tester"]}).kind == "unclear"
    schema = Split.model_json_schema()["$defs"]["RoleRule"]["properties"]["kind"]
    assert schema["enum"] == ["grant", "restrict", "unclear"] and "Never guess" in schema["description"]


def test_a_rule_of_unclear_kind_is_refused_before_its_quote_with_no_retry():
    paraphrase = RoleRule(text="Testers alone close issues", operations=["GitHub.issue_write.close"], roles=["tester"])
    with fake_llm(paraphrase, quotes=["Only testers close an issue"]) as seam:
        found = split(STORY, *FACTS)
    assert found.role_rules == [] and found.unmatched == ["kind unclear: Testers alone close issues"]
    assert retries(seam) == [], "a rule refused for its kind is never asked for its quote"
    # Its sentence is still placed nowhere, so it is reported, never lost.
    assert any(u.text.startswith("Only testers close an issue") for u in found.unclear)


def test_checked_refuses_a_rule_with_no_kind_too():
    out = checked(Split(role_rules=[CLOSE.model_copy(update={"kind": "unclear"}), LABEL]), OPS, AGENTS, ROLES)
    assert out.role_rules == [LABEL] and out.unmatched == ["kind unclear: Only testers close an issue"]
    assert classified(Split(role_rules=[LABEL])).role_rules == [LABEL]


def test_a_grant_that_names_no_operation_and_no_agent_is_refused_never_a_blanket_grant():
    """Review of the aiac and dg PRs, B2: empty operations and agents mean "every", so a grant
    with both empty granted every operation through every agent. A model that cannot match
    "Developers may read issues." to an operation may answer ``operations=[]``."""
    text = "Developers may read issues. Only testers use anything."
    vague = RoleRule(text="Developers may read issues.", kind="grant", roles=["developer"])
    everything = RoleRule(text="Only testers use anything.", kind="restrict", roles=["tester"])
    with patch(_SEAM, return_value=Draft(role_rules=[vague, everything])):
        found = split(text, *FACTS)
    assert found.role_rules == [everything], "a restrict with both empty refuses more: it fails closed"
    assert found.unmatched == ["grant names no operation or agent: Developers may read issues."]
    assert policy_split.blanket("x") == "grant names no operation or agent: x"
    assert checked(found, OPS, AGENTS, ROLES) == found


@pytest.mark.parametrize(
    ("operations", "agents"),
    [
        (list(OPS), []),
        ([], list(AGENTS)),
        (list(OPS), list(AGENTS)),
    ],
)
def test_a_grant_listing_every_operation_and_every_agent_is_the_same_blanket_grant(operations, agents):
    """Review round 1: a grant listing each operation and each agent given (or empty and each)
    grants as much as one with both empty, and is refused the same way."""
    every = RoleRule(text="Developers may do anything.", kind="grant", operations=operations, agents=agents,
                     roles=["developer"])  # fmt: skip
    out = checked(Split(role_rules=[every, LABEL]), OPS, AGENTS, ROLES)
    assert out.role_rules == [LABEL]
    assert out.unmatched == ["grant names no operation or agent: Developers may do anything."]


@pytest.mark.parametrize(
    ("operations", "agents", "given_ops", "given_agents", "kept"),
    [
        # one operation given, named: an ordinary grant, through every agent
        (["GitHub.issue_read"], [], {"GitHub.issue_read": "read"}, AGENTS, True),
        # an agent's own policy (one agent), named, with its two operations listed: every operation,
        # but through the agent it names, which is an ordinary grant
        (["GitHub.issue_read", "GitHub.add_issue_comment"], ["qa-signoff"],
         {"GitHub.issue_read": "read", "GitHub.add_issue_comment": "comment"}, {"qa-signoff": "qa"}, True),
        # two operations given, each listed, through every agent (empty): blanket
        (["GitHub.issue_read", "GitHub.add_issue_comment"], [],
         {"GitHub.issue_read": "read", "GitHub.add_issue_comment": "comment"}, {"qa-signoff": "qa"}, False),
        # the only agent named, no operations: every operation, but the agent is named
        ([], ["qa-signoff"], OPS, {"qa-signoff": "qa"}, True),
        # the only operation and the only agent named
        (["GitHub.issue_read"], ["qa-signoff"], {"GitHub.issue_read": "read"}, {"qa-signoff": "qa"}, True),
        # two or more agents given, each listed, and no operations: blanket
        ([], list(AGENTS), OPS, AGENTS, False),
        # empty always means every, whatever was given
        ([], [], {"GitHub.issue_read": "read"}, {"qa-signoff": "qa"}, False),
    ],
)  # fmt: skip
def test_listing_every_one_given_means_every_only_for_two_or_more(operations, agents, given_ops, given_agents, kept):
    """Review round 2, the user's decision: naming the only operation, or the only agent given, is
    naming it; "every" by listing counts only when two or more are given."""
    grant = RoleRule(text="Testers may use it.", kind="grant", operations=operations, agents=agents, roles=["tester"])
    out = checked(Split(role_rules=[grant]), given_ops, given_agents, ROLES)
    assert (out.role_rules == [grant]) is kept
    assert out.unmatched == ([] if kept else ["grant names no operation or agent: Testers may use it."])


def test_a_grant_naming_some_agents_and_no_operations_is_kept():
    some = RoleRule(text="Testers may use the QA agent.", kind="grant", agents=["qa-signoff"], roles=["tester"])
    assert checked(Split(role_rules=[some]), OPS, AGENTS, ROLES).role_rules == [some]


def test_a_grant_that_names_its_operations_or_its_agents_is_kept():
    by_agent = RoleRule(text="Testers may use the QA agent.", kind="grant", agents=["qa-signoff"], roles=["tester"])
    out = checked(Split(role_rules=[LABEL, by_agent]), OPS, AGENTS, ROLES)
    assert out.role_rules == [LABEL, by_agent] and out.unmatched == []


def test_the_prompt_says_a_grant_names_what_it_allows():
    assert "A grant always names what it allows: its operations, its agents, or both." in INSTRUCTIONS
    assert 'An empty list means "every" only for a restrict.' in INSTRUCTIONS
    for field in ("operations", "agents"):
        assert "for a restrict only" in RoleRule.model_fields[field].description


def test_the_prompt_asks_for_the_kind_from_may_and_only():
    assert "kind grant" in INSTRUCTIONS and "kind restrict" in INSTRUCTIONS
    assert '"may"' in INSTRUCTIONS and '"only"' in INSTRUCTIONS and "give unclear" in INSTRUCTIONS
    assert "one agent's" in INSTRUCTIONS


@pytest.mark.llm
def test_split_the_story_policy():
    found = checked(split(STORY, *FACTS), OPS, AGENTS, ROLES)
    assert found.unmatched == [] and found.unclear == []
    close = [r for r in found.role_rules if "GitHub.issue_write.close" in r.operations]
    assert close and close[0].roles == ["tester"]
    qa = [r for r in found.role_rules if r.agents == ["qa-signoff"] and r.roles == ["tester"]]
    assert qa
    # One compound sentence, two rules: each quotes its own clause of it.
    assert close[0].text in COMPOUND and qa[0].text in COMPOUND and close[0].text != qa[0].text
    assert all(r.text in STORY for r in found.role_rules)
    assert all(r["source_text"] in STORY for r in found.data_rules)
    base = [r for r in found.role_rules if "GitHub.add_issue_comment" in r.operations]
    assert base and sorted(base[0].roles) == ROLES and "GitHub.issue_write.label" in base[0].operations
    # "Only testers close an issue" restricts; "Developers and testers may ... label them" grants.
    assert close[0].kind == "restrict" and qa[0].kind == "restrict"
    assert base[0].kind == "grant"
    assert sorted(json.dumps(r["data_items"]) for r in found.data_rules) == [
        '[{"classification_level": "RESTRICTED"}]',
        '[{"regulatory_tags": ["PII"]}]',
    ]


# --- the defaults: sentry's vocabulary and catalogue, in-process; the LLM settings passed in ------


def test_with_no_catalogue_or_vocabulary_the_split_uses_sentrys_with_no_http_call():
    from sentry.policy_split import shipped_catalogue, shipped_vocabulary

    answer = Draft(unclear=[Unclear(text=STORY, reason="r")])
    no_http = AssertionError("the split must not call dg over HTTP")
    with (
        patch(_SEAM, return_value=answer) as seam,
        patch("httpx.get", side_effect=no_http),
        patch("httpx.Client", side_effect=no_http),
    ):
        split(STORY, OPS, AGENTS, ROLES)
    (messages,) = seam.call_args.args
    assert messages == build_split_messages(
        STORY, OPS, AGENTS, ROLES, shipped_catalogue(), shipped_vocabulary(), policy_split.ORGANISATION
    )
    facts = json.loads(messages[1].content.removeprefix("Facts:\n").split("\n\nPolicy:\n")[0])
    assert [r["id"] for r in facts["data_governance_catalogue"]] == ["DG-001", "DG-002", "DG-004"]


SETTINGS = LLMSettings(
    base_url="http://llm.invalid/v1",
    model="m",
    api_key="k",
    request_timeout=5.0,
    max_retries=1,
    backoff_min=0.1,
    backoff_max=0.2,
)


def _llm_answering(*answers):
    """``build_llm`` and ``call_with_retry`` patched where the split calls them: the client is a
    mock, and each call answers the next of ``answers``."""
    replies = iter(answers)
    return (
        patch("sentry.llm.build_llm"),
        patch("sentry.llm.call_with_retry", side_effect=lambda *a, **k: next(replies)),
    )


def test_the_settings_given_reach_every_llm_call_and_the_environment_is_not_read():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    build, call = _llm_answering(Draft(role_rules=[paraphrase]), Quote(text="Only testers close an issue"))
    with build as built, call as called, patch("sentry.policy_split.split.load_llm_settings") as env:
        found = split(STORY, *FACTS, settings=SETTINGS)
    assert found.role_rules == [CLOSE]
    env.assert_not_called()
    assert [c.args for c in built.call_args_list] == [(SETTINGS,), (SETTINGS,)]
    assert [c.kwargs for c in called.call_args_list] == [{"settings": SETTINGS}, {"settings": SETTINGS}]


def test_with_no_settings_the_environment_is_read_once_for_every_call():
    paraphrase = CLOSE.model_copy(update={"text": "Issues may be closed only by testers"})
    build, call = _llm_answering(Draft(role_rules=[paraphrase]), Quote(text="Only testers close an issue"))
    with (
        build as built,
        call as called,
        patch("sentry.policy_split.split.load_llm_settings", return_value=SETTINGS) as env,
    ):
        split(STORY, *FACTS)
    env.assert_called_once_with()
    assert [c.args for c in built.call_args_list] == [(SETTINGS,), (SETTINGS,)]
    assert all(c.kwargs == {"settings": SETTINGS} for c in called.call_args_list)


def test_an_empty_policy_reads_no_settings():
    with patch("sentry.policy_split.split.load_llm_settings") as env:
        assert split(" ", OPS, AGENTS, ROLES) == Split()
    env.assert_not_called()


def test_split_runs_checked_so_a_rule_naming_what_does_not_exist_is_unmatched():
    """Review round 8, finding 7: split() never ran checked(), so role rules naming an unknown
    operation, agent or role were returned as valid, against the package's docstring."""
    text = "Only testers close an issue. Only admins delete. Bots never merge. QA is for testers."
    answer = Draft(
        role_rules=[
            RoleRule(
                text="Only testers close an issue.",
                kind="restrict",
                operations=["GitHub.issue_write.close"],
                roles=["tester"],
            ),
            RoleRule(
                text="Only admins delete.", kind="restrict", operations=["GitHub.delete_repository"], roles=["admin"]
            ),
            RoleRule(text="Bots never merge.", kind="restrict", operations=["GitHub.merge"], roles=["tester"]),
            RoleRule(text="QA is for testers.", kind="restrict", agents=["qa-bot"], roles=["tester"]),
        ]
    )
    with patch(_SEAM, return_value=answer):
        out = split(text, *FACTS)
    assert [r.text for r in out.role_rules] == ["Only testers close an issue."]
    assert out.unmatched == ["Only admins delete.", "Bots never merge.", "QA is for testers."]
    assert checked(out, OPS, AGENTS, ROLES) == out, "checked again changes nothing"


# --- review round 11, finding 4: the split's LLM errors are sanitised ---------------------

_LLM_URL = "http://llm.internal.example:8443/v1/chat/completions"
_LLM_BODY = "upstream said: key sk-live-SECRET for tenant acme"


def _raising(error: Exception):
    class Runnable:
        def invoke(self, messages):
            raise error

    class Client:
        def with_structured_output(self, schema):
            return Runnable()

    return Client()


def _status_error(cls, status: int):
    import httpx

    response = httpx.Response(status, request=httpx.Request("POST", _LLM_URL), text=_LLM_BODY)
    return cls(f"Error code: {status} - {_LLM_BODY} at {_LLM_URL}", response=response, body={"error": _LLM_BODY})


@pytest.mark.parametrize(
    ("status", "expected"),
    [(503, "LLMAccessError"), (500, "LLMAccessError"), (401, "LLMCredentialsError"), (403, "LLMCredentialsError")],
)
def test_the_splits_llm_errors_are_sanitised(monkeypatch, status, expected):
    import openai

    from sentry import llm

    cls = {
        503: openai.InternalServerError,
        500: openai.InternalServerError,
        401: openai.AuthenticationError,
        403: openai.PermissionDeniedError,
    }[status]
    raw = _status_error(cls, status)
    monkeypatch.setattr(llm, "build_llm", lambda settings: _raising(raw))
    settings = LLMSettings(
        base_url=_LLM_URL, model="m", api_key="sk-live-SECRET", request_timeout=1,
        max_retries=0, backoff_min=0.001, backoff_max=0.001,
    )  # fmt: skip
    with pytest.raises(llm.LLMError) as caught:
        split(STORY, OPS, AGENTS, ROLES, CATALOGUE, VOCABULARY, settings=settings)
    assert type(caught.value).__name__ == expected
    text = str(caught.value)
    assert "llm.internal.example" not in text and "SECRET" not in text and "acme" not in text
    assert caught.value.__cause__ is raw  # the raw error, for internal logs only


def test_an_answer_that_does_not_parse_is_an_unparseable_llm_error(monkeypatch):
    from sentry import llm

    class Runnable:
        def invoke(self, messages):
            return {"role_rules": "not a list", "secret": _LLM_BODY}

    class Client:
        def with_structured_output(self, schema):
            return Runnable()

    monkeypatch.setattr(llm, "build_llm", lambda settings: Client())
    settings = LLMSettings(
        base_url=_LLM_URL, model="m", api_key="k", request_timeout=1, max_retries=0, backoff_min=0.001,
        backoff_max=0.001,
    )  # fmt: skip
    with pytest.raises(llm.UnparseableLLMResponseError) as caught:
        split(STORY, OPS, AGENTS, ROLES, CATALOGUE, VOCABULARY, settings=settings)
    assert "acme" not in str(caught.value)


# --- review round 13, finding 5: a failure building the client is the endpoint's ---------------


@pytest.mark.parametrize("where", ["build", "with_structured_output"])
def test_a_failure_building_the_splits_client_is_a_sanitised_llm_access_error(monkeypatch, where):
    """A failure building the client (a bad setting, a client error naming the endpoint) was
    reported as an UnparseableLLMResponseError, as if the LLM had answered. It is the endpoint's
    configuration: an LLMAccessError, its message static, the raw error on __cause__."""
    from sentry import llm

    leaky = ValueError(f"bad client for {_LLM_URL} key=sk-live-SECRET")

    class Client:
        def with_structured_output(self, schema):
            raise leaky

    def build(settings):
        if where == "build":
            raise leaky
        return Client()

    monkeypatch.setattr(llm, "build_llm", build)
    settings = LLMSettings(
        base_url=_LLM_URL, model="m", api_key="sk-live-SECRET", request_timeout=1, max_retries=0,
        backoff_min=0.001, backoff_max=0.001,
    )  # fmt: skip
    with pytest.raises(llm.LLMError) as caught:
        split(STORY, OPS, AGENTS, ROLES, CATALOGUE, VOCABULARY, settings=settings)
    assert type(caught.value) is llm.LLMAccessError
    assert "llm.internal.example" not in str(caught.value) and "SECRET" not in str(caught.value)
    assert caught.value.__cause__ is leaky
