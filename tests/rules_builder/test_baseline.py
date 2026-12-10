"""The built-in baseline policy ships as package data and heads every decision's policy."""

from importlib import resources

from sentry.rules_builder.prompts import build_auditor_messages, build_proposer_messages

_BASELINE = (resources.files("sentry.data") / "generic_policy.md").read_text(encoding="utf-8").strip()


def test_the_baseline_is_package_data():
    assert _BASELINE.startswith("# Generic Access Control Policy (baseline)")


def test_the_baseline_is_prepended_to_every_proposer_and_auditor_message():
    proposer = build_proposer_messages("SCEN-TEXT", "focal", "cands", "contract", None, direction="dir")
    auditor = build_auditor_messages("SCEN-TEXT", "focal", "cands", [], [], [], direction="dir")
    for messages in (proposer, auditor):
        human = messages[1].content
        assert _BASELINE in human
        assert human.index(_BASELINE) < human.index("SCENARIO POLICY:\nSCEN-TEXT")


def test_the_digested_policy_specification_is_package_data():
    from sentry.policy_digester.prompts import build_digest_messages

    spec = (resources.files("sentry.data") / "digested-policy.md").read_text(encoding="utf-8").strip()
    assert spec in build_digest_messages("SRC")[0].content
