"""The LLM settings are passed in: each entry point resolves them once and hands them to every
LLM turn of its run. With none given, they come from the ``LLM_*`` environment, read once."""

from __future__ import annotations

from contextlib import ExitStack
from unittest.mock import MagicMock, patch

from sentry.llm import LLMSettings, load_llm_settings
from sentry.models import PolicyRule, Role, RuleEffect, Scope
from sentry.rules_builder import build_role_rules, build_scope_rules
from sentry.rules_builder.conflict_detection import detect_conflicts
from sentry.rules_builder.conflict_enrichment import enrich_report
from sentry.rules_builder.diagnostic import ExplainResult, run_role_diagnostic, run_scope_diagnostic
from sentry.rules_builder.diagnostic_models import ConflictKind
from sentry.rules_builder.graph import AuditVerdict, Contradiction, RoleSelection, ScopeSelection

_SEAM = "sentry.rules_builder.graph._structured_call"
_SOURCE = "sentry.rules_builder.graph.get_policy_source"


def _settings(model: str = "given-model") -> LLMSettings:
    return LLMSettings(
        base_url="http://llm.example/v1",
        model=model,
        api_key="k",
        request_timeout=1.0,
        max_retries=1,
        backoff_min=1.0,
        backoff_max=1.0,
    )


class _Source:
    def fetch(self) -> str:
        return "POLICY"


def _role() -> Role:
    return Role(id="r-dev", name="developer", composite=False)


def _scope() -> Scope:
    return Scope(id="s-iss", name="issues")


def _settings_seen(call) -> list:
    return [c.kwargs.get("settings") for c in call.call_args_list]


def test_build_role_rules_passes_the_given_settings_to_every_turn():
    given = _settings()
    with ExitStack() as stack:
        stack.enter_context(patch(_SOURCE, return_value=_Source()))
        sc = stack.enter_context(
            patch(
                _SEAM,
                side_effect=[RoleSelection(granted_scope_names=["issues"], reasoning="r"), AuditVerdict(approved=True)],
            )
        )
        rules = build_role_rules(_role(), [_scope()], settings=given)
    assert [r.scope.name for r in rules] == ["issues"]
    assert _settings_seen(sc) == [given, given]


def test_build_scope_rules_passes_the_given_settings_to_every_turn():
    given = _settings()
    with ExitStack() as stack:
        stack.enter_context(patch(_SOURCE, return_value=_Source()))
        sc = stack.enter_context(
            patch(
                _SEAM,
                side_effect=[
                    ScopeSelection(roles_with_access_names=["developer"], reasoning="r"),
                    AuditVerdict(approved=False, reason="again"),
                    ScopeSelection(roles_with_access_names=["developer"], reasoning="r"),
                    AuditVerdict(approved=True),
                ],
            )
        )
        build_scope_rules([_role()], _scope(), settings=given)
    assert _settings_seen(sc) == [given] * 4


def test_without_settings_the_environment_is_read_once_per_run(monkeypatch):
    monkeypatch.setenv("LLM_MODEL", "env-model")
    with ExitStack() as stack:
        stack.enter_context(patch(_SOURCE, return_value=_Source()))
        load = stack.enter_context(patch("sentry.rules_builder.graph.load_llm_settings", wraps=load_llm_settings))
        sc = stack.enter_context(
            patch(
                _SEAM,
                side_effect=[RoleSelection(granted_scope_names=[], reasoning="r"), AuditVerdict(approved=True)],
            )
        )
        build_role_rules(_role(), [_scope()])
    assert load.call_count == 1
    seen = _settings_seen(sc)
    assert seen[0] is seen[1]
    assert seen[0].model == "env-model"


def test_the_real_seam_builds_the_client_from_the_given_settings():
    given = _settings()
    runnable = MagicMock()
    runnable.invoke.side_effect = [RoleSelection(granted_scope_names=[], reasoning="r"), AuditVerdict(approved=True)]
    llm = MagicMock()
    llm.with_structured_output.return_value = runnable
    with ExitStack() as stack:
        stack.enter_context(patch(_SOURCE, return_value=_Source()))
        build = stack.enter_context(patch("sentry.rules_builder.graph._build_llm", return_value=llm))
        build_role_rules(_role(), [_scope()], settings=given)
    assert [c.args[0] for c in build.call_args_list] == [given, given]


def test_the_diagnostics_pass_the_given_settings_to_every_turn():
    given = _settings()
    contradiction = Contradiction(candidate_name="issues", description="both")
    explained = ExplainResult(kind=ConflictKind.DIRECT, granting_quotes=["POLICY"], explanation="e")
    with patch(
        _SEAM,
        side_effect=[
            RoleSelection(granted_scope_names=["issues"], denied_scope_names=["issues"], reasoning="r"),
            AuditVerdict(approved=False, contradictions=[contradiction]),
            explained,
        ],
    ) as sc:
        result = run_role_diagnostic("POLICY", _role(), [_scope()], settings=given)
    assert len(result.conflicts) == 1
    assert _settings_seen(sc) == [given] * 3

    with patch(
        _SEAM,
        side_effect=[ScopeSelection(roles_with_access_names=["developer"], reasoning="r"), AuditVerdict(approved=True)],
    ) as sc:
        run_scope_diagnostic("POLICY", [_role()], _scope(), settings=given)
    assert _settings_seen(sc) == [given] * 2


def test_enrichment_passes_the_given_settings_to_every_explain_call():
    given = _settings()
    rules = [
        PolicyRule(role=_role(), scope=_scope(), effect=RuleEffect.ALLOW),
        PolicyRule(role=_role(), scope=_scope(), effect=RuleEffect.DENY),
    ]
    report = detect_conflicts(rules)
    explained = ExplainResult(kind=ConflictKind.DIRECT, granting_quotes=["POLICY"], explanation="e")
    # enrichment binds the seam at import (from .graph import _structured_call), so patch it there.
    with patch("sentry.rules_builder.conflict_enrichment._structured_call", return_value=explained) as sc:
        enrich_report(report, rules, "POLICY", settings=given)
    assert _settings_seen(sc) == [given]
