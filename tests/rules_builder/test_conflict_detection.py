"""Unit tests for the pure, deterministic structural conflict detector (#2502).

``detect_conflicts`` is a pure ``(role.id, scope.id)`` allow∩deny set-intersection over the
assembled ``list[PolicyRule]`` — **no LLM**. Per the identify-never-reconcile design decision it
surfaces every overlap as a ``Conflict`` and never reconciles. These tests pin: clean →
NO_CONFLICT, overlap → one DIRECT scope-focal ``Conflict`` (real ids, no quotes),
order-independence (keyed on ids), id-vs-name discrimination, and the empty case. They are deterministic (NOT ``llm``).
"""

from sentry.models import PolicyRule, Role, RuleEffect, Scope
from sentry.rules_builder.conflict_detection import (
    PolicyConflictError,
    detect_conflicts,
)
from sentry.rules_builder.diagnostic_models import (
    ConflictKind,
    ConflictStatus,
    FocalType,
)

_TESTER = Role(id="r-tester", name="tester", composite=False)
_DEV = Role(id="r-dev", name="developer", composite=False)
_ISSUES = Scope(id="s-iss", name="issues")
_SOURCE = Scope(id="s-src", name="source")


def _allow(role: Role, scope: Scope) -> PolicyRule:
    return PolicyRule(role=role, scope=scope, effect=RuleEffect.ALLOW)


def _deny(role: Role, scope: Scope) -> PolicyRule:
    return PolicyRule(role=role, scope=scope, effect=RuleEffect.DENY)


def test_clean_ruleset_has_no_conflict():
    # Distinct (role, scope) pairs across allow and deny -> no overlap -> NO_CONFLICT.
    report = detect_conflicts([_allow(_DEV, _ISSUES), _deny(_TESTER, _SOURCE)])
    assert report.conflicts == []
    assert report.status is ConflictStatus.NO_CONFLICT


def test_empty_ruleset_reports_no_conflicts():
    report = detect_conflicts([])
    assert report.conflicts == []
    # Nothing to grant/prohibit means nothing collides; the raise decision reads ``conflicts``.


def test_direct_overlap_is_surfaced_as_scope_focal_conflict():
    report = detect_conflicts([_allow(_TESTER, _ISSUES), _deny(_TESTER, _ISSUES)])

    assert report.status is ConflictStatus.CONFLICTS_FOUND
    assert len(report.conflicts) == 1
    c = report.conflicts[0]
    # Real ids from the colliding rules, classified DIRECT, focal anchored on the SCOPE side (Q16).
    assert (c.role.id, c.role.name) == ("r-tester", "tester")
    assert (c.scope.id, c.scope.name) == ("s-iss", "issues")
    assert c.focal.type is FocalType.SCOPE
    assert (c.focal.id, c.focal.name) == ("s-iss", "issues")
    assert c.kind is ConflictKind.DIRECT
    # Structural form for this ticket: no quotes, unverified (enrichment is #2503).
    assert c.granting_quotes == [] and c.prohibiting_quotes == []
    assert c.quotes_verified is False
    assert "tester" in c.explanation and "issues" in c.explanation


def test_detection_is_order_independent():
    # Same rules, opposite orders (mirrors tool-first vs agent-first assembly) -> identical result.
    rules = [_allow(_TESTER, _ISSUES), _deny(_TESTER, _ISSUES), _allow(_DEV, _SOURCE)]
    forward = detect_conflicts(rules)
    reverse = detect_conflicts(list(reversed(rules)))

    def key(rep):
        return sorted((c.role.id, c.scope.id) for c in rep.conflicts)

    assert key(forward) == key(reverse) == [("r-tester", "s-iss")]


def test_overlap_keyed_on_ids_not_names():
    # Same name, different ids => NOT the same pair => no conflict (id-keyed, never name-keyed).
    other_tester = Role(id="r-tester-2", name="tester", composite=False)
    report = detect_conflicts([_allow(_TESTER, _ISSUES), _deny(other_tester, _ISSUES)])
    assert report.conflicts == []
    assert report.status is ConflictStatus.NO_CONFLICT


def test_multiple_conflicts_each_surfaced():
    report = detect_conflicts(
        [
            _allow(_TESTER, _ISSUES),
            _deny(_TESTER, _ISSUES),
            _allow(_DEV, _SOURCE),
            _deny(_DEV, _SOURCE),
        ]
    )
    assert report.status is ConflictStatus.CONFLICTS_FOUND
    assert sorted((c.role.id, c.scope.id) for c in report.conflicts) == [
        ("r-dev", "s-src"),
        ("r-tester", "s-iss"),
    ]


def test_error_carries_report():
    report = detect_conflicts([_allow(_TESTER, _ISSUES), _deny(_TESTER, _ISSUES)])
    err = PolicyConflictError(report)
    assert err.report is report
    assert "tester" in str(err) and "issues" in str(err)


# --- Cross-service (#2504): the SAME core over a combined rule set -----------------------------
#
# Cross-service detection reuses this exact pure core (#2502): the builder simply widens the input
# to ``this build's rules + the OTHER services' already-applied rules`` (see ``cross_service``) and
# calls ``detect_conflicts`` over the union. These tests pin that the core surfaces an allow∩deny
# that spans the two sides with the SAME ``ConflictReport`` shape (real ids, DIRECT, scope-focal) —
# no new report type is needed for the cross-service case.


def test_combined_ruleset_surfaces_cross_service_overlap():
    # service_a's build grants (tester, issues); service_b already applied a deny on the SAME
    # (role.id, scope.id). Neither build's own rules alone reveal it — only the union does. The core
    # surfaces exactly one DIRECT, scope-focal Conflict with the real ids, identical to a within-
    # service overlap: cross-service differs only in which side each rule came from.
    service_a_rules = [_allow(_TESTER, _ISSUES)]
    service_b_applied = [_deny(_TESTER, _ISSUES)]
    report = detect_conflicts(service_a_rules + service_b_applied)

    assert report.status is ConflictStatus.CONFLICTS_FOUND
    assert len(report.conflicts) == 1
    c = report.conflicts[0]
    assert (c.role.id, c.scope.id) == ("r-tester", "s-iss")
    assert c.focal.type is FocalType.SCOPE
    assert c.kind is ConflictKind.DIRECT
    assert c.quotes_verified is False


def test_combined_ruleset_clean_when_sides_disjoint():
    # A clean cross-service apply: service_b's applied rules touch different pairs, so the union has
    # no allow∩deny — NO_CONFLICT, and the builder would never fire the LLM enrichment seam.
    service_a_rules = [_allow(_TESTER, _ISSUES)]
    service_b_applied = [_allow(_DEV, _SOURCE), _deny(_DEV, _ISSUES)]
    report = detect_conflicts(service_a_rules + service_b_applied)
    assert report.conflicts == []
    assert report.status is ConflictStatus.NO_CONFLICT


def test_combined_detection_is_order_independent_across_sides():
    # Whether this build's rules or the applied rules come first, the union yields the identical
    # conflict set (keyed on ids) — onboarding order / read order cannot change the outcome.
    build_rules = [_allow(_TESTER, _ISSUES)]
    applied = [_deny(_TESTER, _ISSUES), _allow(_DEV, _SOURCE)]

    def key(rep):
        return sorted((c.role.id, c.scope.id) for c in rep.conflicts)

    assert key(detect_conflicts(build_rules + applied)) == key(detect_conflicts(applied + build_rules))
    assert key(detect_conflicts(build_rules + applied)) == [("r-tester", "s-iss")]


# --- the auditor's focal name survives a ':' in it (review round 5) -------------------------


def _contradiction(candidate: str = "tester"):
    from sentry.rules_builder.graph import Contradiction

    return Contradiction(candidate_name=candidate, description="granted and prohibited")


def test_a_scope_focal_named_with_a_colon_keeps_its_whole_name():
    from sentry.rules_builder.conflict_detection import report_from_contradictions
    from sentry.rules_builder.graph import _scope_focal

    scope = Scope(id="s-iw", name="issues:write", description="Write: open and close issues")
    (c,) = report_from_contradictions(_scope_focal(scope), [_contradiction()]).conflicts
    assert c.focal.type is FocalType.SCOPE
    assert c.focal.name == c.scope.name == "issues:write"
    assert c.role.name == "tester"


def test_a_role_focal_named_with_a_colon_and_space_keeps_its_whole_name():
    from sentry.rules_builder.conflict_detection import report_from_contradictions
    from sentry.rules_builder.graph import _role_focal

    role = Role(id="r-x", name="ops: on call", composite=False, description="Pages: and more")
    (c,) = report_from_contradictions(_role_focal(role), [_contradiction("issues")]).conflicts
    assert c.focal.type is FocalType.ROLE
    assert c.focal.name == c.role.name == "ops: on call"


def test_the_raise_carries_the_focal_name_structurally():
    from sentry.rules_builder.conflict_detection import report_from_contradictions
    from sentry.rules_builder.graph import PolicyContradictionError, _scope_focal

    exc = PolicyContradictionError(_scope_focal(Scope(id="s", name="issues:write")), [_contradiction()])
    (c,) = report_from_contradictions(exc.focal, exc.contradictions).conflicts
    assert c.focal.name == "issues:write"
    assert str(exc).startswith("Policy contradiction for scope name=issues:write: ")


def test_a_plain_focal_string_is_split_at_the_name_separator_not_any_colon():
    from sentry.rules_builder.conflict_detection import report_from_contradictions

    (c,) = report_from_contradictions("scope name=issues:write: Write issues", [_contradiction()]).conflicts
    assert c.focal.name == "issues:write"


def test_the_focal_text_survives_a_copy_and_a_pickle():
    import copy
    import pickle

    from sentry.rules_builder.graph import _scope_focal

    focal = _scope_focal(Scope(id="s", name="issues:write"))
    for again in (copy.deepcopy(focal), pickle.loads(pickle.dumps(focal))):
        assert again == focal and (again.axis, again.name) == ("scope", "issues:write")
