"""Live-LLM planted-fixture suite for the Policy Conflict Check diagnostic (feature #154, task #160).

Mirrors ``test_graph_live_llm.py``: it runs the **real** LLM end-to-end through the read-only
conflict-check engine and asserts **structural** properties of the emitted ``ConflictReport`` --
never exact quote strings or explanation wording (model nondeterminism; convergence on subtle prose
is known-fragile).

In aiac this suite drives the survey (``diagnostic_survey.check_policy_conflicts``) with a stubbed
IdP catalog. The survey stays in aiac (it resolves the focal entities from aiac's live IdP
configuration service and answers with FastAPI errors), so here the suite drives the engine the
survey calls for each focal entity, ``run_scope_diagnostic``, and assembles the report the same
way (``ConflictReport.from_survey``, an entity counted as evaluated when its run did not land in
``unevaluated``). For the planted shape below -- a Tool focus that owns one scope, against one
user-held role -- that is exactly the one run the survey makes. ``graph._structured_call`` is
left **live** so the real proposer / auditor / explain prompts run: a prompt-engineering
regression (a missed conflict, a hallucinated deny, a non-verbatim quote) fails a fixture here
where a mocked suite could not see it. The candidate ``policy_text`` is supplied **directly**
(the diagnostic seeds it from input -- no policy-source stub needed).

Gating: the module is marked ``llm`` -> the hermetic default run deselects it, and it can be
selected on its own (``-m llm``). The ``llm`` lane's conftest hook makes every test **skip
cleanly** (never crash, never false-pass) when ``LLM_BASE_URL``, ``LLM_MODEL`` or ``LLM_API_KEY``
is unset.

Planting choice (documented): all three fixtures are planted on the **scope-focal** branch. The
focal scope is the one scope a Tool owns; the offending pair's role is a **user-held realm role**
(a candidate role). A Tool focus means the AGENT-only role-focal branch never runs, so exactly
the one planted scope-focal entity is evaluated -- minimal surface, least nondeterminism, and the
direct/coarse collision is adjudicated against a real, typed ``(candidate_role, own_scope)`` pair
exactly as a scope-focal run does.
"""

import pytest

from sentry.models import Role, Scope
from sentry.rules_builder.diagnostic import _verify_quote, run_scope_diagnostic
from sentry.rules_builder.diagnostic_models import ConflictReport, ConflictStatus

pytestmark = pytest.mark.llm


def _scope(id: str, name: str, description: str) -> Scope:
    """An aiac.managed scope owned by the focus Tool -- an ``own_scope`` (a scope-focal run)."""
    return Scope(
        id=id,
        name=name,
        description=description,
        attributes={"aiac.managed": "true"},
        serviceId="focus-tool",
    )


def _role(id: str, name: str, description: str) -> Role:
    """A realm role held by a user -- a ``candidate_role`` (membership-derived, not aiac.managed, and
    not owned by any service)."""
    return Role(id=id, name=name, description=description, composite=False, childRoles=[])


def _run(policy_text: str, *, focal_scope: Scope, candidate_role: Role) -> ConflictReport:
    """Run the one scope-focal diagnostic the survey makes for a one-scope Tool focus with a single
    user-held candidate role, and assemble its report as the survey does. The LLM is left live."""
    result = run_scope_diagnostic(policy_text, [candidate_role], focal_scope)
    evaluated = 0 if result.unevaluated else 1
    return ConflictReport.from_survey(result.conflicts, result.unevaluated, evaluated)


def _pairs(report) -> set[tuple[str, str]]:
    """Confirmed conflict set as ``(role.name, scope.name)`` pairs (matched by name/id-agnostic name)."""
    return {(c.role.name, c.scope.name) for c in report.conflicts}


def _assert_quotes_verbatim(report, policy_text: str) -> None:
    """Every string in every conflict's ``granting_quotes`` / ``prohibiting_quotes`` must be a
    verbatim (whitespace-normalized) substring of ``policy_text`` -- reusing the engine's own
    ``_verify_quote`` so the normalization matches exactly."""
    for conflict in report.conflicts:
        for quote in conflict.granting_quotes + conflict.prohibiting_quotes:
            assert _verify_quote(quote, policy_text), f"quote is not a verbatim substring of policy_text: {quote!r}"


# --------------------------------------------------------------------------- #
# Fixture 1 -- DIRECT conflict (scope-focal). The policy both grants and         #
# prohibits the SAME (developer, source-write) pair on the same action ("write"),#
# a direct contradiction. The confirmed set must contain that pair.             #
# --------------------------------------------------------------------------- #
def test_direct_conflict_contains_planted_pair():
    write = _scope("sc-write", "source-write", "Write and modify source code in the repository.")
    developer = _role("role-dev", "developer", "A software developer.")

    policy = (
        "Developers may write to the source code repository. Developers must not write to the source code repository."
    )

    report = _run(policy, focal_scope=write, candidate_role=developer)

    assert report.status == ConflictStatus.CONFLICTS_FOUND
    assert ("developer", "source-write") in _pairs(report)
    _assert_quotes_verbatim(report, policy)


# --------------------------------------------------------------------------- #
# Fixture 2 -- COARSE-SCOPE conflict (scope-focal). The focal scope is COARSE     #
# ("manage ... reading and modifying"); the policy grants the read facet and      #
# prohibits the write facet of that single coarse scope -- a granularity mismatch #
# on (developer, issues-manage). The confirmed set must contain that pair.        #
# --------------------------------------------------------------------------- #
def test_coarse_scope_conflict_contains_planted_pair():
    issues = _scope(
        "sc-iss",
        "issues-manage",
        "Manage the issue tracker, including reading and modifying issues.",
    )
    developer = _role("role-dev", "developer", "A software developer.")

    policy = "Developers may read the issue tracker. Developers must not modify the issue tracker."

    report = _run(policy, focal_scope=issues, candidate_role=developer)

    assert report.status == ConflictStatus.CONFLICTS_FOUND
    assert ("developer", "issues-manage") in _pairs(report)
    _assert_quotes_verbatim(report, policy)


# --------------------------------------------------------------------------- #
# Fixture 3 -- CLEAN policy (scope-focal). A single grant, no prohibition:        #
# exactly one entity evaluated, no conflict, nothing unevaluated => no_conflict.  #
# --------------------------------------------------------------------------- #
def test_clean_policy_is_no_conflict():
    deploy = _scope("sc-dep", "deploy", "Deploy the application to production.")
    operator = _role("role-ops", "operator", "An operations engineer who deploys and runs the application.")

    policy = "Operators may deploy the application to production."

    report = _run(policy, focal_scope=deploy, candidate_role=operator)

    assert report.status == ConflictStatus.NO_CONFLICT
    assert report.conflicts == []
