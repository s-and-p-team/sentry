"""The UC-1 scenario strings the rules builder's live tests feed the LLM.

A minimal copy of aiac's ``test/system/scenario_uc1.py`` (``USER_ROLES``, ``AGENT_SCOPES``) and of
its ``test/system/policy.abstract.md`` (beside this module): the descriptions and the digested
policy real UC-1 onboarding gives the rules builder. The rest of that module (realm, namespaces,
workloads, the expected pairs on the cluster) is aiac's system harness and stays there. Keep these
strings identical to aiac's, so the live test reproduces what onboarding sends.
"""

from __future__ import annotations

from pathlib import Path

USER_ROLES: dict[str, str] = {
    "developer": (
        "Developer — an engineering user who develops the source codebase (writing and maintaining "
        "code) and fixes code defects reported in the issue tracker."
    ),
    "tester": (
        "Tester — a quality-assurance user who verifies software quality and tracks defects through "
        "the issue tracker: filing, triaging, and updating issue reports."
    ),
    "devops": ("DevOps — an operations user who manages deployment infrastructure and runtime environments."),
}

AGENT_SCOPES: dict[str, str] = {
    "github-agent.source_operations": (
        "Browse and search code; read, create, and modify repository file contents, branches, and commits."
    ),
    "github-agent.issue_operations": (
        "Read, search, create, and update issues, comments, sub-issues, and pull requests."
    ),
}

POLICY_ABSTRACT = Path(__file__).parent / "policy.abstract.md"
