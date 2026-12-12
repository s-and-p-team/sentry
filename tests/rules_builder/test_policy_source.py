"""Unit tests for the Phase 1 policy source (real FilePolicySource, real files).

These exercise FilePolicySource end-to-end via AIAC_POLICY_FILE -- get_policy_source
is NOT patched here, so the file read is real. The LLM is still mocked at
graph._structured_call.
"""

from contextlib import ExitStack
from unittest.mock import patch

import pytest

from sentry.models import Role, Scope
from sentry.rules_builder.graph import AuditVerdict, RoleSelection, build_role_rules


def _role(id="r-edit", name="editor", composite=False, children=None) -> Role:
    return Role(id=id, name=name, composite=composite, childRoles=children or [])


def _scope(id="s-write", name="write") -> Scope:
    return Scope(id=id, name=name)


# --------------------------------------------------------------------------- #
# Slice 7 — Phase 1 reads the whole policy file at AIAC_POLICY_FILE and the      #
# proposer's user message carries that policy text (real FilePolicySource).     #
# --------------------------------------------------------------------------- #
def test_policy_file_reaches_proposer(tmp_path, monkeypatch):
    policy = tmp_path / "policy.md"
    policy.write_text("EDITORS MAY WRITE", encoding="utf-8")
    monkeypatch.setenv("AIAC_POLICY_FILE", str(policy))

    with ExitStack() as stack:
        sc = stack.enter_context(
            patch(
                "sentry.rules_builder.graph._structured_call",
                side_effect=[
                    RoleSelection(granted_scope_names=["write"], reasoning="r"),
                    AuditVerdict(approved=True),
                ],
            )
        )
        build_role_rules(_role(), [_scope()])

    proposer_msg = sc.call_args_list[0].args[1][1].content
    assert "EDITORS MAY WRITE" in proposer_msg


# --------------------------------------------------------------------------- #
# Slice 8 — a missing/unreadable policy file raises (OSError), never a silent   #
# []; the builder does not swallow policy-source failure.                      #
# --------------------------------------------------------------------------- #
def test_missing_policy_file_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("AIAC_POLICY_FILE", str(tmp_path / "does-not-exist.md"))

    with pytest.raises(OSError):
        build_role_rules(_role(), [_scope()])


# --------------------------------------------------------------------------- #
# A policy text given in-process (``policy_text``) reaches the proposer, and   #
# no file is read inside the block; outside it the file source is back.        #
# --------------------------------------------------------------------------- #
def test_a_given_policy_text_reaches_proposer_and_no_file_is_read(tmp_path, monkeypatch):
    from sentry.rules_builder.policy_source import FilePolicySource, get_policy_source, policy_text

    monkeypatch.setenv("AIAC_POLICY_FILE", str(tmp_path / "does-not-exist.md"))
    with ExitStack() as stack:
        sc = stack.enter_context(
            patch(
                "sentry.rules_builder.graph._structured_call",
                side_effect=[
                    RoleSelection(granted_scope_names=["write"], reasoning="r"),
                    AuditVerdict(approved=True),
                ],
            )
        )
        with policy_text("GIVEN IN PROCESS"):
            build_role_rules(_role(), [_scope()])

    assert "GIVEN IN PROCESS" in sc.call_args_list[0].args[1][1].content
    assert isinstance(get_policy_source(), FilePolicySource)


# --------------------------------------------------------------------------- #
# The given text is the caller's context: a thread started with the context    #
# (asyncio.to_thread, copy_context().run) sees it; run_in_executor with none   #
# does not, and reads the file, as the module documents.                       #
# --------------------------------------------------------------------------- #
def test_a_given_policy_text_reaches_a_thread_only_with_the_callers_context(tmp_path, monkeypatch):
    import asyncio
    import contextvars

    from sentry.rules_builder.policy_source import get_policy_source, policy_text

    policy = tmp_path / "policy.md"
    policy.write_text("FROM THE FILE", encoding="utf-8")
    monkeypatch.setenv("AIAC_POLICY_FILE", str(policy))

    def fetched() -> str:
        return get_policy_source().fetch()

    async def read_in_threads() -> tuple[str, str, str]:
        loop = asyncio.get_running_loop()
        with policy_text("GIVEN IN PROCESS"):
            return (
                await asyncio.to_thread(fetched),
                await loop.run_in_executor(None, contextvars.copy_context().run, fetched),
                await loop.run_in_executor(None, fetched),
            )

    assert asyncio.run(read_in_threads()) == ("GIVEN IN PROCESS", "GIVEN IN PROCESS", "FROM THE FILE")
