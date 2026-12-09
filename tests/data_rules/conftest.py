"""The ``opa`` fixture of the compiled-Rego tests. Standard library only."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from tests.data_rules._opa import Opa


@pytest.fixture()
def opa(opa_url: str) -> Iterator[Opa]:
    """The session's OPA server (``opa_url``; needs ``@pytest.mark.opa``), with the
    policy this test PUTs deleted afterwards.

    Every compiled module declares ``package data_governance``, and OPA merges two
    modules of one package rather than replacing one (two ``default
    policy_decision``), so each test deletes what it PUT.
    """
    client = Opa(opa_url)
    try:
        yield client
    finally:
        client.delete_policy()
