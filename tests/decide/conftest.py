"""The ``opa`` fixture of the decide tests: the session's OPA, with the policy a test PUTs
deleted afterwards (as ``tests/data_rules/conftest.py``)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from tests.data_rules._opa import Opa


@pytest.fixture()
def opa(opa_url: str) -> Iterator[Opa]:
    client = Opa(opa_url)
    try:
        yield client
    finally:
        client.delete_policy()
        client.close()
