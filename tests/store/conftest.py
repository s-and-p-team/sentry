"""The stores under test: every behavioural test runs on the in-memory stores and, in
the ``postgres`` lane, on the Postgres ones (a fresh, migrated database per test).

The Postgres parameter carries ``@pytest.mark.postgres``, so a bare ``pytest`` runs the
in-memory half only, and ``-m postgres`` the Postgres half.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from sentry.store import MemoryDestinationStore, MemoryRuleStore
from tests.data_rules._opa import Opa

STORES = [pytest.param("memory"), pytest.param("postgres", marks=pytest.mark.postgres)]


@pytest.fixture()
def postgres_pool(postgres_database: str) -> Iterator[Any]:
    """A pool on a fresh database with sentry's schema."""
    from sentry.store.postgres import create_pool, migrate

    migrate(postgres_database)
    pool = create_pool(postgres_database)
    try:
        yield pool
    finally:
        pool.close()


@pytest.fixture(params=STORES)
def rule_store(request: pytest.FixtureRequest) -> Any:
    if request.param == "memory":
        return MemoryRuleStore()
    from sentry.store.postgres import PostgresRuleStore

    return PostgresRuleStore(request.getfixturevalue("postgres_pool"))


@pytest.fixture(params=STORES)
def destination_store(request: pytest.FixtureRequest) -> Any:
    if request.param == "memory":
        return MemoryDestinationStore()
    from sentry.store.postgres import PostgresDestinationStore

    return PostgresDestinationStore(request.getfixturevalue("postgres_pool"))


@pytest.fixture()
def opa(opa_url: str) -> Iterator[Opa]:
    """The session's OPA (needs ``@pytest.mark.opa``), the policy this test PUT deleted
    afterwards."""
    client = Opa(opa_url)
    try:
        yield client
    finally:
        client.delete_policy()
        client.close()
