"""Shared test setup.

The offline lane must import nothing heavy, so this module imports only the standard
library, pytest and ``tests._services`` (itself standard-library only). Nothing here
imports Postgres drivers, gRPC or testcontainers at import time.

Lanes:

- untagged tests: the offline lane, a bare ``pytest``;
- ``llm``: skips unless ``LLM_BASE_URL``, ``LLM_MODEL`` and ``LLM_API_KEY`` are set;
- ``opa`` and ``postgres``: skip unless a container runtime (podman or docker) answers.

Container fixtures: ``opa_url`` and ``postgres_dsn`` start one container per session,
the first time a marked test asks for one, and fail a test that asks without the
matching marker, so the offline lane can never start a container by accident.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from tests import _services

_CONTAINER_MARKERS = ("opa", "postgres")


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if item.get_closest_marker("llm"):
        missing = _services.missing_llm_env()
        if missing:
            pytest.skip(f"llm lane: {', '.join(missing)} unset")
    if any(item.get_closest_marker(m) for m in _CONTAINER_MARKERS):
        reason = _services.container_runtime_unavailable()
        if reason:
            pytest.skip(f"container lane: {reason}")


def _require_marker(request: pytest.FixtureRequest, marker: str) -> None:
    if request.node.get_closest_marker(marker) is None:
        pytest.fail(f"{request.node.nodeid} uses a {marker} container but is not marked @pytest.mark.{marker}")


@pytest.fixture(scope="session")
def _opa_session() -> Iterator[str]:
    with _services.opa_server() as url:
        yield url


@pytest.fixture()
def opa_url(request: pytest.FixtureRequest) -> str:
    """Base URL of a real OPA server (one container per session). Needs ``@pytest.mark.opa``.

    Tests share the server: a test that PUTs a policy deletes it afterwards.
    """
    _require_marker(request, "opa")
    return request.getfixturevalue("_opa_session")


@pytest.fixture(scope="session")
def _postgres_session() -> Iterator[str]:
    with _services.postgres_server() as dsn:
        yield dsn


@pytest.fixture()
def postgres_dsn(request: pytest.FixtureRequest) -> str:
    """libpq URL of a real Postgres (one container per session). Needs ``@pytest.mark.postgres``.

    It points at the container's default database, which tests share; a test that
    needs a database of its own takes ``postgres_database``.
    """
    _require_marker(request, "postgres")
    return request.getfixturevalue("_postgres_session")


@pytest.fixture()
def postgres_database(postgres_dsn: str) -> Iterator[str]:
    """libpq URL of a fresh, empty database for this test alone, dropped afterwards
    (dg's ``pg_dsn``). Needs ``@pytest.mark.postgres`` and the ``postgres`` extra."""
    yield from _services.fresh_database(postgres_dsn)
