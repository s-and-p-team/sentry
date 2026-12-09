"""The ``postgres`` lane's fixture gives a reachable Postgres."""

from __future__ import annotations

import socket
from urllib.parse import urlsplit

import pytest

pytestmark = pytest.mark.postgres


def test_postgres_accepts_connections(postgres_dsn: str) -> None:
    url = urlsplit(postgres_dsn)
    assert url.scheme == "postgresql"
    # No driver in the skeleton: check the server answers on its port. Slice #11
    # (stores) brings psycopg and real queries.
    with socket.create_connection((url.hostname, url.port), timeout=5):
        pass
