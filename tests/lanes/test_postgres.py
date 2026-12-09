"""The ``postgres`` lane's fixtures give a reachable Postgres, and a database per test."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.postgres


def test_postgres_accepts_connections(postgres_dsn: str) -> None:
    psycopg = pytest.importorskip("psycopg", reason="the postgres extra")
    with psycopg.connect(postgres_dsn) as conn:
        assert conn.execute("SELECT 1").fetchone() == (1,)


def test_each_test_gets_a_database_of_its_own(postgres_dsn: str, postgres_database: str) -> None:
    psycopg = pytest.importorskip("psycopg", reason="the postgres extra")
    assert postgres_database != postgres_dsn
    with psycopg.connect(postgres_database) as conn:
        name = conn.execute("SELECT current_database()").fetchone()[0]
        tables = conn.execute("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").fetchone()[0]
    assert name.startswith("t_") and tables == 0
