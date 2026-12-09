"""sentry's schema (``sentry.store.postgres.migrate``): dg's 0034 tables, set up once,
safe to run again, and safe on a database where dg's alembic already made them."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.postgres

psycopg = pytest.importorskip("psycopg", reason="the postgres extra")

from sentry.store.postgres import SCHEMA_VERSION, migrate, schema_version  # noqa: E402

# dg's migration 0034, as dg's alembic runs it (no IF NOT EXISTS).
DG_0034 = """
CREATE TABLE written_rules (
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('organisation', 'agent')),
    agent_name TEXT NOT NULL, policy_name TEXT NOT NULL, policy_version TEXT NOT NULL,
    writer TEXT NOT NULL, rules JSONB NOT NULL, unclear JSONB NOT NULL,
    written_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope_kind, agent_name),
    CHECK ((scope_kind = 'organisation') = (agent_name = ''))
);
CREATE TABLE destination_entries (
    source TEXT NOT NULL CHECK (source <> 'operator'), host_pattern TEXT NOT NULL,
    data_destination_types TEXT[] NOT NULL,
    data_destination_category TEXT NOT NULL CHECK (data_destination_category IN ('external', 'public')),
    data_destination_trust_level TEXT NOT NULL CHECK (data_destination_trust_level NOT LIKE 'TRUSTED%'),
    written_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, host_pattern)
);
"""


def _tables(dsn: str) -> set[str]:
    with psycopg.connect(dsn) as conn:
        return {r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}


def test_migrate_makes_the_tables_and_records_the_version(postgres_database):
    assert schema_version(postgres_database) == 0
    assert migrate(postgres_database) == SCHEMA_VERSION == 1
    assert _tables(postgres_database) == {"written_rules", "destination_entries", "sentry_schema_version"}
    assert schema_version(postgres_database) == 1


def test_migrate_again_changes_nothing(postgres_database):
    migrate(postgres_database)
    with psycopg.connect(postgres_database) as conn:
        migrate(conn)
        assert conn.execute("SELECT count(*) FROM sentry_schema_version").fetchone() == (1,)


def test_migrate_on_dgs_tables_only_records_the_version(postgres_database):
    with psycopg.connect(postgres_database) as conn:
        conn.execute(DG_0034)
    assert migrate(postgres_database) == 1


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO destination_entries VALUES ('operator', 'h', '{github}', 'external', 'UNKNOWN')",
        "INSERT INTO destination_entries VALUES ('w', 'h', '{github}', 'internal', 'UNKNOWN')",
        "INSERT INTO destination_entries VALUES ('w', 'h', '{github}', 'external', 'TRUSTED_PARTNER')",
        "INSERT INTO written_rules VALUES ('organisation', 'bot', 'p', 'v', 'w', '[]', '[]')",
        "INSERT INTO written_rules VALUES ('agent', '', 'p', 'v', 'w', '[]', '[]')",
    ],
)
def test_the_tables_refuse_a_row_that_skips_the_store(postgres_database, sql):
    migrate(postgres_database)
    with psycopg.connect(postgres_database) as conn, pytest.raises(psycopg.errors.CheckViolation):
        conn.execute(sql)
