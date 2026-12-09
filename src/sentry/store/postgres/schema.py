"""sentry's own schema: the two store tables, set up by :func:`migrate`.

Not alembic: sentry has two tables, not dg's 34 migrations, and an integration (the DAM
extension) runs a Postgres of its own with nothing else in it. :func:`migrate` is a
small versioned, idempotent DDL runner instead:

- ``sentry_schema_version`` records each version applied;
- every version's DDL runs once, in one transaction, under an advisory lock, so two
  processes starting together do not race;
- version 1 is dg's migration ``0034_policy_text_rules``, verbatim but with
  ``IF NOT EXISTS``: on a database where dg's alembic already made the tables (dg, until
  dg's switch-over in sentry#13), it creates nothing and only records the version.

A later change to the tables is a new entry in :data:`MIGRATIONS`, never an edit of an
old one.
"""

from __future__ import annotations

from typing import Any

import psycopg

__all__ = ["MIGRATIONS", "SCHEMA_VERSION", "migrate", "schema_version"]

# Distinct from the written rules' lock (rules.LOCK_KEY).
_LOCK_KEY = 394_0002

_V1 = """
CREATE TABLE IF NOT EXISTS written_rules (
    scope_kind     TEXT        NOT NULL CHECK (scope_kind IN ('organisation', 'agent')),
    agent_name     TEXT        NOT NULL,
    policy_name    TEXT        NOT NULL,
    policy_version TEXT        NOT NULL,
    writer         TEXT        NOT NULL,
    rules          JSONB       NOT NULL,
    unclear        JSONB       NOT NULL,
    written_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope_kind, agent_name),
    CHECK ((scope_kind = 'organisation') = (agent_name = ''))
);
CREATE TABLE IF NOT EXISTS destination_entries (
    source                       TEXT   NOT NULL CHECK (source <> 'operator'),
    host_pattern                 TEXT   NOT NULL,
    data_destination_types       TEXT[] NOT NULL,
    data_destination_category    TEXT   NOT NULL CHECK (data_destination_category IN ('external', 'public')),
    data_destination_trust_level TEXT   NOT NULL CHECK (data_destination_trust_level NOT LIKE 'TRUSTED%'),
    written_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, host_pattern)
);
"""

#: (version, DDL), in order. Version 1: dg's 0034 tables.
MIGRATIONS: tuple[tuple[int, str], ...] = ((1, _V1),)
#: The version :func:`migrate` brings a database to.
SCHEMA_VERSION = MIGRATIONS[-1][0]

_VERSION_TABLE = """
CREATE TABLE IF NOT EXISTS sentry_schema_version (
    version    INTEGER     PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""


def _current(conn: psycopg.Connection[Any]) -> int:
    row = conn.execute("SELECT coalesce(max(version), 0) FROM sentry_schema_version").fetchone()
    return int(row[0]) if row else 0


def _migrate(conn: psycopg.Connection[Any]) -> int:
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_KEY,))
        conn.execute(_VERSION_TABLE)
        current = _current(conn)
        for version, ddl in MIGRATIONS:
            if version > current:
                conn.execute(ddl)
                conn.execute("INSERT INTO sentry_schema_version (version) VALUES (%s)", (version,))
        return _current(conn)


def migrate(target: str | psycopg.Connection[Any]) -> int:
    """Bring the database at *target* (a libpq URL, or an open connection) to
    :data:`SCHEMA_VERSION`; the version it is at. Running it again changes nothing."""
    if isinstance(target, str):
        with psycopg.connect(target) as conn:
            return _migrate(conn)
    return _migrate(target)


def schema_version(target: str | psycopg.Connection[Any]) -> int:
    """The version the database at *target* is at; 0 before :func:`migrate`."""
    if isinstance(target, str):
        with psycopg.connect(target) as conn:
            return schema_version(conn)
    exists = target.execute("SELECT to_regclass('sentry_schema_version') IS NOT NULL").fetchone()
    return _current(target) if exists and exists[0] else 0
