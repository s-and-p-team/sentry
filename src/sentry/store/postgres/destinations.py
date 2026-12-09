"""The destination store on Postgres: dg's ``destinations.py`` storage
(``written_entries``, ``replace_written``, ``remove_written``), table
``destination_entries``. A replace deletes the source's rows and inserts the new ones in
one transaction, after every entry is checked.
"""

from __future__ import annotations

from typing import Any

import psycopg_pool

from sentry.data_rules.destinations import Entry, read_written
from sentry.store.interfaces import check_entries, check_writer

__all__ = ["PostgresDestinationStore"]

_SELECT_SQL = (
    "SELECT host_pattern, data_destination_types, data_destination_category, "
    "data_destination_trust_level, source FROM destination_entries ORDER BY source, host_pattern"
)
_INSERT_SQL = (
    "INSERT INTO destination_entries (source, host_pattern, data_destination_types, "
    "data_destination_category, data_destination_trust_level) VALUES (%s, %s, %s, %s, %s)"
)


class PostgresDestinationStore:
    """A :class:`~sentry.store.DestinationStore` on the ``destination_entries`` table
    (:func:`sentry.store.postgres.migrate` makes it)."""

    def __init__(self, pool: psycopg_pool.ConnectionPool) -> None:
        self._pool = pool

    def written_entries(self) -> list[Entry]:
        with self._pool.connection() as conn, conn.transaction():
            rows = conn.execute(_SELECT_SQL).fetchall()
        # A row stored before the write check (or by another writer of the table) is held
        # to it: clamped, or dropped when its pattern is too broad.
        return read_written(Entry(r[0], tuple(r[1]), r[2], r[3], r[4]) for r in rows)

    def replace_written(self, source: str, raw_entries: Any) -> list[Entry]:
        entries = check_entries(source, raw_entries)
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("DELETE FROM destination_entries WHERE source = %s", (source,))
            with conn.cursor() as cur:
                cur.executemany(
                    _INSERT_SQL,
                    [
                        (
                            e.source,
                            e.host_pattern,
                            list(e.data_destination_types),
                            e.data_destination_category,
                            e.data_destination_trust_level,
                        )
                        for e in entries
                    ],
                )
        return entries

    def remove_written(self, source: str) -> int:
        check_writer(source)
        with self._pool.connection() as conn, conn.transaction():
            cur = conn.execute("DELETE FROM destination_entries WHERE source = %s", (source,))
            return cur.rowcount
