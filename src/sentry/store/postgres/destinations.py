"""The destination store on Postgres: dg's ``destinations.py`` storage
(``written_entries``, ``replace_written``, ``remove_written``), table
``destination_entries``. A replace deletes the source's rows and inserts the new ones in
one transaction, after every entry is checked, under a transaction-level advisory lock
keyed on the source (:func:`source_lock_key`), so concurrent replaces of one source are
each all or none: one runs after the other, and the last one's entries are kept whole.
"""

from __future__ import annotations

import hashlib
from typing import Any

import psycopg
import psycopg_pool

from sentry.data_rules.destinations import Entry, read_written
from sentry.store.interfaces import check_entries, check_writer

__all__ = ["LOCK_NAMESPACE", "PostgresDestinationStore", "source_lock_key"]

#: The first key of a source's advisory lock (``pg_advisory_xact_lock(int4, int4)``). The
#: two-key form is a key space of its own, apart from the rule store's one-key
#: :data:`~sentry.store.postgres.rules.LOCK_KEY`.
LOCK_NAMESPACE = 394_0002

_SELECT_SQL = (
    "SELECT host_pattern, data_destination_types, data_destination_category, "
    "data_destination_trust_level, source FROM destination_entries ORDER BY source, host_pattern"
)
_INSERT_SQL = (
    "INSERT INTO destination_entries (source, host_pattern, data_destination_types, "
    "data_destination_category, data_destination_trust_level) VALUES (%s, %s, %s, %s, %s)"
)


def source_lock_key(source: str) -> int:
    """The second key of *source*'s advisory lock: a stable 32-bit hash of its name (the
    same in every process, unlike Python's ``hash``). Two sources that hash alike only
    share a lock, which serialises them and changes no result."""
    return int.from_bytes(hashlib.blake2b(source.encode("utf-8"), digest_size=4).digest(), "big", signed=True)


def _lock_source(conn: psycopg.Connection[Any], source: str) -> None:
    """Hold *source*'s advisory lock until the transaction ends."""
    conn.execute("SELECT pg_advisory_xact_lock(%s::int4, %s::int4)", (LOCK_NAMESPACE, source_lock_key(source)))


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
            _lock_source(conn, source)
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
            _lock_source(conn, source)
            cur = conn.execute("DELETE FROM destination_entries WHERE source = %s", (source,))
            return cur.rowcount
