"""The rule and destination stores on Postgres (the ``postgres`` extra: psycopg and
psycopg-pool). The core never imports this package.

```python
from sentry.store.postgres import PostgresDestinationStore, PostgresRuleStore, create_pool, migrate

migrate(dsn)                       # sentry's schema, idempotent (schema.py)
pool = create_pool(dsn)
rules = PostgresRuleStore(pool)
destinations = PostgresDestinationStore(pool)
```

A store takes any pool whose ``connection()`` yields a psycopg connection, so a caller
with a pool of its own (dg's ``data_governance.db``) passes it.
"""

from __future__ import annotations

import psycopg_pool

from sentry.store.postgres.destinations import PostgresDestinationStore
from sentry.store.postgres.rules import LOCK_KEY, PostgresRuleStore
from sentry.store.postgres.schema import MIGRATIONS, SCHEMA_VERSION, migrate, schema_version

__all__ = [
    "LOCK_KEY",
    "MIGRATIONS",
    "SCHEMA_VERSION",
    "PostgresDestinationStore",
    "PostgresRuleStore",
    "create_pool",
    "migrate",
    "schema_version",
]


def create_pool(
    dsn: str, *, min_size: int = 1, max_size: int = 4, timeout: float = 30.0
) -> psycopg_pool.ConnectionPool:
    """An open connection pool on *dsn*; the caller closes it (``pool.close()``)."""
    return psycopg_pool.ConnectionPool(conninfo=dsn, min_size=min_size, max_size=max_size, timeout=timeout, open=True)
