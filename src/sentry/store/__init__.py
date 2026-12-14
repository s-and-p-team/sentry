"""The stores: written rules and the destination catalogue's written entries.

- :mod:`sentry.store.interfaces`: :class:`RuleStore` and :class:`DestinationStore`, and
  the checks every implementation shares.
- :mod:`sentry.store.memory`: both in memory (:class:`MemoryRuleStore`,
  :class:`MemoryDestinationStore`), for tests and callers that need no durability.
- :mod:`sentry.store.postgres`: both on Postgres, with sentry's own schema (the
  ``postgres`` extra; the core never imports it).
- :mod:`sentry.store.publish`: store, then publish to OPA (:func:`write_and_publish`,
  :func:`publish_stored`).
- :mod:`sentry.store.catalogue`: the live destination catalogue (:func:`live_catalogue`,
  :class:`CachedCatalogue`).

The verdict path reads no store: it holds the
:class:`~sentry.data_rules.written.ComposedPolicy` a write or
:func:`publish_stored` returned, and asks it for the fired rules' sentences.
"""

from __future__ import annotations

from sentry.store.catalogue import (
    DEFAULT_FAILURE_TTL_SECONDS,
    DEFAULT_TTL_SECONDS,
    CachedCatalogue,
    CatalogueUnavailable,
    live_catalogue,
)
from sentry.store.interfaces import (
    BeforeCommit,
    DestinationStore,
    MayReplace,
    RuleStore,
    check_entries,
    check_writer,
)
from sentry.store.memory import MemoryDestinationStore, MemoryRuleStore
from sentry.store.publish import (
    PublishFailed,
    publish,
    publish_stored,
    republish_if_stale,
    served_policy,
    write_and_publish,
)

__all__ = [
    "DEFAULT_FAILURE_TTL_SECONDS",
    "DEFAULT_TTL_SECONDS",
    "BeforeCommit",
    "CachedCatalogue",
    "CatalogueUnavailable",
    "DestinationStore",
    "MayReplace",
    "MemoryDestinationStore",
    "MemoryRuleStore",
    "PublishFailed",
    "RuleStore",
    "check_entries",
    "check_writer",
    "live_catalogue",
    "publish",
    "publish_stored",
    "republish_if_stale",
    "served_policy",
    "write_and_publish",
]
