"""The classifier's config, loaded as package data from ``sentry.data``.

The reference batch tool (``process_entities_enhanced.py`` in dg's ``classification/``)
loaded its config by CLI file-path argument and called ``sys.exit`` on any read failure.
Here they are plain library loaders over the two files sentry ships in ``sentry.data``,
through the vocabulary's own parse of each (:func:`sentry.vocabulary.classification_config`
and :func:`sentry.vocabulary.entity_records`): no CLI, no
``print``, no ``sys.exit``, no caller-supplied path.

``load_entity_metadata`` returns the metadata keyed by NER **tag**, the detected type of
a **Finding** (never an **Entity**, the interaction participant). The parsed shape
(``regulatory_tags`` as a list, ``is_personalized`` as a bool, ``data_type`` the CSV's
raw ``personID`` / ``operationalID`` / ``data``) is exactly what :mod:`.logic` reads per
finding; :mod:`.logic` maps ``data_type`` to the schema's ``PID`` / ``OPID`` / ``DATA``.
"""

from __future__ import annotations

import functools
from typing import Any

from sentry import vocabulary


# Both loaders are memoized for the process lifetime: the files are immutable package
# data, so the per-payload hot path reads them once, not once per payload. Callers must
# treat the returned objects as read-only (the logic in :mod:`.logic` copies the lists
# it derives and never mutates config or metadata).
@functools.lru_cache(maxsize=1)
def load_config() -> dict[str, Any]:
    """The classification config: the identity-bundle patterns and the
    ``PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`` sensitivity hierarchy the
    document-level aggregation ranks against. The vocabulary's one parse of
    :data:`sentry.vocabulary.CLASSIFICATION_CONFIG` (:func:`sentry.vocabulary.classification_config`,
    a copy of it), never a second read of the file."""
    return vocabulary.classification_config()


@functools.lru_cache(maxsize=1)
def load_entity_metadata() -> dict[str, dict[str, Any]]:
    """The NER-tag metadata, keyed by TAG (a tag listed twice: its last row).

    Derived from the vocabulary's one parse of the entity table
    (:func:`sentry.vocabulary.entity_records`), never a second parser. Each entry carries
    the ``domain``, ``data_type``, ``category``, ``regulatory_tags`` (parsed from the CSV's
    JSON column into a list; malformed JSON falls back to an empty list, as in the
    reference tool), and ``is_personalized`` (the ``Is Personalized`` column coerced to a
    bool). A cell a short row lacks reads as empty.
    """
    return {
        record["tag"]: {
            "domain": record["domain"],
            "data_type": record["data_type"],
            "category": record["category"],
            "regulatory_tags": record["regulatory_tags"],
            "is_personalized": record["is_personalized"],
        }
        for record in vocabulary.entity_records()
    }
