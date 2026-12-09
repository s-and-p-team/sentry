"""The classifier's config, loaded as package data from ``sentry.data``.

The reference batch tool (``process_entities_enhanced.py`` in dg's ``classification/``)
loaded its config by CLI file-path argument and called ``sys.exit`` on any read failure.
Here they are plain library loaders over the two files sentry ships in ``sentry.data``
(:data:`sentry.vocabulary.CLASSIFICATION_CONFIG` and :data:`sentry.vocabulary.ENTITY_TABLE`):
no CLI, no ``print``, no ``sys.exit``, no caller-supplied path.

``load_entity_metadata`` returns the metadata keyed by NER **tag**, the detected type of
a **Finding** (never an **Entity**, the interaction participant). The parsed shape
(``regulatory_tags`` as a list, ``is_personalized`` as a bool, ``data_type`` the CSV's
raw ``personID`` / ``operationalID`` / ``data``) is exactly what :mod:`.logic` reads per
finding; :mod:`.logic` maps ``data_type`` to the schema's ``PID`` / ``OPID`` / ``DATA``.
"""

from __future__ import annotations

import csv
import functools
import io
import json
from importlib import resources
from typing import Any

from sentry.vocabulary import CLASSIFICATION_CONFIG, ENTITY_TABLE


def _read(name: str) -> str:
    return (resources.files("sentry.data") / name).read_text(encoding="utf-8")


# Both loaders are memoized for the process lifetime: the files are immutable package
# data, so the per-payload hot path reads them once, not once per payload. Callers must
# treat the returned objects as read-only (the logic in :mod:`.logic` copies the lists
# it derives and never mutates config or metadata).
@functools.lru_cache(maxsize=1)
def load_config() -> dict[str, Any]:
    """The classification config: the identity-bundle patterns and the
    ``PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`` sensitivity hierarchy the
    document-level aggregation ranks against."""
    return json.loads(_read(CLASSIFICATION_CONFIG))


@functools.lru_cache(maxsize=1)
def load_entity_metadata() -> dict[str, dict[str, Any]]:
    """The NER-tag metadata, keyed by TAG.

    Each entry carries the ``domain``, ``data_type``, ``category``, ``regulatory_tags``
    (parsed from the CSV's JSON column into a list; malformed JSON falls back to an empty
    list, as in the reference tool), and ``is_personalized`` (the ``Is Personalized``
    column coerced to a bool).
    """
    metadata: dict[str, dict[str, Any]] = {}
    for row in csv.DictReader(io.StringIO(_read(ENTITY_TABLE))):
        tag = row.get("TAG", "").strip()
        if not tag:
            continue
        regulatory_tags_str = row.get("regulatory_tags", "[]").strip()
        try:
            regulatory_tags = json.loads(regulatory_tags_str)
        except json.JSONDecodeError:
            regulatory_tags = []
        metadata[tag] = {
            "domain": row.get("Domain", "").strip(),
            "data_type": row.get("Data Type", "").strip(),
            "category": row.get("Category", "").strip(),
            "regulatory_tags": regulatory_tags,
            "is_personalized": row.get("Is Personalized", "").strip() == "1",
        }
    return metadata
