"""dg's contracts, as sentry ships them: the rule schema, the entity table and the catalogues.

Both components read these: dg compiles and enforces rules in the schema's shape and
classifies payloads with the entity table; aiac's policy split writes rules in that shape
from the same entity types. Owning one copy here means the two can never read them
differently.

Each function returns a fresh copy, so a caller may change what it gets without changing
what the next caller sees. The files are parsed once per process.

- :func:`schema`: ``policy.schema.json`` (JSON Schema 2020-12), including the fields of a
  rule written from text (``source_text``, ``unless``).
- :func:`entity_types`: the entity table in the shape dg serves at
  ``GET /risk/rules/entity-types``.
- :func:`shipped_rules`: the shipped rule catalogue ``rules_source.json``, the whole
  envelope (``policy_id``, ``version``, ``rules``, ...), a valid instance of the schema.
- :func:`operator_destinations`: the operator's destination catalogue ``destinations.json``
  (``{"description", "entries": [{host_pattern, data_destination_types, ...}]}``).
- :func:`classification_config`: the classifier's ``classification_config.json``
  (``identity_bundle_patterns``, ``classification_hierarchy``).

Only the standard library is imported here.
"""

from __future__ import annotations

import copy
import csv
import functools
import io
import json
from importlib import resources
from typing import Any

__all__ = [
    "CLASSIFICATION_CONFIG",
    "ENTITY_TABLE",
    "OPERATOR_DESTINATIONS",
    "POLICY_SCHEMA",
    "SHIPPED_RULES",
    "classification_config",
    "entity_types",
    "operator_destinations",
    "schema",
    "shipped_rules",
]

# The file names under ``sentry/data/``, as dg names them. A reader that needs the raw
# file (for example the classifier's CSV loader) opens
# ``importlib.resources.files("sentry.data") / ENTITY_TABLE``.
POLICY_SCHEMA = "policy.schema.json"
SHIPPED_RULES = "rules_source.json"
OPERATOR_DESTINATIONS = "destinations.json"
ENTITY_TABLE = "EntityTypesForTokenClassification_with_tags.csv"
CLASSIFICATION_CONFIG = "classification_config.json"


def _text(name: str) -> str:
    return (resources.files("sentry.data") / name).read_text(encoding="utf-8")


@functools.cache
def _json(name: str) -> Any:
    return json.loads(_text(name))


@functools.cache
def _entity_rows() -> list[dict[str, Any]]:
    """The entity table, one object per ``TAG``, parsed as dg's ``/risk/rules/entity-types``
    route parses it: blank tags are skipped and an unparsable ``regulatory_tags`` cell is
    an empty list."""
    out = []
    for row in csv.DictReader(io.StringIO(_text(ENTITY_TABLE))):
        tag = (row.get("TAG") or "").strip()
        if not tag:
            continue
        try:
            tags = json.loads((row.get("regulatory_tags") or "[]").strip() or "[]")
        except json.JSONDecodeError:
            tags = []
        out.append(
            {
                "tag": tag,
                "entity_type": (row.get("Entity Type") or "").strip(),
                "category": (row.get("Category") or "").strip(),
                "domain": (row.get("Domain") or "").strip(),
                "data_type": (row.get("Data Type") or "").strip(),
                "regulatory_tags": tags,
                "description": (row.get("Entity type description") or "").strip(),
                "detail": (row.get("Description") or "").strip(),
            }
        )
    return out


def schema() -> dict[str, Any]:
    """dg's rule schema, ``policy.schema.json``."""
    return copy.deepcopy(_json(POLICY_SCHEMA))


def entity_types() -> dict[str, list[dict[str, Any]]]:
    """The entity table as dg serves it at ``GET /risk/rules/entity-types``:
    ``{"entity_types": [{tag, entity_type, category, domain, data_type, regulatory_tags,
    description, detail}]}``, in the table's order."""
    return {"entity_types": copy.deepcopy(_entity_rows())}


def shipped_rules() -> dict[str, Any]:
    """The shipped rule catalogue, ``rules_source.json``: the whole envelope, not only
    its ``rules``."""
    return copy.deepcopy(_json(SHIPPED_RULES))


def operator_destinations() -> dict[str, Any]:
    """The operator's destination catalogue, ``destinations.json``."""
    return copy.deepcopy(_json(OPERATOR_DESTINATIONS))


def classification_config() -> dict[str, Any]:
    """The classifier's configuration, ``classification_config.json``."""
    return copy.deepcopy(_json(CLASSIFICATION_CONFIG))
