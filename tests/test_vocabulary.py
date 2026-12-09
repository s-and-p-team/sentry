"""dg's contracts as sentry ships them: read through ``sentry.vocabulary``, and held to each other.

The entity table and the rule schema are two files that must agree: a tag, category,
domain or regulatory tag of the table that the schema does not name is a rule nobody can
write, or a label no rule can match. These tests make that disagreement a test failure
rather than a deploy-time surprise.
"""

from __future__ import annotations

import ast
from importlib import resources

import jsonschema
import pytest
from jsonschema import Draft202012Validator

from sentry import severity, vocabulary

# The schema describes ``data_type`` with the classifier's codes (PID, OPID, DATA); the
# entity table writes the long form. The schema's own description of
# ``$defs/dataTypeValues`` names the pairs, and dg's classification logic maps them.
_DATA_TYPE_CODES = {"personID": "PID", "operationalID": "OPID", "data": "DATA"}


def _enum(name: str) -> set[str]:
    """A ``$defs`` enum of the schema, without the empty-string placeholder."""
    return set(vocabulary.schema()["$defs"][name]["enum"]) - {""}


def _entities() -> list[dict]:
    return vocabulary.entity_types()["entity_types"]


# --- package data -----------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        vocabulary.POLICY_SCHEMA,
        vocabulary.SHIPPED_RULES,
        vocabulary.OPERATOR_DESTINATIONS,
        vocabulary.ENTITY_TABLE,
        vocabulary.CLASSIFICATION_CONFIG,
    ],
)
def test_each_contract_is_package_data(name: str) -> None:
    assert (resources.files("sentry.data") / name).is_file()


def test_vocabulary_imports_only_the_standard_library() -> None:
    source = (resources.files("sentry") / "vocabulary.py").read_text(encoding="utf-8")
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "copy", "csv", "functools", "io", "json", "importlib", "typing"}


# --- the schema -------------------------------------------------------------


def test_schema_is_a_valid_2020_12_schema() -> None:
    Draft202012Validator.check_schema(vocabulary.schema())


def test_schema_has_the_fields_of_a_rule_written_from_text() -> None:
    rule = vocabulary.schema()["$defs"]["rule"]["properties"]
    assert {"source_text", "unless"} <= set(rule)


# --- the entity table, held to the schema's enums ----------------------------


def test_entity_types_is_the_shape_dg_serves() -> None:
    doc = vocabulary.entity_types()
    assert set(doc) == {"entity_types"}
    keys = {"tag", "entity_type", "category", "domain", "data_type", "regulatory_tags", "description", "detail"}
    assert doc["entity_types"]
    for item in doc["entity_types"]:
        assert set(item) == keys
        assert isinstance(item["regulatory_tags"], list)


def test_entity_types_has_one_entry_per_tag() -> None:
    tags = [e["tag"] for e in _entities()]
    assert len(tags) == len(set(tags)) == 78
    assert "" not in tags


def test_every_entity_tag_is_a_schema_entity_type() -> None:
    allowed = _enum("entityTypeValues")
    assert sorted(e["tag"] for e in _entities() if e["tag"] not in allowed) == []


def test_every_entity_category_is_a_schema_category() -> None:
    allowed = _enum("categoryValues")
    assert sorted({(e["tag"], e["category"]) for e in _entities() if e["category"] not in allowed}) == []


def test_every_regulatory_tag_is_a_schema_regulatory_tag() -> None:
    allowed = _enum("regulatoryTagsValues")
    bad = sorted((e["tag"], t) for e in _entities() for t in e["regulatory_tags"] if t not in allowed)
    assert bad == []


def test_every_entity_domain_is_a_schema_domain() -> None:
    allowed = _enum("domainValues")
    assert sorted((e["tag"], e["domain"]) for e in _entities() if e["domain"] not in allowed) == []


def test_every_entity_data_type_maps_to_a_schema_data_type() -> None:
    allowed = _enum("dataTypeValues")
    bad = sorted((e["tag"], e["data_type"]) for e in _entities() if _DATA_TYPE_CODES.get(e["data_type"]) not in allowed)
    assert bad == []


def test_every_schema_entity_type_is_in_the_table() -> None:
    """The other direction: the schema names no entity type the classifier cannot produce."""
    assert _enum("entityTypeValues") - {e["tag"] for e in _entities()} == set()


def test_every_entity_carries_a_regulatory_tag() -> None:
    assert [e["tag"] for e in _entities() if not e["regulatory_tags"]] == []


# --- the shipped rule catalogue ---------------------------------------------


def test_shipped_rules_conform_to_the_schema() -> None:
    validator = Draft202012Validator(vocabulary.schema())
    errors = sorted(validator.iter_errors(vocabulary.shipped_rules()), key=lambda e: list(e.absolute_path))
    assert [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errors] == []


def test_shipped_rules_is_the_whole_envelope() -> None:
    doc = vocabulary.shipped_rules()
    assert {"policy_id", "version", "status", "rule_combining_mode", "rules"} <= set(doc)
    assert [r["rule_id"] for r in doc["rules"]][:2] == ["DG-001", "DG-002"]


def test_validator_rejects_a_rule_with_a_stray_key() -> None:
    """Negative control: the schema is enforced, so the conformance test above means something."""
    bad = vocabulary.shipped_rules()
    bad["rules"][0]["conditions"] = []
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad, schema=vocabulary.schema())


# --- the operator's destination catalogue ------------------------------------


def test_operator_destinations_are_in_the_schema_vocabulary() -> None:
    doc = vocabulary.operator_destinations()
    assert doc["entries"]
    categories = _enum("dataCategoryValues")
    trust_levels = _enum("trustLevelValues")
    types = _enum("dataDestinationTypeValues")
    for entry in doc["entries"]:
        assert entry["host_pattern"]
        assert entry["data_destination_category"] in categories, entry
        assert entry["data_destination_trust_level"] in trust_levels, entry
        assert set(entry["data_destination_types"]) <= types, entry


# --- the classifier's config -------------------------------------------------


def test_classification_config_names_only_known_entity_types() -> None:
    config = vocabulary.classification_config()
    assert {"identity_bundle_patterns", "classification_hierarchy"} <= set(config)
    tags = {e["tag"] for e in _entities()}
    for pattern in config["identity_bundle_patterns"]:
        assert set(pattern["entities"]) <= tags, pattern["name"]


# --- each call returns a fresh copy -----------------------------------------


@pytest.mark.parametrize(
    "read",
    [
        vocabulary.schema,
        vocabulary.entity_types,
        vocabulary.shipped_rules,
        vocabulary.operator_destinations,
        vocabulary.classification_config,
    ],
)
def test_a_caller_cannot_change_what_the_next_caller_reads(read) -> None:
    first = read()
    first.clear()
    assert read() != {}


def test_changing_a_nested_value_does_not_leak() -> None:
    _entities()[0]["regulatory_tags"].append("BOGUS")
    assert "BOGUS" not in _entities()[0]["regulatory_tags"]


# --- the severity orders hold the schema's names ------------------------------


def test_risk_order_is_the_schema_vocabulary() -> None:
    assert set(severity.RISK_LEVEL_ORDER) == _enum("riskLevelValues")
    assert len(severity.RISK_LEVEL_ORDER) == len(set(severity.RISK_LEVEL_ORDER))


def test_enforcement_order_is_the_schema_vocabulary() -> None:
    assert set(severity.ENFORCEMENT_ORDER) == _enum("enforcementTypeValues")
    assert len(severity.ENFORCEMENT_ORDER) == len(set(severity.ENFORCEMENT_ORDER))
