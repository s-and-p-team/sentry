"""The OPA input schema's validator for the input-builder tests.

dg's ``schema/opa_input.schema.json``, copied as a test fixture like
``opa_output.schema.json``: it describes what :func:`sentry.data_rules.opa_input.build_opa_input`
emits and shares ``policy.schema.json``'s ``$defs`` (sentry's, :func:`sentry.vocabulary.schema`).
"""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from sentry import vocabulary

_OPA_INPUT_SCHEMA = Path(__file__).parent / "fixtures" / "opa_input.schema.json"


def opa_input_validator() -> Draft202012Validator:
    opa_input_schema = json.loads(_OPA_INPUT_SCHEMA.read_text(encoding="utf-8"))
    registry = Registry().with_resource("policy.schema.json", Resource.from_contents(vocabulary.schema()))
    return Draft202012Validator(opa_input_schema, registry=registry)
