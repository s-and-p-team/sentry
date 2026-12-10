"""sentry's ``build_opa_input`` builds the inputs dg's did.

``fixtures/dg_engine_inputs.json`` holds dg's ``build_opa_input`` outputs for the OPA
tests' cases, frozen from dg by #9 (``lab-data-governance`` branch ``sentry_refactor``).
The OPA tests now build their inputs with sentry's builder (``_engine_inputs.py``); this
checks, offline, that each one is dg's, so the rossoctl path and the DAM path hand OPA the
same input for the same evidence. Once dg builds its inputs with sentry's (#13), the
frozen file has done its job and may go.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.data_rules._engine_inputs import ENGINE_INPUTS, engine_input

DG_ENGINE_INPUTS = json.loads((Path(__file__).parent / "fixtures" / "dg_engine_inputs.json").read_text("utf-8"))


def test_every_frozen_input_has_a_builder():
    assert sorted(ENGINE_INPUTS) == sorted(DG_ENGINE_INPUTS)


def _with_inherited_categories(name: str, built: dict) -> dict:
    """dg's frozen input with what sentry adds on purpose: each inherited entity's fields
    from the entity table, its domain, category and data type (review round 11, finding 9,
    and round 13, finding 1: dg's builder leaves them out, and a rule naming one never fired
    on an inherited label). The inherited item is the request flow's last one, the item
    :func:`sentry.data_rules.labels.data_item` adds."""
    from sentry.data_rules.labels import table_fields

    if name != "leg_request_inherited_pii":
        return built
    out = json.loads(json.dumps(built))
    inherited = out["flows"]["request"]["data_items"][-1]
    for entity in inherited["entities"]:
        for field, value in table_fields(entity["entity_type"]).items():
            entity.setdefault(field, value)
    return out


@pytest.mark.parametrize("name", sorted(DG_ENGINE_INPUTS))
def test_sentrys_builder_builds_dgs_input(name):
    assert engine_input(name) == _with_inherited_categories(name, DG_ENGINE_INPUTS[name])


def test_the_one_divergence_from_dg_is_the_inherited_entities_table_fields():
    name = "leg_request_inherited_pii"
    assert engine_input(name) != DG_ENGINE_INPUTS[name]
    (entity,) = engine_input(name)["flows"]["request"]["data_items"][-1]["entities"]
    assert entity["entity_type"] == "SSN" and entity["category"] == "person.govID"
    assert entity["domain"] == "person" and entity["data_type"] == "PID"
