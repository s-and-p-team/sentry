"""``compile.compile_bundle(path)``: the one sanctioned way to put a
catalog other than the shipped one in front of OPA (dg's live tier's
``tests/live/catalog_e2e.json`` through dg's ``deploy/create-opa-configmap.sh``).

The path form must be the same compiler and the same schema check as the
production default — a catalog that would be rejected as the shipped file
must be rejected here too — and the shipped file through the path form
must produce byte-for-byte the bundle the default produces.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

import sentry.data
from sentry import vocabulary
from sentry.data_rules import compile

_SHIPPED = Path(sentry.data.__file__).parent / vocabulary.SHIPPED_RULES


def test_shipped_path_equals_default() -> None:
    assert compile.compile_bundle(_SHIPPED) == compile.compile_bundle()


def test_path_form_is_not_memoized(tmp_path: Path) -> None:
    policy = json.loads(_SHIPPED.read_text(encoding="utf-8"))
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(json.dumps(policy), encoding="utf-8")
    policy["rules"] = policy["rules"][:1]
    b.write_text(json.dumps(policy), encoding="utf-8")
    assert compile.compile_bundle(a) != compile.compile_bundle(b)
    assert "DG-004" in compile.compile_bundle(a)
    assert "DG-004" not in compile.compile_bundle(b)


def test_schema_invalid_catalog_is_rejected(tmp_path: Path) -> None:
    policy = json.loads(_SHIPPED.read_text(encoding="utf-8"))
    policy["rules"][0]["rule_decision"]["risk_level"] = "bogus"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(policy), encoding="utf-8")
    with pytest.raises(jsonschema.ValidationError):
        compile.compile_bundle(bad)


def test_missing_catalog_raises() -> None:
    with pytest.raises(FileNotFoundError):
        compile.compile_bundle("/nonexistent/catalog.json")


# --- an operator's catalogue cannot state a rule's origin (dg#433 overnight r1, 1) -----------


def _stating(tmp_path: Path, origin: str) -> Path:
    """The shipped catalogue with its first rule stating *origin*, as a file."""
    policy = json.loads(_SHIPPED.read_text(encoding="utf-8"))
    policy["rules"][0]["rule_id"] = "agent/team1:" + "q" * 180 + "/R1"
    policy["rules"][0]["rule_origin"] = origin
    path = tmp_path / f"{origin}.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    return path


def test_a_catalogue_stating_a_written_origin_is_refused(tmp_path: Path) -> None:
    with pytest.raises(jsonschema.ValidationError, match=r"rules/0/rule_origin: an operator's catalogue") as refused:
        compile.compile_bundle(_stating(tmp_path, "written"))
    assert list(refused.value.path) == ["rules", 0, "rule_origin"]
    policy = json.loads(_stating(tmp_path, "written").read_text(encoding="utf-8"))
    with pytest.raises(jsonschema.ValidationError, match="rule_origin"):
        compile.compile_catalogue(policy)


def test_a_catalogue_stating_the_operator_origin_compiles(tmp_path: Path) -> None:
    rego = compile.compile_bundle(_stating(tmp_path, "operator"))
    assert "_rule_origins := {}" in rego
    assert compile.compile_catalogue(json.loads(_SHIPPED.read_text(encoding="utf-8"))) == compile.compile_bundle()


def test_a_catalogue_whose_root_is_not_an_object_is_refused_before_any_coercion(tmp_path: Path) -> None:
    """dg#433 review 3: a top-level array of the envelope's key/value pairs would convert to the object it lists and
    compile as it, while the file published beside the module stayed an array. Refused by compile_catalogue,
    compile_bundle and load_rules_source alike."""
    from sentry.data_rules import catalog

    pairs = list(json.loads(_SHIPPED.read_text(encoding="utf-8")).items())
    with pytest.raises(jsonschema.ValidationError, match="the catalogue's root is a JSON array, not an object"):
        compile.compile_catalogue(pairs)
    path = tmp_path / "pairs.json"
    path.write_text(json.dumps(pairs), encoding="utf-8")
    with pytest.raises(jsonschema.ValidationError, match="root is a JSON array"):
        compile.compile_bundle(path)
    with pytest.raises(jsonschema.ValidationError, match="root is a JSON array"):
        catalog.load_rules_source(path)
    with pytest.raises(jsonschema.ValidationError, match="root is a JSON string"):
        compile.compile_catalogue("rules")
