"""Unit tests for reading dg's rule vocabulary (``fetch_dg_vocabulary``): dg's rule schema and its
entity list, each from a path or a URL (a fake dg on 127.0.0.1), checked against each other."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentry.policy_split.dg_vocabulary import DgVocabularyUnavailable, fetch_dg_vocabulary, shipped_vocabulary
from tests.policy_split.vocabulary import ENTITIES_CSV, SCHEMA, VOCABULARY


@pytest.fixture
def files(tmp_path):
    schema, entities = tmp_path / "policy.schema.json", tmp_path / "entities.csv"
    schema.write_text(json.dumps(SCHEMA))
    entities.write_text(ENTITIES_CSV)
    return schema, entities


@pytest.fixture
def dg() -> Iterator[tuple[str, dict]]:
    """A fake dg serving the schema and the entity list; ``answers`` maps a path to (status, body)."""
    box: dict = {
        "answers": {"/schema": (200, json.dumps(SCHEMA).encode()), "/entities": (200, ENTITIES_CSV.encode())},
        "headers": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server's name
            box["headers"].append(dict(self.headers))
            status, body = box["answers"].get(self.path, (404, b"not found"))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", box
    finally:
        server.shutdown()
        server.server_close()


def test_the_vocabulary_is_read_from_paths(files):
    schema, entities = files
    vocabulary = fetch_dg_vocabulary(str(schema), str(entities))
    assert vocabulary == VOCABULARY
    assert [e.tag for e in vocabulary.entities] == ["EMAIL", "PHONE", "SSN", "PCN", "CVV", "MRN"]
    (email,) = [e for e in vocabulary.entities if e.tag == "EMAIL"]
    assert (email.name, email.category, email.regulatory_tags) == ("Email", "person.contact", ("PII",))


def test_the_vocabulary_is_read_from_urls_with_the_token(dg):
    url, box = dg
    assert fetch_dg_vocabulary(f"{url}/schema", f"{url}/entities", token="t0ken") == VOCABULARY
    assert [h["Authorization"] for h in box["headers"]] == ["Bearer t0ken", "Bearer t0ken"]


def test_the_token_is_never_sent_to_a_url_over_plain_http(files):
    _, entities = files
    with pytest.raises(DgVocabularyUnavailable, match="only over https"):
        fetch_dg_vocabulary("http://dg.invalid:8080/schema", str(entities), token="t0ken")


def test_each_fields_values_are_the_schemas_enum_without_its_blank():
    assert VOCABULARY.enum("regulatory_tags") == ["PII", "PHI", "PCI", "CREDENTIALS", "PI"]
    assert VOCABULARY.enum("data_destination_trust_level_category") == ["TRUSTED", "UNTRUSTED"]
    assert "" not in VOCABULARY.enum("list_of_entities")


def test_a_destinations_categories_are_those_a_destination_has():
    """``local`` and ``unknown`` are ``dataCategoryValues`` no destination has: the write refuses
    them in a rule's conditions, so the split is never offered them."""
    assert VOCABULARY.enum("data_destination_categories") == ["internal", "external", "public"]
    assert VOCABULARY.for_prompt()["data_destination_categories"] == ["internal", "external", "public"]
    shipped = shipped_vocabulary()
    assert shipped.enum("data_destination_categories") == ["internal", "external", "public"]


def test_the_prompt_is_given_the_schemas_values_and_the_entity_list():
    shown = VOCABULARY.for_prompt()
    assert shown["regulatory_tags"]["PCI"] == {"entity_types": ["PCN", "CVV"]}
    assert shown["entity_categories"]["person.contact"] == ["EMAIL", "PHONE"]
    assert shown["entity_types"]["EMAIL"] == "Email (person.contact; PII): HomeEmailAddress, EmployeeWorkplaceEmail"
    assert shown["data_destination_types"] == ["github", "slack", "external_llm", "unknown"]
    assert shown["classification_level"] == ["RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC"]


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda s, e: (s, e.replace(",EMAIL,", ",EMAIL2,")), "EMAIL2 is not an entityTypeValues"),
        (lambda s, e: (s, e.replace("person.govID", "person.gov")), "category 'person.gov'"),
        (lambda s, e: (s, e.replace('[""PI"", ""PCI""]', '[""PCI"", ""HIPAA""]')), "not all regulatoryTagsValues"),
        (
            lambda s, e: ({**s, "$defs": {k: v for k, v in s["$defs"].items() if k != "trustLevelValues"}}, e),
            "no enum trustLevelValues",
        ),
        (lambda s, e: ({"$defs": {}}, e), "no \\$defs/rule"),
        (lambda s, e: (s, "a,b\n1,2\n"), "columns"),
    ],
)
def test_a_schema_and_an_entity_list_that_disagree_are_no_vocabulary(tmp_path, change, match):
    schema, entities = change(json.loads(json.dumps(SCHEMA)), ENTITIES_CSV)
    (tmp_path / "s.json").write_text(json.dumps(schema))
    (tmp_path / "e.csv").write_text(entities)
    with pytest.raises(DgVocabularyUnavailable, match=match):
        fetch_dg_vocabulary(str(tmp_path / "s.json"), str(tmp_path / "e.csv"))


def test_what_cannot_be_read_is_no_vocabulary(tmp_path, files, dg):
    schema, entities = files
    with pytest.raises(DgVocabularyUnavailable, match="cannot be read"):
        fetch_dg_vocabulary(str(tmp_path / "missing.json"), str(entities))
    (tmp_path / "bad.json").write_text("{")
    with pytest.raises(DgVocabularyUnavailable, match="not JSON"):
        fetch_dg_vocabulary(str(tmp_path / "bad.json"), str(entities))
    url, box = dg
    box["answers"]["/schema"] = (503, b"busy")
    with pytest.raises(DgVocabularyUnavailable, match="answered 503"):
        fetch_dg_vocabulary(f"{url}/schema", f"{url}/entities")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(DgVocabularyUnavailable, match="unreachable"):
        fetch_dg_vocabulary(f"http://127.0.0.1:{port}/schema", str(entities), timeout=2)


def _as_dg_json(csv_text: str) -> bytes:
    """The entity list in the JSON form dg serves at ``GET /risk/rules/entity-types``."""
    import csv as _csv
    import io as _io

    rows = list(_csv.DictReader(_io.StringIO(csv_text)))
    return json.dumps(
        {
            "entity_types": [
                {
                    "tag": r["TAG"],
                    "entity_type": r["Entity Type"],
                    "category": r["Category"],
                    "regulatory_tags": json.loads(r["regulatory_tags"] or "[]"),
                    "description": r.get("Entity type description", ""),
                    "detail": "",
                }
                for r in rows
            ]
        }
    ).encode()


def test_dgs_json_entity_list_gives_the_same_entity_types_as_its_csv(dg):
    url, box = dg
    box["answers"]["/entities"] = (200, _as_dg_json(ENTITIES_CSV))
    vocabulary = fetch_dg_vocabulary(f"{url}/schema", f"{url}/entities")
    assert [(e.tag, e.name, e.category, e.regulatory_tags) for e in vocabulary.entities] == [
        (e.tag, e.name, e.category, e.regulatory_tags) for e in VOCABULARY.entities
    ]


def test_json_without_an_entity_types_list_is_no_vocabulary(dg):
    url, box = dg
    box["answers"]["/entities"] = (200, b'{"items": []}')
    with pytest.raises(DgVocabularyUnavailable, match="no entity_types list"):
        fetch_dg_vocabulary(f"{url}/schema", f"{url}/entities")


# --- sentry's own copy, read in-process ---------------------------------------------------------


def test_the_shipped_vocabulary_is_the_one_read_from_sentrys_files():
    """The split's default reads the raw files in-process: the same vocabulary, and the same digest,
    as reading those files by path, so the LLM is shown what it was shown from dg's files."""
    from importlib import resources

    from sentry.policy_split import shipped_vocabulary
    from sentry.vocabulary import ENTITY_TABLE, POLICY_SCHEMA

    data = resources.files("sentry.data")
    by_path = fetch_dg_vocabulary(str(data / POLICY_SCHEMA), str(data / ENTITY_TABLE))
    shipped = shipped_vocabulary()
    assert shipped == by_path and shipped.digest == by_path.digest != ""


def test_the_shipped_vocabulary_is_built_once():
    """Review round 7, finding 10: each split rebuilt it (the schema parsed, the entity list
    read and checked, the digest hashed, the rule validator built). It is frozen: one per process."""
    from sentry.policy_split import shipped_vocabulary

    first = shipped_vocabulary()
    assert shipped_vocabulary() is first
    assert first.rule_validator is shipped_vocabulary().rule_validator


def test_the_shipped_vocabulary_keeps_the_entity_lists_aliases_and_agrees_with_sentrys_table():
    from sentry import vocabulary
    from sentry.policy_split import shipped_vocabulary

    shipped = shipped_vocabulary()
    (address,) = [e for e in shipped.entities if e.tag == "ADDRESS"]
    assert address.covers == "Home Address, Work address", "the CSV's alias column, which the JSON form lacks"
    table = vocabulary.entity_types()["entity_types"]
    assert [(e.tag, e.name, e.category, list(e.regulatory_tags)) for e in shipped.entities] == [
        (t["tag"], t["entity_type"], t["category"], t["regulatory_tags"]) for t in table
    ]
    assert shipped.schema == vocabulary.schema()
