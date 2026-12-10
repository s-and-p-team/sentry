"""The P-classification config is loaded as baked-in data (dg #78).

The classifier's config artifacts — the identity-bundle patterns + sensitivity
hierarchy (``classification_config.json``) and the NER-tag metadata
(``EntityTypesForTokenClassification_with_tags.csv``) — ship *inside* the package
so the library is self-contained (dg's ADR-0023: config baked into the image as a unit
with the model). These tests pin that the loaders read the packaged copies with
no caller-supplied file path, and that the CSV metadata parses into the shape the
ported logic consumes (regulatory tags as a list, ``is_personalized`` as a bool).
"""

from __future__ import annotations

from sentry.classification import config


def test_load_config_returns_bundle_patterns_and_hierarchy() -> None:
    """``load_config`` reads the baked-in classification config with no path arg
    and exposes the identity-bundle patterns and the sensitivity hierarchy the
    document-level aggregation ranks against."""
    cfg = config.load_config()

    assert cfg["classification_hierarchy"] == [
        "PUBLIC",
        "INTERNAL",
        "CONFIDENTIAL",
        "RESTRICTED",
    ]
    pattern_names = {p["name"] for p in cfg["identity_bundle_patterns"]}
    assert {"name_ssn", "name_email"}.issubset(pattern_names)


def test_load_entity_metadata_parses_tags_into_the_logic_shape() -> None:
    """``load_entity_metadata`` reads the baked-in NER-tag CSV keyed by TAG, with
    ``regulatory_tags`` parsed from its JSON column into a list and
    ``is_personalized`` coerced to a bool — the shape the ported classification
    logic reads per **Finding**."""
    meta = config.load_entity_metadata()

    ssn = meta["SSN"]
    assert ssn["domain"] == "person"
    assert ssn["data_type"] == "personID"
    assert ssn["regulatory_tags"] == ["PII"]
    assert ssn["is_personalized"] is True

    # A CREDENTIALS-tagged entity keeps both of its regulatory tags.
    assert meta["PW"]["regulatory_tags"] == ["PI", "CREDENTIALS"]


def _clear_entity_caches() -> None:
    from sentry import vocabulary

    for name in ("_entity_table", "_entity_rows"):
        cached = getattr(vocabulary, name, None)
        if cached is not None:
            cached.cache_clear()
    config.load_entity_metadata.cache_clear()


def test_entity_metadata_is_the_vocabularys_parse_and_survives_short_rows(monkeypatch) -> None:
    """The metadata comes from the vocabulary's one parse of the table (never a second
    parser of its own), and a row shorter than the header (``csv`` gives ``None`` for its
    missing cells) is read as empty cells, not an ``AttributeError``."""
    from sentry import vocabulary

    real = vocabulary._text
    header = real(vocabulary.ENTITY_TABLE).splitlines()[0]
    table = "\n".join(
        [
            header,
            'Short Thing,SHORT,person.contact,person,data,PII,"[""PII""]",,,1',  # ends after Is Personalized
            "Shorter Thing,SHORTER,person.contact",  # no Data Type, no regulatory_tags, nothing after
        ]
    )
    monkeypatch.setattr(vocabulary, "_text", lambda name: table if name == vocabulary.ENTITY_TABLE else real(name))
    _clear_entity_caches()
    try:
        meta = config.load_entity_metadata()
        served = vocabulary.entity_types()["entity_types"]
    finally:
        monkeypatch.undo()
        _clear_entity_caches()
    assert meta == {
        "SHORT": {
            "domain": "person",
            "data_type": "data",
            "category": "person.contact",
            "regulatory_tags": ["PII"],
            "is_personalized": True,
        },
        "SHORTER": {
            "domain": "",
            "data_type": "",
            "category": "person.contact",
            "regulatory_tags": [],
            "is_personalized": False,
        },
    }
    assert [row["tag"] for row in served] == ["SHORT", "SHORTER"]
    assert "is_personalized" not in served[0]


def test_the_config_is_the_vocabularys_parse_read_once(monkeypatch) -> None:
    """Review round 3: ``load_config`` re-read and re-parsed the file itself. It is the
    vocabulary's one parse (:func:`sentry.vocabulary.classification_config`), memoised."""
    from sentry import vocabulary

    real = vocabulary._text
    reads = []

    def text(name):
        if name == vocabulary.CLASSIFICATION_CONFIG:
            reads.append(name)
            return '{"classification_hierarchy": ["PUBLIC"], "identity_bundle_patterns": []}'
        return real(name)

    monkeypatch.setattr(vocabulary, "_text", text)
    vocabulary._json.cache_clear()
    config.load_config.cache_clear()
    try:
        first, second = config.load_config(), config.load_config()
        served = vocabulary.classification_config()
    finally:
        monkeypatch.undo()
        vocabulary._json.cache_clear()
        config.load_config.cache_clear()
    assert first == served == {"classification_hierarchy": ["PUBLIC"], "identity_bundle_patterns": []}
    assert second is first and reads == [vocabulary.CLASSIFICATION_CONFIG]
