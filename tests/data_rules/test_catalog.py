"""Tests for ``sentry.data_rules.catalog``, moved from dg (dg issue #107, PRD §6.5/§8.4).

Covers the read-only rule-catalog serving layer over the shipped
``rules_source.json``: the memoized raw loader, the §6.5 flattened
``list_rules``/``get_rule`` views, FR-DAS-061 category counts, and the
manual ``reload()`` path. No Postgres involved.

Fixture-backed tests pass a committed file under ``tests/data_rules/fixtures/``
as ``source``: the catalogue's path is a parameter (dg reads its
``RISK_RULES_SOURCE`` setting and passes it in), so nothing is patched.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sentry import vocabulary
from sentry.data_rules import catalog
from sentry.severity import ENFORCEMENT_ORDER, RISK_LEVEL_ORDER

_FIXTURES = Path(__file__).parent / "fixtures"
_VARIED = _FIXTURES / "catalog_varied.json"


@pytest.fixture(autouse=True)
def _reset_cache():
    """Every test starts and ends with a clean memo, regardless of outcome."""
    catalog.reload()
    yield
    catalog.reload()


# --- loading the real shipped file ------------------------------------------


def test_load_rules_source_reads_shipped_file():
    source = catalog.load_rules_source()
    assert source["policy_id"] == "data-governance-v1"
    assert isinstance(source["rules"], list)
    assert len(source["rules"]) > 0


def test_bundle_version_matches_shipped_file():
    assert catalog.bundle_version() == "1.0.0"


# --- list_rules(): flattening to the §6.5 serving shape ---------------------

_SIX_FIVE_KEYS = {
    "rule_id",
    "rule_name",
    "categories",
    "risk_level",
    "enforcement",
    "explanation",
    # Match criteria are structural fields (schema/policy.schema.json permits
    # no `conditions` array); a field's presence is the predicate.
    "event_type",
    "data_items",
    "data_destinations",
    "allowed_actions",
    "rule_sources",
}


def test_list_rules_returns_all_shipped_rules():
    rules = catalog.list_rules()
    assert [r["rule_id"] for r in rules] == ["DG-001", "DG-002", "DG-004"]


def test_list_rules_every_entry_has_six_five_shape():
    for rule in catalog.list_rules():
        assert set(rule.keys()) == _SIX_FIVE_KEYS


def test_list_rules_flattens_rule_decision_fields():
    dg001 = next(r for r in catalog.list_rules() if r["rule_id"] == "DG-001")
    assert dg001["risk_level"] == "critical"
    assert dg001["enforcement"] == "block"
    assert dg001["allowed_actions"] == ["redact"]
    assert "PII" in dg001["explanation"]


def test_list_rules_flattens_rule_categories():
    dg001 = next(r for r in catalog.list_rules() if r["rule_id"] == "DG-001")
    assert dg001["categories"] == ["data_exfiltration", "pii_exposure"]


def test_list_rules_preserves_file_order():
    rules = catalog.list_rules()
    assert [r["rule_id"] for r in rules] == sorted(r["rule_id"] for r in rules)


# --- get_rule(): single lookup -----------------------------------------------


def test_get_rule_hit_returns_flattened_rule():
    rule = catalog.get_rule("DG-002")
    assert rule is not None
    assert rule["rule_name"] == "phi_to_untrusted_external"
    assert rule["risk_level"] == "critical"


def test_get_rule_miss_returns_none():
    assert catalog.get_rule("DG-999") is None


def test_get_rule_lookup_is_case_sensitive():
    assert catalog.get_rule("dg-001") is None


# --- category_counts(): FR-DAS-061 -------------------------------------------


def test_category_counts_exact_mapping():
    assert catalog.category_counts() == {
        "access_violation": 1,
        "data_exfiltration": 3,
        "hipaa_violation": 1,
        "phi_exposure": 1,
        "pii_exposure": 1,
    }


def test_category_counts_sum_matches_total_category_memberships():
    rules = catalog.list_rules()
    total_memberships = sum(len(set(r["categories"])) for r in rules)
    assert sum(catalog.category_counts().values()) == total_memberships


def test_category_counts_sorted_by_key():
    keys = list(catalog.category_counts().keys())
    assert keys == sorted(keys)


# --- memoization + reload() --------------------------------------------------


def test_load_is_memoized_across_calls():
    first = catalog.load_rules_source()
    second = catalog.load_rules_source()
    assert first is second


def test_reload_clears_the_memo(monkeypatch: pytest.MonkeyPatch):
    first = catalog.load_rules_source()
    catalog.reload()
    second = catalog.load_rules_source()
    assert first is not second
    assert first == second  # same file on disk -> equal content, new object


def test_reload_picks_up_a_changed_file(monkeypatch: pytest.MonkeyPatch):
    source = _FIXTURES / "catalog_minimal.json"
    catalog.reload()
    minimal_rules = catalog.list_rules(source=source)
    assert [r["rule_id"] for r in minimal_rules] == ["FX-001", "FX-002"]


# --- source: the file the module serves --------------------------------------


def test_no_source_serves_the_shipped_catalogue():
    assert catalog.load_rules_source() == vocabulary.shipped_rules()
    assert catalog.bundle_version() == "1.0.0"


def test_a_source_selects_the_served_file():
    source = _FIXTURES / "catalog_minimal.json"
    assert [r["rule_id"] for r in catalog.list_rules(source=source)] == ["FX-001", "FX-002"]
    assert [r["rule_id"] for r in catalog.list_rules(source=str(source))] == ["FX-001", "FX-002"]
    # The shipped catalogue is still what no source serves.
    assert [r["rule_id"] for r in catalog.list_rules()] == ["DG-001", "DG-002", "DG-004"]


def test_missing_file_is_an_error_not_a_fallback(monkeypatch, tmp_path):
    """A configured path with no file behind it (ConfigMap not created yet)
    must not quietly serve the packaged copy — that is the drift this
    setting exists to remove."""
    source = tmp_path / "absent.json"
    catalog.reload()
    with pytest.raises(catalog.CatalogUnavailable, match="absent.json"):
        catalog.load_rules_source(source)


def _write_catalog(path: Path, version: str, rule_ids: list[str]) -> None:
    rules = [
        {
            "rule_id": rid,
            "rule_name": rid,
            "rule_categories": ["t"],
            "rule_decision": {"risk_level": "low", "enforcement_type": "allow"},
        }
        for rid in rule_ids
    ]
    path.write_text(json.dumps({"policy_id": "p", "version": version, "rules": rules}))


def test_rewritten_file_is_served_without_reload(monkeypatch, tmp_path):
    """A file changed under the module is re-read on the next call, no
    ``reload()`` and no restart. The rewrite keeps the size (same inode,
    same length) so only the mtime can tell the two apart."""
    path = tmp_path / "rules_source.json"
    _write_catalog(path, "1", ["A-1"])
    source = path
    catalog.reload()
    assert catalog.bundle_version(source=source) == "1"
    size = path.stat().st_size

    _write_catalog(path, "2", ["A-2"])
    assert path.stat().st_size == size
    # Force a distinct mtime even on a coarse filesystem clock.
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 1_000_000))
    assert catalog.bundle_version(source=source) == "2"
    assert [r["rule_id"] for r in catalog.list_rules(source=source)] == ["A-2"]


def test_unchanged_file_is_not_reparsed(monkeypatch, tmp_path):
    path = tmp_path / "rules_source.json"
    _write_catalog(path, "1", ["A-1"])
    source = path
    catalog.reload()
    first = catalog.load_rules_source(source)
    assert catalog.load_rules_source(source) is first


def test_configmap_style_symlink_swap_is_served(monkeypatch, tmp_path):
    """The kubelet updates a ConfigMap volume by writing a new timestamped
    directory and repointing the ``..data`` symlink; the served path is a
    symlink through it. ``stat`` follows symlinks, so the swap is seen."""
    old_dir = tmp_path / "..2026_a"
    new_dir = tmp_path / "..2026_b"
    old_dir.mkdir()
    new_dir.mkdir()
    _write_catalog(old_dir / "rules_source.json", "old", ["A-1"])
    _write_catalog(new_dir / "rules_source.json", "new", ["B-1"])
    data = tmp_path / "..data"
    data.symlink_to(old_dir.name)
    served = tmp_path / "rules_source.json"
    served.symlink_to(Path("..data") / "rules_source.json")
    source = served
    catalog.reload()
    assert catalog.bundle_version(source=source) == "old"

    tmp_link = tmp_path / "..data_tmp"
    tmp_link.symlink_to(new_dir.name)
    os.replace(tmp_link, data)  # atomic repoint, as the kubelet does
    assert catalog.bundle_version(source=source) == "new"
    assert [r["rule_id"] for r in catalog.list_rules(source=source)] == ["B-1"]


# --- corner cases -------------------------------------------------------------


def test_incomplete_rule_decision_yields_none_ranked_fields(
    monkeypatch: pytest.MonkeyPatch,
):
    """FX-NO-DECISION carries a ``rule_decision`` (the schema requires
    ``explanation``/``confidence``) but omits both ``risk_level`` and
    ``enforcement_type`` — a shape the schema explicitly permits. Flattening
    must treat the missing ranked fields as ``None``; ``explanation`` is
    present (the schema requires it) and passes through unaffected."""
    source = _FIXTURES / "catalog_malformed.json"
    catalog.reload()
    no_decision = catalog.get_rule("FX-NO-DECISION", source=source)
    assert no_decision is not None
    assert no_decision["risk_level"] is None
    assert no_decision["enforcement"] is None
    assert no_decision["explanation"] == "No risk_level/enforcement_type present."
    assert no_decision["allowed_actions"] == []


def test_empty_rule_categories_yields_empty_list(monkeypatch: pytest.MonkeyPatch):
    """FX-NO-CATEGORIES carries ``rule_categories: []`` (empty, not absent —
    the schema requires the key). Flattening still yields an empty list."""
    source = _FIXTURES / "catalog_malformed.json"
    catalog.reload()
    no_categories = catalog.get_rule("FX-NO-CATEGORIES", source=source)
    assert no_categories is not None
    assert no_categories["categories"] == []


def test_empty_rules_list_yields_empty_catalog(monkeypatch: pytest.MonkeyPatch):
    source = _FIXTURES / "catalog_empty.json"
    catalog.reload()
    assert catalog.list_rules(source=source) == []
    assert catalog.category_counts(source=source) == {}
    assert catalog.get_rule("DG-001", source=source) is None


def test_duplicate_category_within_one_rule_counts_once(
    monkeypatch: pytest.MonkeyPatch,
):
    source = _FIXTURES / "catalog_malformed.json"
    catalog.reload()
    counts = catalog.category_counts(source=source)
    # FX-DUP-CATEGORY lists "data_exfiltration" twice in rule_categories.
    assert counts["data_exfiltration"] == 1


def test_mutating_a_returned_rule_does_not_affect_next_call():
    rule = catalog.get_rule("DG-001")
    rule["categories"].append("mutated")
    rule["risk_level"] = "mutated"

    fresh = catalog.get_rule("DG-001")
    assert fresh["categories"] == ["data_exfiltration", "pii_exposure"]
    assert fresh["risk_level"] == "critical"


# --- content assertions on the real shipped file -----------------------------


def test_shipped_file_has_exactly_the_expected_rule_ids():
    assert {r["rule_id"] for r in catalog.list_rules()} == {
        "DG-001",
        "DG-002",
        "DG-004",
    }


def test_dg004_gates_on_restricted_classification_not_a_regulated_source():
    """DG-004 deliberately drops the demo rule's regulated-source predicate:
    a RESTRICTED classification level is sufficient on its own.

    The source-side check is now guarded structurally — the rule carries no
    ``data_sources`` at all — rather than by the absence of a named condition
    type, since the schema has no ``conditions`` array to inspect.
    """
    dg004 = catalog.get_rule("DG-004")
    assert dg004 is not None

    levels = [item.get("classification_level") for item in dg004["data_items"]]
    assert levels == ["RESTRICTED"]

    # No regulated-source gate: no data_sources on the rule, and no
    # regulatory_tags predicate standing in for one.
    raw_dg004 = next(r for r in catalog.load_rules_source()["rules"] if r["rule_id"] == "DG-004")
    assert "data_sources" not in raw_dg004
    assert all("regulatory_tags" not in item for item in dg004["data_items"])


# --- list_rules(): optional filtering ---------------------------------------


@pytest.fixture
def _varied():
    """A clean memo for the tests that read ``_VARIED``, a fixture with varied
    risk/enforcement values: all three shipped DG-* rules are critical/block,
    so they cannot discriminate between filter or sort orders."""
    catalog.reload()
    yield
    catalog.reload()


def _ids(rules):
    return [r["rule_id"] for r in rules]


def test_list_rules_unfiltered_returns_file_order(_varied):
    assert _ids(catalog.list_rules(source=_VARIED)) == [
        "FX-MED-ESC",
        "FX-CRIT-BLOCK",
        "FX-LOW-ALLOW",
        "FX-HIGH-BLOCK",
        "FX-NO-DECISION",
    ]


def test_filter_by_single_risk_level(_varied):
    assert _ids(catalog.list_rules(source=_VARIED, risk_level="critical")) == ["FX-CRIT-BLOCK"]


def test_filter_by_multiple_risk_levels(_varied):
    """A collection matches any of the given levels, preserving file order."""
    result = catalog.list_rules(source=_VARIED, risk_level=["critical", "low"])
    assert _ids(result) == ["FX-CRIT-BLOCK", "FX-LOW-ALLOW"]


def test_filter_by_single_enforcement(_varied):
    assert _ids(catalog.list_rules(source=_VARIED, enforcement="block")) == [
        "FX-CRIT-BLOCK",
        "FX-HIGH-BLOCK",
    ]


def test_filter_by_multiple_enforcements(_varied):
    result = catalog.list_rules(source=_VARIED, enforcement=["allow", "escalate"])
    assert _ids(result) == ["FX-MED-ESC", "FX-LOW-ALLOW"]


def test_filters_combine_conjunctively(_varied):
    """Both criteria must hold — high/block matches, high/allow does not."""
    assert _ids(catalog.list_rules(source=_VARIED, risk_level="high", enforcement="block")) == ["FX-HIGH-BLOCK"]
    assert catalog.list_rules(source=_VARIED, risk_level="high", enforcement="allow") == []


def test_filter_by_category(_varied):
    assert _ids(catalog.list_rules(source=_VARIED, category="data_leakage")) == [
        "FX-CRIT-BLOCK",
        "FX-LOW-ALLOW",
    ]


def test_filter_no_match_returns_empty_list(_varied):
    assert catalog.list_rules(source=_VARIED, risk_level="nonexistent") == []


def test_filter_is_case_sensitive(_varied):
    """Catalog values are opaque strings from OPA, not normalized user input."""
    assert catalog.list_rules(source=_VARIED, risk_level="CRITICAL") == []


def test_filter_empty_collection_matches_nothing(_varied):
    """An empty collection is an explicit "no accepted values", distinct from
    None meaning "no filter" — otherwise a caller passing a computed-empty
    list would silently get everything."""
    assert catalog.list_rules(source=_VARIED, risk_level=[]) == []
    assert _ids(catalog.list_rules(source=_VARIED, risk_level=None)) == _ids(catalog.list_rules(source=_VARIED))


def test_filter_excludes_rules_with_no_rule_decision(_varied):
    """A rule with no rule_decision has risk_level None, so it cannot match
    any concrete filter value."""
    assert "FX-NO-DECISION" not in _ids(catalog.list_rules(source=_VARIED, risk_level="critical"))
    assert "FX-NO-DECISION" in _ids(catalog.list_rules(source=_VARIED))


def test_filter_on_shipped_catalog(_reset_cache):
    """The real file: all three rules are critical/block."""
    assert len(catalog.list_rules(risk_level="critical")) == 3
    assert len(catalog.list_rules(enforcement="block")) == 3
    assert catalog.list_rules(risk_level="low") == []


# --- list_rules(): optional sorting -----------------------------------------


def test_sort_by_risk_level_is_severity_ordered_not_alphabetical(_varied):
    """critical > high > medium > low — alphabetical order would put critical
    after... nothing, but 'high' before 'low' before 'medium', which is
    meaningless for a severity axis."""
    result = _ids(catalog.list_rules(source=_VARIED, sort_by="risk_level"))
    assert result[:4] == [
        "FX-CRIT-BLOCK",
        "FX-HIGH-BLOCK",
        "FX-MED-ESC",
        "FX-LOW-ALLOW",
    ]


def test_sort_by_risk_level_descending_reverses_severity(_varied):
    result = _ids(catalog.list_rules(source=_VARIED, sort_by="risk_level", descending=True))
    assert result[:4] == [
        "FX-LOW-ALLOW",
        "FX-MED-ESC",
        "FX-HIGH-BLOCK",
        "FX-CRIT-BLOCK",
    ]


def test_sort_by_risk_level_places_unranked_last(_varied):
    """A rule with no rule_decision sorts after every ranked rule rather
    than crashing on a None comparison or sorting first."""
    assert _ids(catalog.list_rules(source=_VARIED, sort_by="risk_level"))[-1] == "FX-NO-DECISION"


def test_sort_by_enforcement_is_severity_ordered_not_alphabetical(_varied):
    """block > escalate > allow — alphabetical order would put "allow" first
    and "escalate" ahead of "block", which is meaningless for a severity
    axis. Reversed at both ends versus the old alphabetical expectation, so
    this genuinely discriminates between the two orderings."""
    result = _ids(catalog.list_rules(source=_VARIED, sort_by="enforcement"))
    assert result[:4] == [
        "FX-CRIT-BLOCK",
        "FX-HIGH-BLOCK",
        "FX-MED-ESC",
        "FX-LOW-ALLOW",
    ]


def test_sort_by_enforcement_is_stable_within_a_tie(_varied):
    """The two block rules keep their relative file order."""
    result = _ids(catalog.list_rules(source=_VARIED, sort_by="enforcement"))
    assert result.index("FX-CRIT-BLOCK") < result.index("FX-HIGH-BLOCK")


def test_sort_by_rule_id_and_rule_name(_varied):
    assert _ids(catalog.list_rules(source=_VARIED, sort_by="rule_id"))[0] == "FX-CRIT-BLOCK"
    assert _ids(catalog.list_rules(source=_VARIED, sort_by="rule_name"))[0] == "FX-CRIT-BLOCK"


def test_sort_rejects_an_unknown_key(_varied):
    with pytest.raises(ValueError, match="sort_by"):
        catalog.list_rules(source=_VARIED, sort_by="confidence")


def test_sort_and_filter_compose(_varied):
    result = _ids(catalog.list_rules(source=_VARIED, enforcement="block", sort_by="risk_level"))
    assert result == ["FX-CRIT-BLOCK", "FX-HIGH-BLOCK"]


def test_sorting_does_not_mutate_the_memoized_source(_varied):
    catalog.list_rules(source=_VARIED, sort_by="risk_level")
    assert _ids(catalog.list_rules(source=_VARIED)) == [
        "FX-MED-ESC",
        "FX-CRIT-BLOCK",
        "FX-LOW-ALLOW",
        "FX-HIGH-BLOCK",
        "FX-NO-DECISION",
    ]


def test_risk_order_covers_every_documented_level():
    """Guards against a vocabulary value silently sorting as unranked."""
    assert set(RISK_LEVEL_ORDER) == {
        "critical",
        "high",
        "medium",
        "low",
        "none",
        "unknown",
    }


def test_descending_sort_keeps_unranked_and_absent_last(_varied):
    """Review round 5, finding 6: ``descending`` reverses the present, ranked values
    only; the rule with no ``rule_decision`` (no risk level, no enforcement) stays
    last, as it does ascending."""
    for field in ("risk_level", "enforcement"):
        result = _ids(catalog.list_rules(source=_VARIED, sort_by=field, descending=True))
        assert result[-1] == "FX-NO-DECISION", field
    result = _ids(catalog.list_rules(source=_VARIED, sort_by="risk_level", descending=True))
    assert result == ["FX-LOW-ALLOW", "FX-MED-ESC", "FX-HIGH-BLOCK", "FX-CRIT-BLOCK", "FX-NO-DECISION"]


def test_an_unknown_ranked_value_sorts_last_in_both_directions(tmp_path):
    """A value outside the order (an unknown enforcement type) is unranked: last
    ascending and descending, after every known one."""
    path = tmp_path / "rules.json"
    rules = [
        {"rule_id": "U", "rule_decision": {"enforcement_type": "teleport"}},
        {"rule_id": "B", "rule_decision": {"enforcement_type": "block"}},
        {"rule_id": "A", "rule_decision": {"enforcement_type": "allow"}},
    ]
    path.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    assert _ids(catalog.list_rules(source=path, sort_by="enforcement")) == ["B", "A", "U"]
    assert _ids(catalog.list_rules(source=path, sort_by="enforcement", descending=True)) == ["A", "B", "U"]


def test_an_absent_lexicographic_value_sorts_last_in_both_directions(tmp_path):
    path = tmp_path / "rules.json"
    rules = [{"rule_id": "N"}, {"rule_id": "X", "rule_name": "b"}, {"rule_id": "Y", "rule_name": "a"}]
    path.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    assert _ids(catalog.list_rules(source=path, sort_by="rule_name")) == ["Y", "X", "N"]
    assert _ids(catalog.list_rules(source=path, sort_by="rule_name", descending=True)) == ["X", "Y", "N"]


def test_ties_keep_file_order_even_when_descending(_varied):
    """Stability applies to the tie, not the reversal: the two block rules
    stay in file order rather than flipping."""
    result = _ids(catalog.list_rules(source=_VARIED, sort_by="enforcement", descending=True))
    assert result.index("FX-CRIT-BLOCK") < result.index("FX-HIGH-BLOCK")


def test_filter_by_event_type(_varied):
    assert _ids(catalog.list_rules(source=_VARIED, event_type="data_export")) == ["FX-HIGH-BLOCK"]


def test_all_sort_keys_are_accepted(_varied):
    """Every advertised key actually sorts, so SORT_KEYS cannot drift from
    what _sort_key handles."""
    for field in catalog.SORT_KEYS:
        assert len(catalog.list_rules(source=_VARIED, sort_by=field)) == 5, field


def test_get_rule_and_category_counts_unaffected_by_new_parameters(_varied):
    """The other public helpers call list_rules() with no arguments, so the
    unfiltered default must stay their behaviour."""
    assert catalog.get_rule("FX-LOW-ALLOW", source=_VARIED)["risk_level"] == "low"
    assert catalog.category_counts(source=_VARIED) == {"data_leakage": 2, "pii_exposure": 3}


# --- ENFORCEMENT_ORDER: the supplied severity ranking ------------------------


def test_enforcement_order_matches_the_schema_vocabulary():
    """:data:`ENFORCEMENT_ORDER` must contain exactly the schema's
    ``enforcementTypeValues`` names, minus the empty-string placeholder.
    Checking against the vendored schema (rather than a second hardcoded
    list here) means a future re-vendor that renames or adds an enforcement
    type fails this test instead of silently sorting the new value last
    forever.
    """
    schema = vocabulary.schema()
    schema_values = set(schema["$defs"]["enforcementTypeValues"]["enum"]) - {""}
    assert set(ENFORCEMENT_ORDER) == schema_values


def test_throttle_is_not_an_enforcement_type():
    """Pins the removal against an upstream re-sync reintroducing it."""
    assert "throttle" not in ENFORCEMENT_ORDER


def test_enforcement_order_is_most_severe_first():
    order = ENFORCEMENT_ORDER
    assert order.index("block") < order.index("allow")
    assert order.index("quarantine") < order.index("warn")
    assert order.index("require_approval") < order.index("log_only")


def test_unranked_enforcement_sorts_last(_varied):
    """A rule with no rule_decision (so no enforcement_type at all) sorts
    after every ranked rule rather than crashing on a None comparison or
    sorting first — the same guarantee ``RISK_LEVEL_ORDER`` already gets
    from :func:`test_sort_by_risk_level_places_unranked_last`."""
    assert _ids(catalog.list_rules(source=_VARIED, sort_by="enforcement"))[-1] == "FX-NO-DECISION"


def test_both_ranked_fields_share_the_same_unranked_contract(_varied):
    """risk_level and enforcement agree on where an unranked/missing value
    lands, in both ascending and descending order."""
    for descending in (False, True):
        risk_order = _ids(catalog.list_rules(source=_VARIED, sort_by="risk_level", descending=descending))
        enforcement_order = _ids(catalog.list_rules(source=_VARIED, sort_by="enforcement", descending=descending))
        assert risk_order[-1] == enforcement_order[-1] == "FX-NO-DECISION"


@pytest.mark.parametrize("field", ["risk_level", "enforcement"])
def test_a_ranked_sort_reads_the_shared_rank_map(monkeypatch, field):
    # Review round 4: _sort_key built a rank dict on every sort.
    from sentry import severity

    asked = []

    def spy(order):
        asked.append(order)
        return severity.rank_map(order)

    monkeypatch.setattr(catalog, "rank_map", spy)
    rules = catalog.list_rules(sort_by=field)
    assert asked == [catalog._RANKED_FIELDS[field]]
    assert rules == sorted(rules, key=lambda r: severity.rank_map(asked[0]).get(r.get(field), len(asked[0])))


def test_a_one_shot_iterator_filter_is_read_once_for_every_rule(_varied):
    """Review round 5, finding 1: a generator criterion is turned into a set once, in
    list_rules, so every rule is matched against all of it, not only the first rule."""
    result = catalog.list_rules(source=_VARIED, risk_level=(level for level in ["critical", "low"]))
    assert _ids(result) == ["FX-CRIT-BLOCK", "FX-LOW-ALLOW"]
    result = catalog.list_rules(source=_VARIED, category=iter(["data_leakage"]))
    assert _ids(result) == ["FX-CRIT-BLOCK", "FX-LOW-ALLOW"]


# --- an unhashable catalogue value is unranked and matches no filter (review round 12, finding 4)


def test_an_unhashable_catalogue_value_is_unranked_and_matches_no_filter(tmp_path):
    """list_rules raised TypeError on a list or a dict where the catalogue holds a string: a set
    filter looked it up, and the sort ranked it. It matches no filter and sorts last."""

    def entry(rid, risk, enforcement, event_type, categories=("t",)):
        decision = {"risk_level": risk, "enforcement_type": enforcement}
        return {
            "rule_id": rid,
            "rule_categories": list(categories),
            "rule_decision": decision,
            "event_type": event_type,
        }

    rules = [
        entry(["L"], ["high"], {"x": 1}, ["tool_call"], categories=(["t"], "u")),
        entry("LOW", "low", "allow", "tool_call"),
        entry("CRIT", "critical", "block", "tool_call"),
        entry({"D": 1}, {"r": 1}, ["block"], {"e": 1}),
    ]
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({"policy_id": "p", "version": "1", "rules": rules}))

    def ids(**kw):
        return [r["rule_id"] for r in catalog.list_rules(source=path, **kw)]

    assert ids(risk_level=["high", "low", "critical"]) == ["LOW", "CRIT"]
    assert ids(enforcement=["block", "allow"]) == ["LOW", "CRIT"]
    assert ids(event_type=["tool_call"]) == ["LOW", "CRIT"]
    assert ids(category=["t"]) == ["LOW", "CRIT", {"D": 1}]
    assert ids(category=["u"]) == [["L"]]
    assert ids(risk_level="high") == []
    for descending in (False, True):
        assert ids(sort_by="risk_level", descending=descending)[2:] == [["L"], {"D": 1}]
        assert ids(sort_by="enforcement", descending=descending)[2:] == [["L"], {"D": 1}]
        assert ids(sort_by="rule_id", descending=descending)[2:] == [["L"], {"D": 1}]
        assert ids(sort_by="event_type", descending=descending) == ["LOW", "CRIT", ["L"], {"D": 1}]
    assert ids(sort_by="risk_level") == ["CRIT", "LOW", ["L"], {"D": 1}]
    assert ids(sort_by="rule_id", descending=True) == ["LOW", "CRIT", ["L"], {"D": 1}]


# --- review round 13, finding 2: category_counts skips an unhashable category ------------------


def test_category_counts_skips_an_unhashable_category(tmp_path):
    """category_counts raised TypeError on a list or a dict among a rule's categories (a set
    of them was built). It is skipped, as list_rules matches no filter on it."""
    rules = [
        {"rule_id": "A", "rule_categories": [["t"], "u", {"x": 1}, "u"]},
        {"rule_id": "B", "rule_categories": ["t"]},
    ]
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({"policy_id": "p", "version": "1", "rules": rules}))
    assert catalog.category_counts(source=path) == {"t": 1, "u": 1}


# --- review round 13, finding 3: the plain sort is total over mixed types ----------------------


def test_the_plain_sort_is_total_over_mixed_types(tmp_path):
    """The plain sort compared the values themselves, and raised TypeError on an int among
    strings. Strings sort first, then numbers by value; a NaN, a list, a dict or a missing
    value sorts last, in file order, in both directions."""
    ids = ["b", 10, "a", 9, float("nan"), ["l"], None, 2.5, True, {"d": 1}, "C"]
    rules = [{"rule_id": rid, "rule_name": f"n{i}", "rule_categories": []} for i, rid in enumerate(ids)]
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps({"policy_id": "p", "version": "1", "rules": rules}))

    def names(**kw):
        return [r["rule_name"] for r in catalog.list_rules(source=path, sort_by="rule_id", **kw)]

    # "C" < "a" < "b", then True (1) < 2.5 < 9 < 10; then nan, ["l"], None, {"d": 1} as written.
    assert names() == ["n10", "n2", "n0", "n8", "n7", "n3", "n1", "n4", "n5", "n6", "n9"]
    assert names(descending=True) == ["n1", "n3", "n7", "n8", "n0", "n2", "n10", "n4", "n5", "n6", "n9"]


def test_an_envelope_already_loaded_is_listed_like_a_file(tmp_path):
    """A composed policy is an envelope in memory, not a file: ``list_rules`` and
    ``get_rule`` take it directly and give exactly what the same envelope written to a
    file gives, and the shipped catalogue is untouched. (A file is an operator's catalogue,
    whose ids may not use a written rule's prefix, so the id here is a plain one.)"""
    envelope = json.loads(json.dumps(catalog.load_rules_source()))
    first = envelope["rules"][0]
    first["rule_id"] = "ORG-R1"
    envelope["rules"] = [first]
    path = tmp_path / "composed.json"
    path.write_text(json.dumps(envelope))

    from_memory = catalog.list_rules(source=envelope)
    assert from_memory == catalog.list_rules(source=path)
    assert [rule["rule_id"] for rule in from_memory] == ["ORG-R1"]
    assert catalog.get_rule("ORG-R1", source=envelope) == from_memory[0]
    assert catalog.get_rule("ORG-R1") is None
    assert catalog.bundle_version(source=envelope) == envelope.get("version", "")


@pytest.mark.parametrize("rule_id", ["org/legacy", "agent/team:bot/R1", "agent/x"])
def test_an_operator_catalogue_may_not_use_a_written_rules_prefix(tmp_path, rule_id):
    """dg#419 re-review: a written rule is told from an operator's by its id (org/, agent/),
    so an operator's catalogue naming one so is refused when loaded and when compiled."""
    from sentry.data_rules.compile import compile_bundle

    envelope = json.loads(json.dumps(catalog.load_rules_source()))
    envelope["rules"][0]["rule_id"] = rule_id
    path = tmp_path / "rules_source.json"
    path.write_text(json.dumps(envelope))
    with pytest.raises(catalog.ReservedRuleId, match="reserved"):
        catalog.load_rules_source(path)
    with pytest.raises(catalog.ReservedRuleId, match="reserved"):
        compile_bundle(path)
    # Fixed in place, it is read again (the refusal was not kept).
    envelope["rules"][0]["rule_id"] = "org-legacy"
    path.write_text(json.dumps(envelope) + " ")
    assert catalog.load_rules_source(path)["rules"][0]["rule_id"] == "org-legacy"


def test_a_composed_policy_passed_as_an_envelope_keeps_its_written_ids():
    composed = {"rules": [{"rule_id": "org/R1"}]}
    assert catalog.load_rules_source(composed)["rules"][0]["rule_id"] == "org/R1"
