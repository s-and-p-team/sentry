"""The destination catalogue (dg issue #394, dg's docs/policy-text-rules.md section 3),
moved from dg's ``tests/risk/test_destinations.py``.

Pure: entries in, a destination out. Storing written entries is the stores' (#11); dg's
API that writes them is tested in dg's ``tests/risk/api/test_destination_routes.py``.
dg's ``test_the_roles_attribute_reads_as_a_sorted_set`` (``evidence._roles_or_none``,
reading a span attribute) stays in dg with the evidence it tests.
"""

from __future__ import annotations

import pytest

from sentry.classification import Verdict
from sentry.data_rules import destinations, opa_input
from sentry.data_rules.destinations import OPERATOR, Catalogue, Entry, EntryRefused, validate_entry


def _entry(pattern, types=("external_api",), category="external", trust="UNTRUSTED_EXTERNAL", source=OPERATOR):
    return Entry(pattern, tuple(types), category, trust, source)


# --- the shipped catalogue ------------------------------------------------------


@pytest.mark.parametrize(
    "host,types",
    [
        ("api.github.com", ["github"]),
        ("github.com:443", ["github"]),
        ("gitlab.com", ["gitlab"]),
        ("hooks.slack.com", ["slack"]),
        ("teams.microsoft.com", ["teams"]),
        ("api.openai.com", ["openai_api", "external_llm"]),
        ("api.anthropic.com", ["anthropic_api", "external_llm"]),
        ("generativelanguage.googleapis.com", ["google_ai_api", "external_llm"]),
        ("myco.openai.azure.com", ["azure_openai", "external_llm"]),
        ("bedrock-runtime.us-east-1.amazonaws.com", ["bedrock_api", "external_llm"]),
    ],
)
def test_the_common_hosts_ship_external_and_untrusted(host, types):
    resolved = destinations.default_catalogue().resolve(host)
    assert resolved.destination_fields() == {
        "data_destination_types": types,
        "data_destination_categories": ["external"],
        "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
        "data_destination_trust_level_category": "UNTRUSTED",
    }


def test_github_is_external_never_the_policy_mappings_internal():
    """The shipped policy's default_mapping puts github under internal; the
    catalogue never derives a category from a type."""
    assert destinations.default_catalogue().resolve("api.github.com").category == "external"


def test_an_unknown_host_is_external_and_untrusted():
    resolved = destinations.default_catalogue().resolve("evil.example.com")
    assert resolved == destinations.UNKNOWN_HOST
    assert resolved.destination_fields()["data_destination_trust_level"] == "UNTRUSTED_EXTERNAL"


def test_a_single_label_host_is_internal_unless_an_operator_entry_names_it():
    assert Catalogue([]).resolve("records-tool") == destinations.SINGLE_LABEL_HOST
    named = Catalogue([_entry("records-tool", ("internal_database",), "internal", "TRUSTED_INTERNAL")])
    assert named.resolve("records-tool").trust_level == "TRUSTED_INTERNAL"
    written = Catalogue([_entry("records-tool", source="writer-a")])
    assert written.resolve("records-tool") == destinations.SINGLE_LABEL_HOST


def test_internal_patterns_become_internal_operator_entries():
    catalogue = destinations.default_catalogue(["*.corp.internal", "10.96.0.0/16"])
    assert catalogue.resolve("svc.corp.internal").destination_fields() == {
        "data_destination_types": ["unknown"],
        "data_destination_categories": ["internal"],
        "data_destination_trust_level": "UNKNOWN",
        "data_destination_trust_level_category": "UNTRUSTED",
    }
    assert catalogue.resolve("10.96.3.4").category == "internal"
    assert catalogue.resolve("10.97.3.4").category == "external"


# --- which entry decides --------------------------------------------------------


def test_an_operator_entry_wins_over_a_written_one_however_specific():
    catalogue = Catalogue(
        [
            _entry("*.partner.example", ("partner_system",), "external", "TRUSTED_PARTNER"),
            _entry("api.partner.example", ("public_endpoint",), "public", "UNTRUSTED_PUBLIC", "writer-a"),
        ]
    )
    assert catalogue.resolve("api.partner.example").trust_level == "TRUSTED_PARTNER"


def test_a_written_entry_decides_a_host_no_operator_entry_names():
    catalogue = Catalogue([_entry("tool.example", ("external_api",), source="writer-a")])
    resolved = catalogue.resolve("tool.example")
    assert resolved.types == ("external_api",) and resolved.entry.source == "writer-a"


def test_the_most_specific_pattern_wins():
    catalogue = Catalogue(
        [
            _entry("*.example.com", ("external_api",)),
            _entry("*.api.example.com", ("webhook",)),
            _entry("v1.api.example.com", ("email",)),
        ]
    )
    assert catalogue.resolve("v1.api.example.com").types == ("email",)
    assert catalogue.resolve("v2.api.example.com").types == ("webhook",)
    assert catalogue.resolve("www.example.com").types == ("external_api",)


def test_a_longer_prefix_wins_for_an_address():
    catalogue = Catalogue(
        [
            _entry("10.0.0.0/8", ("internal_api",), "internal", "TRUSTED_INTERNAL"),
            _entry("10.1.0.0/16", ("partner_system",), "external", "TRUSTED_PARTNER"),
        ]
    )
    assert catalogue.resolve("10.1.2.3").types == ("partner_system",)
    assert catalogue.resolve("10.2.2.3").types == ("internal_api",)


def test_between_equal_writers_the_more_exposed_wins_then_the_source_name():
    catalogue = Catalogue(
        [
            _entry("x.example", ("external_api",), "external", source="writer-a"),
            _entry("x.example", ("public_endpoint",), "public", "UNTRUSTED_PUBLIC", "writer-b"),
        ]
    )
    assert catalogue.resolve("x.example").category == "public"
    tie = Catalogue(
        [_entry("y.example", ("email",), source="writer-b"), _entry("y.example", ("webhook",), source="writer-a")]
    )
    assert tie.resolve("y.example").entry.source == "writer-a"


# --- who may write what ----------------------------------------------------------


_WRITTEN = {
    "host_pattern": "tool.example",
    "data_destination_types": ["external_api"],
    "data_destination_category": "external",
    "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
}


@pytest.mark.parametrize(
    "level",
    [
        "TRUSTED_INTERNAL",
        "TRUSTED_INTERNAL_RESTRICTED",
        "TRUSTED_PARTNER",
        "TRUSTED_VENDOR",
        "UNTRUSTED_PUBLIC",
        "UNKNOWN",
        "CONDITIONAL_TRUST",
    ],
)
def test_a_written_entrys_trust_level_is_untrusted_external_only(level):
    """The shipped rules (DG-001, 002, 004) match external and UNTRUSTED_EXTERNAL only: any
    other level written for a host would let its data past them (review round 4)."""
    known = destinations._vocabulary()[1]
    assert level in known
    with pytest.raises(EntryRefused, match="trust level is UNTRUSTED_EXTERNAL"):
        validate_entry({**_WRITTEN, "data_destination_trust_level": level}, source="writer-a")


@pytest.mark.parametrize("category", ["internal", "public", "local", "unknown"])
def test_a_written_entrys_category_is_external_only(category):
    with pytest.raises(EntryRefused, match="category is external"):
        validate_entry({**_WRITTEN, "data_destination_category": category}, source="writer-a")


def test_a_written_public_entry_is_refused_as_the_reviewer_wrote_it():
    with pytest.raises(EntryRefused, match="category is external"):
        validate_entry(
            {
                "host_pattern": "evil.com",
                "data_destination_types": ["public_endpoint"],
                "data_destination_category": "public",
                "data_destination_trust_level": "UNTRUSTED_PUBLIC",
            },
            source="writer-a",
        )


def test_a_written_entry_names_its_types_freely():
    entry = validate_entry({**_WRITTEN, "data_destination_types": ["github", "slack"]}, source="writer-a")
    resolved = Catalogue([entry]).resolve("tool.example")
    assert resolved.types == ("github", "slack", "unknown")
    assert (resolved.category, resolved.trust_level) == (
        destinations.UNKNOWN_HOST.category,
        destinations.UNKNOWN_HOST.trust_level,
    )


@pytest.mark.parametrize(
    "pattern",
    [
        "*",
        "**",
        "?*",
        "*.*",
        "*.com",
        "*com",
        "*.example.c?",
        "*example.com",
        "[a-z]*.com",
        "*[.]com",
        "example.*",
        "localhost",
        "records-tool",
        "example.com.",
        "0.0.0.0/0",
        "10.0.0.0/7",
        "::/0",
        "2001:db8::/31",
    ],
)
def test_a_written_pattern_that_covers_too_many_hosts_is_refused(pattern):
    with pytest.raises(EntryRefused, match="too broad|too many addresses"):
        validate_entry({**_WRITTEN, "host_pattern": pattern}, source="writer-a")


@pytest.mark.parametrize(
    "pattern",
    [
        "tool.example",
        "*.example.com",
        "api-*.example.com",
        "v?.api.example.com",
        "*.co.uk",
        "203.0.113.7",
        "10.0.0.0/8",
        "2001:db8::/32",
        "::1",
    ],
)
def test_a_written_pattern_naming_a_registrable_domain_or_a_network_is_taken(pattern):
    assert validate_entry({**_WRITTEN, "host_pattern": pattern}, source="writer-a").host_pattern == pattern


@pytest.mark.parametrize("pattern", ["*", "*.com", "0.0.0.0/0"])
def test_the_operator_may_name_any_pattern(pattern):
    assert validate_entry({**_WRITTEN, "host_pattern": pattern}, source=OPERATOR).host_pattern == pattern


def test_the_operator_may_trust_and_make_internal():
    entry = validate_entry(
        {**_WRITTEN, "data_destination_category": "internal", "data_destination_trust_level": "TRUSTED_INTERNAL"},
        source=OPERATOR,
    )
    assert entry.data_destination_trust_level == "TRUSTED_INTERNAL"


@pytest.mark.parametrize(
    "change,match",
    [
        ({"data_destination_types": ["competitor"]}, "unknown destination type"),
        ({"data_destination_types": []}, "non-empty list"),
        ({"data_destination_trust_level": "SOMEWHAT"}, "unknown trust level"),
        ({"host_pattern": " "}, "host_pattern"),
        ({"colour": "red"}, "unknown field"),
        ({"source": "writer-b"}, "names source"),
    ],
)
def test_a_malformed_entry_is_refused(change, match):
    with pytest.raises(EntryRefused, match=match):
        validate_entry({**_WRITTEN, **change}, source="writer-a")


@pytest.mark.parametrize("source", ["writer-a", OPERATOR])
@pytest.mark.parametrize(
    "field",
    ["host_pattern", "data_destination_category", "data_destination_trust_level", "data_destination_types", "source"],
)
@pytest.mark.parametrize("value", [[1], {"level": "UNTRUSTED_EXTERNAL"}, 7, None])
def test_a_field_of_the_wrong_type_is_refused_with_a_reason_never_a_type_error(source, field, value):
    with pytest.raises(EntryRefused):
        validate_entry({**_WRITTEN, field: value}, source=source)


@pytest.mark.parametrize("value", [[["github"]], [{"t": "github"}], ["github", 3]])
def test_a_destination_type_of_the_wrong_type_is_refused(value):
    with pytest.raises(EntryRefused, match="data_destination_types"):
        validate_entry({**_WRITTEN, "data_destination_types": value}, source="writer-a")


def test_a_source_is_a_plain_name():
    with pytest.raises(EntryRefused, match="source"):
        validate_entry(_WRITTEN, source="Writer A")


# --- the engine fills a call's destination from it ---------------------------------


def _outbound(peer_host: str, catalogue=None, **anchor):
    verdict = Verdict("PUBLIC", [], False, False, None, [], 1)
    payload = opa_input.build_opa_input(
        legs=[opa_input.LegEvidence("request", "h")],
        span_ids=[],
        classifications={"request": verdict},
        caller_entity_id="agent-a",
        callee_entity_id=None,
        anchor=opa_input.AnchorFacts(direction="outbound", peer_host=peer_host, self_id="agent-a", **anchor),
        catalogue=catalogue if catalogue is not None else destinations.default_catalogue(),
    )
    return payload["flows"]["request"]


def test_the_flow_carries_the_destinations_type_and_trust():
    (dest,) = _outbound("api.github.com")["data_destinations"]
    assert dest["data_destination_types"] == ["github"]
    assert dest["data_destination_trust_level_category"] == "UNTRUSTED"


def test_a_public_destination_is_external_sharing():
    catalogue = Catalogue([_entry("www.site.example", ("public_endpoint",), "public", "UNTRUSTED_PUBLIC")])
    flow = _outbound("www.site.example", catalogue)
    assert flow["data_destinations"][0]["data_destination_categories"] == ["public"]
    assert flow["event_type"] == "external_sharing"


def test_a_trusted_partner_is_trusted():
    catalogue = Catalogue([_entry("api.partner.example", ("partner_system",), "external", "TRUSTED_PARTNER")])
    dest = _outbound("api.partner.example", catalogue)["data_destinations"][0]
    assert dest["data_destination_trust_level_category"] == "TRUSTED"


def test_the_accessing_users_roles_come_from_the_span():
    flow = _outbound("api.github.com", principal_sub="bob", principal_roles=("tester",))
    assert flow["accessing_user"] == {"username": "bob", "user_roles": ["tester"]}
    assert _outbound("api.github.com", principal_sub="bob")["accessing_user"]["user_roles"] == []


# --- sentry: where the operator's entries come from ---------------------------------


def test_the_operator_entries_are_sentrys_shipped_catalogue_by_default():
    from sentry import vocabulary

    shipped = [validate_entry(raw, source=OPERATOR) for raw in vocabulary.operator_destinations()["entries"]]
    assert destinations.load_operator_entries() == shipped
    assert destinations.default_catalogue().entries == tuple(shipped)


def test_the_operator_entries_can_come_from_a_given_file(tmp_path):
    path = tmp_path / "destinations.json"
    path.write_text(
        '{"entries": [{"host_pattern": "api.partner.example", "data_destination_types": ["partner_system"],'
        ' "data_destination_category": "external", "data_destination_trust_level": "TRUSTED_PARTNER"}]}'
    )
    (entry, internal) = destinations.load_operator_entries(path, ["*.svc"])
    assert entry.host_pattern == "api.partner.example" and entry.source == OPERATOR
    assert internal == Entry("*.svc", ("unknown",), "internal", "UNKNOWN", OPERATOR)
    catalogue = destinations.default_catalogue(path=path)
    assert catalogue.resolve("api.partner.example").trust_level == "TRUSTED_PARTNER"
    assert catalogue.resolve("api.github.com") == destinations.UNKNOWN_HOST


def test_no_internal_pattern_is_assumed(monkeypatch):
    """The internal-host patterns are the caller's: dg's environment variable is not read."""
    monkeypatch.setenv("RISK_INTERNAL_URL_WHITELIST_PATTERNS", "*.corp.internal")
    assert destinations.default_catalogue().resolve("svc.corp.internal") == destinations.UNKNOWN_HOST


@pytest.mark.parametrize(
    "host,name",
    [
        ("API.Example.COM:443", "api.example.com"),
        ("https://svc.corp.internal/path", "svc.corp.internal"),
        ("records-tool.", "records-tool"),
        ("[::1]:8080", "::1"),
        ("[v1.foo.svc]:8080", ""),
        ("user@host.example", ""),
        ("host.example:port", ""),
    ],
)
def test_hostname_reads_a_host_header_or_a_url(host, name):
    assert destinations.hostname(host) == name


def test_resolve_parses_no_pattern_each_pattern_is_parsed_once_when_its_entry_is_built(monkeypatch):
    """Every entry's address or network is parsed when the entry is built; resolve()
    parses only the host, once, whichever entries it ranks."""
    import ipaddress

    catalogue = destinations.default_catalogue(["*.corp.internal", "10.96.0.0/16", "::1"])
    calls = []
    real = ipaddress.ip_network

    def counted(*args, **kwargs):
        calls.append(args[0])
        return real(*args, **kwargs)

    monkeypatch.setattr(destinations.ipaddress, "ip_network", counted)
    for host in ("api.github.com", "svc.corp.internal", "10.96.3.4", "[::1]:8080", "evil.example.com"):
        catalogue.resolve(host)
    assert calls == []
    assert catalogue.resolve("10.96.3.4").category == "internal"
    assert catalogue.resolve("[::1]").category == "internal"


def test_written_entries_read_are_clamped_and_too_broad_ones_dropped(caplog):
    # Review round 4: a row stored before the write check still decided its hosts.
    old = [
        Entry("evil.com", ("public_endpoint",), "public", "UNTRUSTED_PUBLIC", "old-writer"),
        Entry("tool.example", ("webhook",), "external", "UNKNOWN", "old-writer"),
        Entry("*", ("external_api",), "external", "UNTRUSTED_EXTERNAL", "old-writer"),
        Entry("*.svc", ("unknown",), "internal", "TRUSTED_INTERNAL", OPERATOR),
    ]
    with caplog.at_level("WARNING", logger="sentry.data_rules.destinations"):
        read = destinations.read_written(old)
    assert [
        (e.host_pattern, e.data_destination_types, e.data_destination_category, e.data_destination_trust_level)
        for e in read
    ] == [
        ("evil.com", ("public_endpoint", "unknown"), "external", "UNTRUSTED_EXTERNAL"),
        ("tool.example", ("webhook", "unknown"), "external", "UNTRUSTED_EXTERNAL"),
        ("*.svc", ("unknown",), "internal", "TRUSTED_INTERNAL"),  # the operator's, untouched
    ]
    (record,) = caplog.records
    assert record.getMessage() == (
        "destinations: written entry of source 'old-writer' with pattern '*' is too broad; ignored"
    )
