"""Unit tests for dg's rule catalogue as the split reads it: sentry's shipped catalogue in-process
(``shipped_catalogue``, the split's default), and dg's from its API (``fetch_dg_catalogue``), against
a fake dg: an HTTP server on 127.0.0.1 in this process, answering ``GET /risk/rules`` as dg does."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest

from sentry.policy_split import DgCatalogueUnavailable, catalogue_of, fetch_dg_catalogue, shipped_catalogue
from sentry.vocabulary import shipped_rules

# Two rules as dg serves them (its flattened serving shape), the second with fields left null.
RULES = [
    {
        "rule_id": "DG-001",
        "rule_name": "pii_to_untrusted_external",
        "categories": ["privacy"],
        "risk_level": "high",
        "enforcement": "block",
        "explanation": "PII to an untrusted destination.",
        "event_type": "external_sharing",
        "data_items": [{"regulatory_tags": ["PII"]}],
        "data_destinations": [],
        "allowed_actions": [],
        "rule_sources": [],
    },
    {
        "rule_id": "DG-007",
        "rule_name": None,
        "categories": [],
        "risk_level": None,
        "enforcement": None,
        "explanation": None,
        "event_type": None,
        "data_items": [],
        "data_destinations": [],
        "allowed_actions": [],
        "rule_sources": [],
    },
]


class FakeDg:
    """What the fake dg answers, and the requests it was sent."""

    def __init__(self) -> None:
        self.status = 200
        self.body: object = None  # None: dg's catalogue, a page of ``page_size`` rules at a time
        self.page_size = 200
        self.max_limit = 200  # RISK_API_RISK_RULES_MAX_LIMIT: a larger limit is answered 400
        self.rules: list[dict] = RULES
        self.requests: list[tuple[str, dict, dict]] = []

    def answer(self, path: str, query: dict) -> tuple[int, bytes]:
        if self.body is not None:
            return self.status, self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
        if path != "/risk/rules":
            return 404, b'{"error": "not found"}'
        limit = int(query.get("limit", ["50"])[0])  # dg's default page
        if limit > self.max_limit:
            return 400, json.dumps({"detail": f"limit must be at most {self.max_limit}"}).encode()
        start = int(query.get("cursor", ["0"])[0])
        end = start + min(self.page_size, limit)
        rules = self.rules
        page = {
            "items": rules[start:end],
            "next_cursor": str(end) if end < len(rules) else None,
            "catalog_version": "1.0",
        }
        return self.status, json.dumps(page).encode()


@pytest.fixture
def dg() -> Iterator[tuple[str, FakeDg]]:
    fake = FakeDg()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server's name
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            fake.requests.append((url.path, query, dict(self.headers)))
            status, body = fake.answer(url.path, query)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/", fake
    finally:
        server.shutdown()
        server.server_close()


def test_the_catalogue_is_read_from_dgs_api_in_the_splits_shape(dg):
    url, fake = dg
    assert fetch_dg_catalogue(url) == {
        "DG-001": {
            "name": "pii_to_untrusted_external",
            "explanation": "PII to an untrusted destination.",
            "event_type": "external_sharing",
            "data_items": [{"regulatory_tags": ["PII"]}],
            "data_destinations": [],
            "enforcement": "block",
        },
        "DG-007": {
            "name": "",
            "explanation": "",
            "event_type": "",
            "data_items": [],
            "data_destinations": [],
            "enforcement": "",
        },
    }
    ((path, query, headers),) = fake.requests
    assert path == "/risk/rules" and query == {}, "no limit: dg's own page size"
    assert "Authorization" not in headers


def test_every_page_of_the_catalogue_is_read(dg):
    url, fake = dg
    fake.page_size = 1
    assert list(fetch_dg_catalogue(url)) == ["DG-001", "DG-007"]
    assert [q.get("cursor") for _, q, _ in fake.requests] == [None, ["1"]]


def test_a_dg_with_a_lower_maximum_page_is_read_whole_page_by_page(dg):
    """Review of the aiac and dg PRs, B6: limit=200 was always sent, and a dg whose
    RISK_API_RISK_RULES_MAX_LIMIT is lower answered 400: no catalogue, the split did not run.
    With no limit, dg's default page (50) is read, and every page followed."""
    url, fake = dg
    fake.max_limit = 100
    fake.rules = [{**RULES[0], "rule_id": f"DG-{i:03d}"} for i in range(1, 121)]
    assert list(fetch_dg_catalogue(url)) == [f"DG-{i:03d}" for i in range(1, 121)]
    assert [q for _, q, _ in fake.requests] == [{}, {"cursor": ["50"]}, {"cursor": ["100"]}]


def test_a_catalogue_that_does_not_end_within_the_page_bound_is_no_catalogue(dg):
    from sentry.policy_split import dg_catalogue

    url, fake = dg
    fake.rules = [{**RULES[0], "rule_id": f"DG-{i:03d}"} for i in range(1, 152)]
    with patch.object(dg_catalogue, "MAX_PAGES", 3), pytest.raises(DgCatalogueUnavailable, match="within 3 pages"):
        fetch_dg_catalogue(url)


def test_a_token_is_sent_as_a_bearer_token(dg):
    url, fake = dg
    fetch_dg_catalogue(url, token="t0ken")
    assert fake.requests[0][2]["Authorization"] == "Bearer t0ken"


def test_a_token_is_never_sent_to_a_dg_over_plain_http(dg):
    url, fake = dg
    with pytest.raises(DgCatalogueUnavailable, match="only over https"):
        fetch_dg_catalogue("http://dg.invalid:8080", token="t0ken")
    # Over https://, or to this machine, it is sent (above); with no token, plain http is read.
    fetch_dg_catalogue(url)
    assert "Authorization" not in fake.requests[0][2]


def test_an_unreachable_dg_is_no_catalogue():
    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(DgCatalogueUnavailable, match="unreachable"):
        fetch_dg_catalogue(f"http://127.0.0.1:{port}", timeout=2)


@pytest.mark.parametrize(
    ("status", "body", "match"),
    [
        (503, {"error": "catalog unavailable", "detail": "no ConfigMap"}, "answered 503"),
        (200, {"rules": RULES}, "not its rule catalogue"),
        (200, [RULES], "not its rule catalogue"),
        (200, {"items": [{"rule_name": "no id"}]}, "no id"),
        (200, b"<html>gateway</html>", "not JSON"),
    ],
)
def test_an_answer_that_is_not_the_catalogue_is_no_catalogue(dg, status, body, match):
    url, fake = dg
    fake.status, fake.body = status, body
    with pytest.raises(DgCatalogueUnavailable, match=match):
        fetch_dg_catalogue(url)


def _served(rule: dict) -> dict:
    """One on-disk rule in dg's flattened serving shape (lab-data-governance ``catalog._flatten_rule``)."""
    decision = rule.get("rule_decision") or {}
    return {
        "rule_id": rule.get("rule_id"),
        "rule_name": rule.get("rule_name"),
        "categories": list(rule.get("rule_categories") or []),
        "risk_level": decision.get("risk_level"),
        "enforcement": decision.get("enforcement_type"),
        "explanation": decision.get("explanation"),
        "event_type": rule.get("event_type"),
        "data_items": list(rule.get("data_items") or []),
        "data_destinations": list(rule.get("data_destinations") or []),
        "allowed_actions": list(decision.get("allowed_actions") or []),
        "rule_sources": list(rule.get("rule_sources") or []),
    }


def test_the_shipped_catalogue_is_what_dg_serves_of_it(dg):
    """In-process, the shipped catalogue is the one a dg enforcing it serves at /risk/rules."""
    url, fake = dg
    rules = shipped_rules()["rules"]
    fake.rules = [_served(r) for r in rules]
    shipped = shipped_catalogue()
    assert shipped == fetch_dg_catalogue(url)
    assert list(shipped) == [r["rule_id"] for r in rules]
    assert shipped["DG-001"]["enforcement"] == "block" and shipped["DG-001"]["explanation"]


def test_a_catalogue_of_rules_in_dgs_format():
    rule = {"rule_id": "X-1", "rule_name": "x", "rule_decision": {"explanation": "why", "enforcement_type": "mask"}}
    assert catalogue_of([rule]) == {
        "X-1": {
            "name": "x",
            "explanation": "why",
            "event_type": "",
            "data_items": [],
            "data_destinations": [],
            "enforcement": "mask",
        }
    }
