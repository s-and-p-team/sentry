"""``docs/audit-span.md`` and :mod:`sentry.audit` in step: the attribute tables of the doc are read
and held to the spans the sender encodes. Each table row is ``| `<attribute>` | <value> | <emitted> |``:
a value that is one code literal is the attribute's constant value, and ``emitted`` is ``always`` or a
condition. Skipped where ``docs/`` is not beside the tests (an sdist)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import sentry.audit
from sentry.audit import AuditSender
from sentry.people import principal
from tests.decide import _otlp

DOC = Path(__file__).parents[1] / "docs" / "audit-span.md"

pytestmark = pytest.mark.skipif(not DOC.is_file(), reason="docs/ is not beside the tests (an sdist)")

_ROW = re.compile(r"^\| `(?P<key>[^`]+)` \| (?P<value>.+?) \| (?P<emitted>[^|]+?) \|$")
_LITERAL = re.compile(r"`([^`]+)`")


def _table(heading: str) -> dict[str, tuple[object, bool]]:
    """The rows of the table under *heading*: each attribute, its constant value (``None`` when
    the doc gives none), and whether it is always emitted."""
    lines = DOC.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"## {heading}")
    rows: dict[str, tuple[object, bool]] = {}
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        match = _ROW.match(line)
        if match is None:
            continue
        literal = _LITERAL.fullmatch(match["value"])
        value: object = None
        if literal is not None:
            value = int(literal[1]) if literal[1].isdigit() else literal[1]
        rows[match["key"]] = (value, match["emitted"] == "always")
    assert rows, f"no attribute table under {heading!r}"
    return rows


def _spans(**call) -> list[dict]:
    exports: list[bytes] = []
    sender = AuditSender(
        "http://receiver.test/v1/traces", namespace="team1", post=lambda url, body, timeout: exports.append(body)
    )
    assert sender.record(agent="qa-bot", host="github.test", arguments={"q": "x"}, refused=True, **call)
    assert sender.flush(5)
    (export,) = exports
    return _otlp.spans(export)


def _held(table: dict[str, tuple[object, bool]], attributes: dict, *, every: bool) -> None:
    expected = set(table) if every else {key for key, (_, always) in table.items() if always}
    assert set(attributes) == expected
    for key in expected:
        value, _ = table[key]
        if value is not None:
            assert attributes[key] == value, key


@pytest.mark.parametrize("every", [True, False], ids=["tool-and-people", "neither"])
def test_the_audit_span_emits_the_attributes_the_doc_lists(every):
    call = {"tool": "issue_write", "principal": principal([{"username": "bob", "roles": ["tester"]}])}
    if not every:
        call = {"tool": None, "principal": None}
    request, response = _spans(**call)
    _held(_table("Resource attributes"), request["resource"], every=True)
    _held(_table("Request span attributes"), request["attributes"], every=every)
    _held(_table("Response span attributes"), response["attributes"], every=True)
    assert request["attributes"]["lineage.exchange.id"] == request["span_id"] == response["parent"]
    assert response["attributes"]["lineage.exchange.id"] == request["span_id"]


def test_the_doc_names_the_contract_version_it_follows():
    text = DOC.read_text(encoding="utf-8")
    assert "**lineage wire contract v1.8.1**" in text
    assert "https://github.com/s-and-p-team/cortex/blob/sentry/docs/lineage-wire-contract.md" in text


def test_the_module_cites_the_doc():
    assert "docs/audit-span.md" in sentry.audit.__doc__
    assert "sidecar-wire-contract.md" not in sentry.audit.__doc__
