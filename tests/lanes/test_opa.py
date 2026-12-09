"""The ``opa`` lane's fixture gives a working OPA server."""

from __future__ import annotations

import json
import urllib.request

import pytest

pytestmark = pytest.mark.opa


def _request(method: str, url: str, body: bytes | None = None, content_type: str = "text/plain") -> dict:
    req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": content_type})
    with urllib.request.urlopen(req, timeout=5) as resp:
        raw = resp.read()
    return json.loads(raw) if raw else {}


def test_opa_evaluates_a_policy(opa_url: str) -> None:
    policy = b'package sentry_smoke\n\nallow if input.agent == "alice"\n'
    _request("PUT", f"{opa_url}/v1/policies/sentry_smoke", policy)
    try:
        query = json.dumps({"input": {"agent": "alice"}}).encode()
        result = _request("POST", f"{opa_url}/v1/data/sentry_smoke/allow", query, "application/json")
        assert result == {"result": True}
    finally:
        _request("DELETE", f"{opa_url}/v1/policies/sentry_smoke")
