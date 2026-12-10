"""An OPA faked at its HTTP boundary, for the offline decide tests: it records each input
it is asked about and answers what the test sets (or fails as the test sets)."""

from __future__ import annotations

import json
from typing import Any

import httpx

from sentry.data_rules.opa import DEFAULT_DECISION_PATH, OpaClient


class FakeOpa:
    def __init__(self, result: dict[str, Any] | None = None) -> None:
        self.result = result or {"risk_level": "none", "enforcement_type": "allow", "triggered_rules": ["0000"]}
        self.inputs: list[dict[str, Any]] = []
        self.fail: Exception | None = None
        self.status = 200
        self.client = OpaClient(
            http_client=httpx.Client(base_url="http://opa.test", transport=httpx.MockTransport(self._handle)),
            decision_path=DEFAULT_DECISION_PATH,
            max_retries=0,
        )

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.inputs.append(json.loads(request.content)["input"])
        if self.fail is not None:
            raise self.fail
        return httpx.Response(self.status, json={"result": self.result})

    @property
    def request_flow(self) -> dict[str, Any]:
        return self.inputs[-1]["flows"]["request"]
