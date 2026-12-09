"""A small OPA client for the compiled-Rego tests, standard library only.

dg's tests call OPA through dg's production client (``OpaClient``) and build the
engine's input with dg's ``build_opa_input``; both move to sentry in a later slice
(the OPA input and client). Until then these tests:

- PUT, query and DELETE through :class:`Opa`, which parses a decision the way dg's
  client does (``risk_level`` required; the lists default to empty);
- read the engine's input from ``fixtures/engine_inputs.json``: dg's
  ``build_opa_input`` outputs for the tests' cases, frozen from dg at the time of the
  move (``lab-data-governance`` branch ``sentry_refactor``).
"""

from __future__ import annotations

import dataclasses
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# dg's OPA_DECISION_PATH default, and the policy id the compiled module is PUT under
# (every compiled module declares ``package data_governance``).
DECISION_PATH = "/v1/data/data_governance/policy_decision"
POLICY_ID = "data_governance"

ENGINE_INPUTS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "engine_inputs.json").read_text(encoding="utf-8")
)


def engine_input(name: str) -> dict[str, Any]:
    """A fresh copy of one frozen ``build_opa_input`` output."""
    return json.loads(json.dumps(ENGINE_INPUTS[name]))


@dataclasses.dataclass(frozen=True)
class Response:
    status_code: int
    text: str

    def json(self) -> Any:
        return json.loads(self.text)


@dataclasses.dataclass(frozen=True)
class Decision:
    """One decision, field for field dg's ``OpaDecision``."""

    risk_level: str
    enforcement_type: str | None
    allowed_actions: list[str]
    explanation: str | None
    triggered_rules: list[str]
    confidence: float | None
    policy_version: str | None


class Opa:
    """One OPA server; the policy this test PUTs is deleted by the fixture."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    def request(self, method: str, path: str, body: bytes | None = None, content_type: str = "text/plain") -> Response:
        req = urllib.request.Request(
            self.base_url + path, data=body, method=method, headers={"Content-Type": content_type}
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return Response(resp.status, resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return Response(exc.code, exc.read().decode("utf-8"))

    def put_policy(self, rego: str, policy_id: str = POLICY_ID) -> Response:
        return self.request("PUT", f"/v1/policies/{policy_id}", rego.encode("utf-8"))

    def delete_policy(self, policy_id: str = POLICY_ID) -> Response:
        return self.request("DELETE", f"/v1/policies/{policy_id}")

    def query(self, path: str, opa_input: dict[str, Any]) -> Any:
        """``POST`` *opa_input* to a data path; OPA's ``result`` (``None`` when undefined)."""
        response = self.request("POST", path, json.dumps({"input": opa_input}).encode(), "application/json")
        assert response.status_code == 200, response.text
        return response.json().get("result")

    def decide(self, opa_input: dict[str, Any]) -> Decision:
        result = self.query(DECISION_PATH, opa_input)
        assert isinstance(result, dict) and result.get("risk_level"), f"not a decision: {result!r}"
        return Decision(
            risk_level=result["risk_level"],
            enforcement_type=result.get("enforcement_type"),
            allowed_actions=list(result.get("allowed_actions") or []),
            explanation=result.get("explanation"),
            triggered_rules=list(result.get("triggered_rules") or []),
            confidence=None if result.get("confidence") is None else float(result["confidence"]),
            policy_version=result.get("policy_version"),
        )
