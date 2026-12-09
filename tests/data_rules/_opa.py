"""The OPA helper of the compiled-Rego tests.

dg's tests call OPA through dg's production client (``OpaClient``) and build the
engine's input with dg's ``build_opa_input``. Both are sentry's now, so these tests:

- PUT, DELETE and query a data path through :class:`Opa` (the standard library: the
  policy API is not the client's);
- ask for a decision through :class:`sentry.data_rules.opa.OpaClient`
  (:meth:`Opa.decide`), which parses it as production does;
- build the engine's input with :func:`sentry.data_rules.opa_input.build_opa_input`
  (``_engine_inputs.py``).
"""

from __future__ import annotations

import dataclasses
import json
import urllib.error
import urllib.request
from typing import Any

import httpx

from sentry.data_rules.opa import DEFAULT_DECISION_PATH, OpaClient, OpaDecision

# The decision path every compiled module answers on (``package data_governance``), and
# the policy id the compiled module is PUT under.
DECISION_PATH = DEFAULT_DECISION_PATH
POLICY_ID = "data_governance"


@dataclasses.dataclass(frozen=True)
class Response:
    status_code: int
    text: str

    def json(self) -> Any:
        return json.loads(self.text)


class Opa:
    """One OPA server; the policy this test PUTs is deleted by the fixture."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.client = OpaClient(
            http_client=httpx.Client(base_url=self.base_url, timeout=5),
            decision_path=DECISION_PATH,
            max_retries=0,
        )

    def close(self) -> None:
        self.client._http_client.close()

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

    def decide(self, opa_input: dict[str, Any], interaction_id: str = "test-interaction") -> OpaDecision:
        """The decision for *opa_input*, through sentry's OPA client."""
        return self.client.evaluate(interaction_id=interaction_id, opa_input=opa_input)
