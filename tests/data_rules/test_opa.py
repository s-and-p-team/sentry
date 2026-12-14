"""Tests for the synchronous OPA client (dg issue #101), moved from dg's
``tests/risk/engine/test_opa.py``.

``sentry.data_rules.opa`` calls OPA once per **interaction** (not
per span — the interaction risk engine's span set feeds *into* the request
rather than fanning out into per-span calls). Tested against
``httpx.MockTransport`` — httpx's own test seam — so there is no real OPA
and no real network, matching this repo's "no mocking of Postgres, but
Postgres is the only thing we don't mock" posture (OPA is an external HTTP
dependency, not the DB under test).

The request body's ``input`` is whatever :func:`opa_input.build_opa_input`
produced (schema-conformant, tested exhaustively in ``test_opa_input.py``) —
``evaluate`` itself only adds the ``interaction_id`` routing key alongside it
and is not responsible for the mapping's correctness, so these tests treat
the ``opa_input`` dict as an opaque payload and focus on request/response/
retry mechanics.
"""

from __future__ import annotations

import json

import httpx
import pytest

from sentry.data_rules.opa import (
    DEFAULT_BACKOFF_SECONDS,
    DEFAULT_DEADLINE_SECONDS,
    DEFAULT_DECISION_PATH,
    DEFAULT_MAX_RETRIES,
    DEFAULT_MAX_WAIT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    OpaClient,
    OpaRequestError,
    OpaResponseError,
    OpaTimeoutError,
    create_opa_client,
)


def _client(handler, *, max_retries: int = 2, **timing) -> OpaClient:
    """A client on *handler*; its waits between attempts take no time unless *timing*
    gives a clock and a sleep."""
    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(base_url="http://opa-test:8181", transport=transport)
    timing.setdefault("sleep", lambda seconds: None)
    return OpaClient(
        http_client=http_client,
        decision_path="/v1/data/data_governance/policy_decision",
        max_retries=max_retries,
        **timing,
    )


class _FakeClock:
    """A clock that moves only when slept on, or when a handler says time passed."""

    def __init__(self) -> None:
        self.now = 0.0
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


def _full_decision_body() -> dict:
    return {
        "result": {
            "risk_level": "high",
            "enforcement_type": "block",
            "allowed_actions": ["retry"],
            "explanation": "PII sent externally",
            "triggered_rules": ["r1", "r2"],
            "confidence": 0.87,
            "policy_version": "3",
        }
    }


def _opa_input(**overrides) -> dict:
    defaults = {
        "data_items": [],
        "requested_actions": [],
    }
    defaults.update(overrides)
    return defaults


# --- request shape ---------------------------------------------------------


def test_request_includes_interaction_id_alongside_the_opa_input():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["json"] = __import__("json").loads(request.content)
        captured["url"] = str(request.url)
        return httpx.Response(200, json=_full_decision_body())

    client = _client(handler)
    opa_input = _opa_input(requested_actions=["send"])
    client.evaluate(interaction_id="ix1", opa_input=opa_input)

    assert "/v1/data/data_governance/policy_decision" in captured["url"]
    body = captured["json"]["input"]
    assert body["interaction_id"] == "ix1"
    assert body["requested_actions"] == ["send"]


def test_request_does_not_mutate_the_passed_in_opa_input():
    opa_input = _opa_input()
    client = _client(lambda r: httpx.Response(200, json=_full_decision_body()))
    client.evaluate(interaction_id="ix1", opa_input=opa_input)
    assert opa_input == _opa_input()


# --- response parsing --------------------------------------------------------


def test_parses_full_decision_response():
    client = _client(lambda r: httpx.Response(200, json=_full_decision_body()))
    decision = client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.risk_level == "high"
    assert decision.enforcement_type == "block"
    assert decision.allowed_actions == ["retry"]
    assert decision.explanation == "PII sent externally"
    assert decision.triggered_rules == ["r1", "r2"]
    assert decision.confidence == 0.87
    assert decision.policy_version == "3"


def test_missing_optional_fields_default_sensibly():
    """Only risk_level is required in the result; every other field is
    optional and must default without raising."""
    client = _client(lambda r: httpx.Response(200, json={"result": {"risk_level": "low"}}))
    decision = client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.risk_level == "low"
    assert decision.enforcement_type is None
    assert decision.allowed_actions == []
    assert decision.explanation is None
    assert decision.triggered_rules == []
    assert decision.confidence is None
    assert decision.policy_version is None
    assert decision.rule_explanations == {}


def test_parses_the_fired_rules_sentences():
    """Review round 7, finding 4: OPA states each fired written rule's sentence."""
    body = _full_decision_body()
    body["result"]["rule_explanations"] = {"r1": "Email addresses must never be posted to GitHub."}
    client = _client(lambda r: httpx.Response(200, json=body))
    decision = client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.rule_explanations == {"r1": "Email addresses must never be posted to GitHub."}


def test_parses_the_fired_rules_origins():
    """dg#420 review 3, 12: OPA states each fired rule's origin; none stated is no origin
    (a consumer counts the rule as an operator's)."""
    body = _full_decision_body()
    body["result"]["rule_origins"] = {"r1": "written", "r2": "operator"}
    decision = _client(lambda r: httpx.Response(200, json=body)).evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.rule_origins == {"r1": "written", "r2": "operator"}
    bare = _client(lambda r: httpx.Response(200, json=_full_decision_body()))
    assert bare.evaluate(interaction_id="ix1", opa_input=_opa_input()).rule_origins == {}


def test_parses_the_policy_revision():
    """dg#420 review 3, 3: OPA states the revision of the compiled policy that answered."""
    body = _full_decision_body()
    body["result"]["policy_revision"] = "9ce755f4c135cd7ca79fd19291c30cad"
    decision = _client(lambda r: httpx.Response(200, json=body)).evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.policy_revision == "9ce755f4c135cd7ca79fd19291c30cad"
    bare = _client(lambda r: httpx.Response(200, json=_full_decision_body()))
    assert bare.evaluate(interaction_id="ix1", opa_input=_opa_input()).policy_revision is None


def test_missing_result_key_raises_response_error():
    client = _client(lambda r: httpx.Response(200, json={}))
    with pytest.raises(OpaResponseError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())


def test_missing_risk_level_raises_response_error():
    client = _client(lambda r: httpx.Response(200, json={"result": {}}))
    with pytest.raises(OpaResponseError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())


@pytest.mark.parametrize(
    "field, value",
    [
        ("risk_level", ""),
        ("risk_level", 3),
        ("confidence", 1.5),
        ("confidence", -0.1),
        ("confidence", "0.9"),
        ("confidence", True),
        ("triggered_rules", "DG-001"),
        ("triggered_rules", ["DG-001", 7]),
        ("allowed_actions", {"redact": True}),
        ("enforcement_type", ["block"]),
        ("explanation", 42),
        ("policy_version", 3),
        ("rule_explanations", ["S."]),
        ("rule_explanations", {"org/R1": 3}),
        ("rule_explanations", {"org/R1": "a\u0000b"}),
        ("rule_explanations", {"x" * 257: "S."}),
        ("policy_revision", 3),
        ("policy_revision", ""),
        ("policy_revision", "x" * 257),
        ("rule_origins", ["written"]),
        ("rule_origins", {"org/R1": "author"}),
        ("rule_origins", {"org/R1": None}),
        ("rule_origins", {"x" * 257: "written"}),
        # Valid JSON strings Postgres TEXT cannot store: the decision insert
        # would raise DataError / UnicodeEncodeError instead.
        ("explanation", "a\u0000b"),
        ("triggered_rules", ["DG-001\u0000"]),
        ("risk_level", "\ud800"),
        # Identifiers the record's btree / GIN indexes could not hold.
        ("risk_level", "x" * 257),
        ("enforcement_type", "x" * 257),
        ("triggered_rules", ["x" * 257]),
    ],
)
def test_a_malformed_field_raises_response_error(field, value):
    """A wrong-typed or out-of-range field is an unusable answer, reported
    as OpaResponseError at the boundary (a loud hold in the leg-ready
    consumer) — not a TypeError/ValueError later in the engine, which would
    crash the consumer on the same leg every restart."""
    body = _full_decision_body()
    body["result"][field] = value
    # json.dumps escapes non-ASCII (a lone surrogate as \ud800), as OPA does.
    client = _client(lambda r: httpx.Response(200, content=json.dumps(body).encode()))
    with pytest.raises(OpaResponseError, match=rf"OPA result '{field}'"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())


@pytest.mark.parametrize("body", [b"null", b"[]", b'"x"', b"3"])
def test_a_non_object_body_raises_response_error(body):
    """Valid JSON that is not an object (a misconfigured decision path or
    base URL can return one) is an unusable answer too."""
    client = _client(lambda r: httpx.Response(200, content=body))
    with pytest.raises(OpaResponseError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())


def test_a_deeply_nested_body_raises_response_error():
    # json raises RecursionError, not a ValueError, past the interpreter's
    # recursion limit.
    client = _client(lambda r: httpx.Response(200, content=b"[" * 100_000 + b"]" * 100_000))
    with pytest.raises(OpaResponseError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())


def test_a_rejected_answer_is_quoted_briefly():
    # The leg-ready driver logs the error at every wake while the stream holds.
    body = _full_decision_body()
    body["result"]["confidence"] = 2
    body["result"]["explanation"] = "x" * 2_000_000
    client = _client(lambda r: httpx.Response(200, json=body))
    with pytest.raises(OpaResponseError) as info:
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert len(str(info.value)) < 1_000
    assert len(info.value.detail) < 1_000  # what OPA answered, kept apart (review round 8), cut too


def test_integral_confidence_is_accepted():
    # JSON has one number type; an integral confidence is a valid number.
    body = _full_decision_body()
    body["result"]["confidence"] = 1
    client = _client(lambda r: httpx.Response(200, json=body))
    confidence = client.evaluate(interaction_id="ix1", opa_input=_opa_input()).confidence
    assert confidence == 1.0 and isinstance(confidence, float)


def test_malformed_json_raises_response_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not json{{{")

    client = _client(handler)
    with pytest.raises(OpaResponseError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())


# --- HTTP error handling -----------------------------------------------------


def test_non_200_raises_request_error_after_exhausting_retries():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500, text="internal error")

    client = _client(handler, max_retries=2)
    with pytest.raises(OpaRequestError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 3  # initial attempt + 2 retries


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_a_permanent_status_is_not_retried(status):
    """Review round 5, finding 8: only what is_transient treats as transient is retried; a
    400 (OPA refusing the input) fails the same on every attempt, so one request."""
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(status, text="bad input")

    client = _client(handler, max_retries=2)
    with pytest.raises(OpaRequestError, match=f"status {status}"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 1


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_a_transient_status_is_retried(status):
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(status, text="try again")

    client = _client(handler, max_retries=2)
    with pytest.raises(OpaRequestError, match="after 3 attempt"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 3


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("refused"),
        httpx.ReadError("reset"),
        httpx.WriteError("broken pipe"),
        httpx.RemoteProtocolError("reset"),
    ],
    ids=lambda e: type(e).__name__,
)
def test_a_transient_transport_error_is_retried(error):
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise error

    client = _client(handler, max_retries=2)
    with pytest.raises(OpaRequestError, match="after 3 attempt"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 3


@pytest.mark.parametrize(
    "error",
    [
        httpx.UnsupportedProtocol("Request URL is missing an 'http://' or 'https://' protocol."),
        httpx.LocalProtocolError("illegal header"),
        httpx.ProxyError("proxy refused"),
        httpx.CloseError("close failed"),
    ],
    ids=lambda e: type(e).__name__,
)
def test_a_permanent_transport_error_is_raised_after_one_attempt(error):
    """Review round 8, finding 5: every httpx.TransportError was retried, so a base URL with no
    scheme (UnsupportedProtocol) failed every attempt, with backoff, and was reported as
    "failed after 3 attempt(s)", hiding the configuration error. Only a timeout and a
    connect, read, write or remote-protocol error are retried; any other is raised at once,
    naming its type."""
    calls = {"n": 0}
    waits: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise error

    client = _client(handler, max_retries=2, sleep=waits.append)
    with pytest.raises(OpaRequestError, match=type(error).__name__) as raised:
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 1 and waits == []
    assert "attempt" not in str(raised.value)
    assert raised.value.__cause__ is error


def test_a_base_url_with_no_scheme_is_one_attempt():
    """UnsupportedProtocol through a real httpx.Client: no transport is reached."""
    from sentry.data_rules.opa import create_opa_client

    client = create_opa_client(base_url="opa:8181", max_retries=2)
    with pytest.raises(OpaRequestError, match="UnsupportedProtocol") as raised:
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert isinstance(raised.value.__cause__, httpx.UnsupportedProtocol)


def test_timeout_raises_opa_timeout_error_after_exhausting_retries():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.TimeoutException("timed out")

    client = _client(handler, max_retries=1)
    with pytest.raises(OpaTimeoutError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 2  # initial attempt + 1 retry


def test_retry_then_succeed():
    """The first call fails, the retry succeeds — the client must not raise
    and must return the successful decision."""
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="unavailable")
        return httpx.Response(200, json=_full_decision_body())

    client = _client(handler, max_retries=2)
    decision = client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.risk_level == "high"
    assert calls["n"] == 2


def test_no_retries_configured_raises_on_first_failure():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500)

    client = _client(handler, max_retries=0)
    with pytest.raises(OpaRequestError):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 1


@pytest.mark.parametrize("max_retries", [-1, -5])
def test_a_negative_retry_budget_is_no_retry_and_opa_is_still_asked(max_retries):
    # Review round 3: a negative max_retries made no attempt, so OPA was never called.
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500)

    client = _client(handler, max_retries=max_retries)
    with pytest.raises(OpaRequestError, match="after 1 attempt"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 1
    calls["n"] = 0

    def answers(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json=_full_decision_body())

    assert _client(answers, max_retries=max_retries).evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 1


def test_the_retry_budget_is_clamped_once_in_the_client(monkeypatch):
    # Review round 4: clamped in create_opa_client, again in OpaClient, and once more on
    # every evaluate.
    from sentry.data_rules import opa as opa_module

    clamped = []
    real = opa_module.attempts

    def spy(retries):
        clamped.append(retries)
        return real(retries)

    monkeypatch.setattr(opa_module, "attempts", spy)
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500)

    client = _client(handler, max_retries=-2)
    assert clamped == [-2]
    for _ in range(2):
        with pytest.raises(OpaRequestError, match="after 1 attempt"):
            client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert clamped == [-2] and calls["n"] == 2
    create_opa_client(base_url="http://opa:8181", max_retries=-3)
    assert clamped == [-2, -3]


def test_create_opa_client_clamps_a_negative_retry_budget():
    assert create_opa_client(base_url="http://opa:8181", max_retries=-3)._attempts == 1


# --- waits between attempts, and the call's deadline (review round 6, finding 7) --------


def test_retries_wait_a_backoff_that_doubles_never_back_to_back():
    clock = _FakeClock()
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503, text="unavailable")

    client = _client(handler, max_retries=3, clock=clock, sleep=clock.sleep)
    with pytest.raises(OpaRequestError, match="after 4 attempt"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert calls["n"] == 4
    assert clock.waits == pytest.approx([DEFAULT_BACKOFF_SECONDS * f for f in (1, 2, 4)]) == [0.1, 0.2, 0.4]


@pytest.mark.parametrize(
    ("retry_after", "wait"), [("0.5", 0.5), ("0", 0.0), ("30", DEFAULT_MAX_WAIT_SECONDS), ("nan", 0.1)]
)
@pytest.mark.parametrize("status", [429, 503])
def test_a_retry_after_is_honoured_capped(status, retry_after, wait):
    clock = _FakeClock()

    def handler(request: httpx.Request) -> httpx.Response:
        if clock.waits:
            return httpx.Response(200, json=_full_decision_body())
        return httpx.Response(status, headers={"Retry-After": retry_after}, text="slow down")

    client = _client(handler, max_retries=2, clock=clock, sleep=clock.sleep)
    assert client.evaluate(interaction_id="ix1", opa_input=_opa_input()).risk_level == "high"
    assert clock.waits == [wait]


def test_no_retry_starts_past_the_deadline_and_the_last_failure_is_raised():
    # Each answer takes 1.5 s: attempts at 0, 1.6 and 3.3 s; the next would wait 0.4 s
    # from 4.8 s, past the 4 s deadline, so it is never made.
    clock = _FakeClock()
    timeouts: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions["timeout"]["read"])
        clock.now += 1.5
        return httpx.Response(503, text="unavailable")

    client = _client(handler, max_retries=10, clock=clock, sleep=clock.sleep)
    with pytest.raises(OpaRequestError, match="after 3 attempt.*4 s deadline"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert clock.waits == pytest.approx([0.1, 0.2])
    # Each attempt's timeout is the time left, at most the client's own.
    assert timeouts == pytest.approx([4.0, 2.4, 0.7])


def test_a_timeout_past_the_deadline_is_a_timeout_error():
    clock = _FakeClock()

    def handler(request: httpx.Request) -> httpx.Response:
        clock.now += request.extensions["timeout"]["read"]
        raise httpx.ReadTimeout("timed out", request=request)

    client = _client(handler, max_retries=5, clock=clock, sleep=clock.sleep, deadline_seconds=2)
    with pytest.raises(OpaTimeoutError, match="after 1 attempt.*2 s deadline"):
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert clock.now == 2


def test_the_deadline_caps_the_clients_own_timeout():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"])
        return httpx.Response(200, json=_full_decision_body())

    http_client = httpx.Client(
        base_url="http://opa-test:8181", transport=httpx.MockTransport(handler), timeout=httpx.Timeout(5, connect=1)
    )
    OpaClient(http_client=http_client, decision_path="/d", max_retries=0, deadline_seconds=3).evaluate(
        interaction_id="ix1", opa_input=_opa_input()
    )
    assert seen[0] == pytest.approx({"connect": 1, "read": 3, "write": 3, "pool": 3}, abs=0.01)


@pytest.mark.parametrize(
    "timing",
    [
        {"deadline_seconds": 0},
        {"deadline_seconds": -1},
        {"deadline_seconds": float("inf")},
        {"backoff_seconds": float("nan")},
        {"max_wait_seconds": -0.1},
    ],
)
def test_a_deadline_or_a_wait_that_is_not_a_time_is_refused(timing):
    with pytest.raises(ValueError, match="seconds"):
        _client(lambda request: httpx.Response(200), **timing)


def test_the_default_deadline_is_below_dams_gate_wait():
    assert DEFAULT_DEADLINE_SECONDS == 4 < 6
    assert create_opa_client(base_url="http://opa:8181")._deadline == DEFAULT_DEADLINE_SECONDS
    assert create_opa_client(base_url="http://opa:8181", deadline_seconds=2.5)._deadline == 2.5


# --- create_opa_client factory --------------------------------------------------


def test_create_opa_client_returns_an_opa_client():
    client = create_opa_client(base_url="http://opa:8181")
    assert isinstance(client, OpaClient)


def test_create_opa_client_needs_a_base_url():
    with pytest.raises(TypeError, match="base_url"):
        create_opa_client()


def test_create_opa_client_uses_the_defaults(monkeypatch: pytest.MonkeyPatch):
    calls = {"n": 0}
    built = {}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        assert str(request.url) == "http://opa-test:8181" + DEFAULT_DECISION_PATH
        return httpx.Response(
            200,
            json={
                "result": {
                    "risk_level": "low",
                    "enforcement_type": None,
                    "allowed_actions": [],
                    "explanation": None,
                    "triggered_rules": [],
                    "confidence": None,
                    "policy_version": None,
                }
            },
        )

    real_client_cls = httpx.Client

    def client_cls(**kwargs):
        built.update(kwargs)
        return real_client_cls(
            base_url=kwargs["base_url"],
            timeout=kwargs["timeout"],
            transport=httpx.MockTransport(handler),
        )

    monkeypatch.setattr("sentry.data_rules.opa.httpx.Client", client_cls)
    client = create_opa_client(base_url="http://opa-test:8181")
    decision = client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert decision.risk_level == "low"
    assert calls["n"] == 1
    assert built == {"base_url": "http://opa-test:8181", "timeout": DEFAULT_TIMEOUT_SECONDS}
    assert client._attempts == DEFAULT_MAX_RETRIES + 1 == 3
    assert DEFAULT_DECISION_PATH == "/v1/data/data_governance/policy_decision"


def test_create_opa_client_reads_no_environment(monkeypatch: pytest.MonkeyPatch):
    """dg's settings (RISK_OPA_*) are dg's to read and pass in."""
    monkeypatch.setenv("RISK_OPA_DECISION_PATH", "/v1/data/elsewhere")
    monkeypatch.setenv("RISK_OPA_MAX_RETRIES", "7")
    client = create_opa_client(base_url="http://opa:8181")
    assert client._decision_path == DEFAULT_DECISION_PATH
    assert client._attempts == DEFAULT_MAX_RETRIES + 1


def test_create_opa_client_honors_max_retries_override():
    client = create_opa_client(base_url="http://opa:8181", max_retries=0)
    assert client._attempts == 1


def test_create_opa_client_honors_decision_path_override():
    client = create_opa_client(base_url="http://opa:8181", decision_path="/v1/data/custom/path")
    assert client._decision_path == "/v1/data/custom/path"


def test_create_opa_client_honors_timeout_override():
    client = create_opa_client(base_url="http://opa:8181", timeout_seconds=0.5)
    assert client._http_client.timeout == httpx.Timeout(0.5)


# --- an error's message never quotes OPA's answer (review round 8, finding 4) ----------------

_ECHO = "jane.doe@example.com"


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (400, f"bad input {_ECHO}", OpaRequestError),
        (200, json.dumps({"result": {"risk_level": 7, "echo": _ECHO}}), OpaResponseError),
        (200, json.dumps({"echo": _ECHO}), OpaResponseError),
        (200, json.dumps({"result": {"risk_level": "high", "confidence": 9, "echo": _ECHO}}), OpaResponseError),
    ],
    ids=["status", "risk_level", "no-result", "confidence"],
)
def test_an_errors_message_never_quotes_opas_answer_its_detail_does(status, body, error):
    """The messages quoted up to 300 characters of OPA's body or decision, which may echo the
    call's input, and a message reaches a decision's reason and the caller's logs. The answer
    is the error's detail, for a caller that chooses where to log it."""
    client = _client(lambda request: httpx.Response(status, text=body), max_retries=0)
    with pytest.raises(error) as raised:
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert _ECHO not in str(raised.value)
    assert _ECHO in raised.value.detail


def test_a_retried_failures_detail_is_kept_out_of_its_message():
    client = _client(lambda request: httpx.Response(503, text=f"busy {_ECHO}"), max_retries=1)
    with pytest.raises(OpaRequestError, match="after 2 attempt") as raised:
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert _ECHO not in str(raised.value) and _ECHO in raised.value.detail


@pytest.mark.parametrize("status", [400, 500])
def test_a_policy_puts_failure_never_quotes_opas_answer(status):
    client = _client(lambda request: httpx.Response(status, text=f"rego_parse_error near {_ECHO}"))
    with pytest.raises(OpaRequestError) as raised:
        client.put_policy("package x")
    assert _ECHO not in str(raised.value) and _ECHO in raised.value.detail


@pytest.mark.parametrize(
    ("body", "error"),
    [(b"not json", "JSONDecodeError"), (b'{"result": "\xff"}', "UnicodeDecodeError")],
    ids=["not-json", "not-utf-8"],
)
def test_an_answer_that_is_not_json_names_the_error_type_only(body, error):
    """Review round 9, finding 4: the message interpolated the decode error, which the other
    paths keep in .detail. It names the error's type; what the decoder said is its detail."""
    client = _client(lambda request: httpx.Response(200, content=body))
    with pytest.raises(OpaResponseError) as raised:
        client.evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert str(raised.value) == f"OPA response was not valid JSON ({error})"
    assert type(raised.value.__cause__).__name__ == error
    assert raised.value.detail == repr(str(raised.value.__cause__))


# --- the last failure decides what is raised (review round 10, finding 5) -------------------


def test_a_5xx_after_a_timeout_raises_a_request_error_with_its_detail():
    """evaluate raised OpaTimeoutError whenever any attempt had timed out, even when the last
    failure was a 5xx. The last failure's type is raised, with its detail, from it."""
    answers = iter([httpx.TimeoutException("timed out"), httpx.Response(503, text="draining")])

    def handler(request: httpx.Request) -> httpx.Response:
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with pytest.raises(OpaRequestError) as raised:
        _client(handler, max_retries=1).evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert not isinstance(raised.value, OpaTimeoutError)
    assert str(raised.value) == "OPA request failed after 2 attempt(s) (last: status 503; earlier: TimeoutException)"
    assert raised.value.detail == repr("draining")
    assert isinstance(raised.value.__cause__, OpaRequestError) and "status 503" in str(raised.value.__cause__)


def test_a_timeout_after_a_5xx_raises_a_timeout_error():
    answers = iter([httpx.Response(503, text="draining"), httpx.ReadTimeout("timed out")])

    def handler(request: httpx.Request) -> httpx.Response:
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with pytest.raises(OpaTimeoutError) as raised:
        _client(handler, max_retries=1).evaluate(interaction_id="ix1", opa_input=_opa_input())
    assert str(raised.value) == "OPA did not respond after 2 attempt(s) (last: ReadTimeout; earlier: status 503)"
    assert isinstance(raised.value.__cause__, httpx.ReadTimeout)
