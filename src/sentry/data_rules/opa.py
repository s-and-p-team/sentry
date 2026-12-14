"""The OPA client: one decision per interaction, from the compiled policy. Moved from
dg's ``data_governance/risk/engine/opa.py`` (dg issue #101).

Calls OPA once per **interaction**, not per span: the interaction's evidence feeds
*into* the request body (:func:`sentry.data_rules.opa_input.build_opa_input`) rather
than fanning out into per-span calls.

Built on ``httpx``. Retries on a transient failure (timeout, connection error, a 5xx,
408 or 429) up to ``max_retries`` additional attempts, waiting between them (a short
backoff, or OPA's ``Retry-After``, capped) and never past the call's deadline, then
raises a typed error so the caller can
distinguish "OPA is unreachable/erroring" (:class:`OpaRequestError` /
:class:`OpaTimeoutError`) from "OPA answered but the payload is unusable"
(:class:`OpaResponseError`).

Every setting is a parameter: :func:`create_opa_client` takes the base URL, and the
decision path, timeout and retries default to :data:`DEFAULT_DECISION_PATH`,
:data:`DEFAULT_TIMEOUT_SECONDS` and :data:`DEFAULT_MAX_RETRIES` (dg's defaults), and the
call's deadline and backoff to :data:`DEFAULT_DEADLINE_SECONDS`,
:data:`DEFAULT_BACKOFF_SECONDS` and :data:`DEFAULT_MAX_WAIT_SECONDS`. The
caller reads its own configuration (dg: ``RISK_OPA_BASE_URL``, ``RISK_OPA_DECISION_PATH``,
``RISK_OPA_TIMEOUT_SECONDS``, ``RISK_OPA_MAX_RETRIES``).
"""

from __future__ import annotations

import dataclasses
import json
import math
import time
from collections.abc import Callable
from typing import Any

import httpx

from sentry.data_rules.rego import RULE_ORIGINS
from sentry.util.text import is_text
from sentry.util.upstream import attempts, is_transient, retry_after

__all__ = [
    "DEFAULT_BACKOFF_SECONDS",
    "DEFAULT_DEADLINE_SECONDS",
    "DEFAULT_DECISION_PATH",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_MAX_WAIT_SECONDS",
    "DEFAULT_POLICY_ID",
    "DEFAULT_TIMEOUT_SECONDS",
    "OpaClient",
    "OpaDecision",
    "OpaError",
    "OpaPolicyRefused",
    "OpaRequestError",
    "OpaResponseError",
    "OpaTimeoutError",
    "create_opa_client",
]

#: Where the compiled policy's decision is: every module :mod:`sentry.data_rules.rego`
#: compiles declares ``package data_governance`` and a ``policy_decision`` rule.
DEFAULT_DECISION_PATH = "/v1/data/data_governance/policy_decision"
#: The id the compiled policy is PUT under (dg's ``RISK_OPA_POLICY_ID``).
DEFAULT_POLICY_ID = "data_governance"
#: Seconds one attempt may take.
DEFAULT_TIMEOUT_SECONDS: float = 5
#: Attempts after the first: 2 means at most 3 in all.
DEFAULT_MAX_RETRIES = 2
#: Seconds one evaluate may take in all, its attempts and the waits between them: below
#: DAM's gate wait (6 s), so a slow OPA is an undecided answer before the gate gives up.
DEFAULT_DEADLINE_SECONDS: float = 4
#: The wait before the first retry; it doubles before each next one.
DEFAULT_BACKOFF_SECONDS: float = 0.1
#: The longest wait between two attempts, a ``Retry-After`` included.
DEFAULT_MAX_WAIT_SECONDS: float = 1


#: The httpx errors :meth:`OpaClient.evaluate` retries, beside a timeout: a connection that
#: could not be made or broke while reading or writing, or a peer that broke the protocol
#: (a dropped keep-alive). Every other transport error (``UnsupportedProtocol``,
#: ``LocalProtocolError``, ``ProxyError``, ...) fails the same on every attempt.
_TRANSIENT_TRANSPORT_ERRORS: tuple[type[httpx.HTTPError], ...] = (
    httpx.ConnectError,
    httpx.ReadError,
    httpx.WriteError,
    httpx.RemoteProtocolError,
)


class OpaError(Exception):
    """Base class for every error this client raises.

    Its message (``str(exc)``) never quotes what OPA answered: a response body, or a
    decision, may echo the call's input, and the message reaches a decision's reason, a
    :class:`~sentry.store.PublishFailed` and the caller's logs. What OPA answered, cut to
    300 characters, is :attr:`detail` (``None`` when there is none), for a caller to log
    where the call's data may go (at debug, say)."""

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.detail = detail


class OpaTimeoutError(OpaError):
    """OPA did not respond within the configured timeout, even after retries."""


class OpaRequestError(OpaError):
    """The HTTP request failed (connection error or non-2xx status), even
    after retries."""


class OpaPolicyRefused(OpaRequestError):
    """OPA answered the policy PUT with a 4xx: it did not take the policy (a parse or compile
    error, say), so it serves what it had. Any other failure of the PUT (a timeout, a transport
    error, a 5xx) leaves it unknown whether OPA took it."""


class OpaResponseError(OpaError):
    """OPA responded with a 2xx status but the body could not be parsed into
    a decision (malformed JSON, missing ``result``, missing required
    field)."""


@dataclasses.dataclass(frozen=True)
class OpaDecision:
    """One parsed OPA policy decision. Mirrors
    :class:`sentry.data_rules.opa_input.PolicyDecision`'s fields —
    this is the raw parsed form; a caller (dg's ``compute.py``) maps it into that
    dataclass (or persists it directly, they are field-for-field identical) rather
    than the two modules importing from each other."""

    risk_level: str
    enforcement_type: str | None
    allowed_actions: list[str]
    explanation: str | None
    triggered_rules: list[str]
    confidence: float | None
    policy_version: str | None
    #: Each fired rule written from text, by id, to its sentence, as the policy OPA serves
    #: states it (``rule_explanations``); empty for a policy compiled before it was emitted.
    rule_explanations: dict[str, str] = dataclasses.field(default_factory=dict)
    #: Each fired rule, by id, to its origin (``rule_origins``: :data:`~sentry.data_rules.rego.ORIGIN_OPERATOR`
    #: or :data:`~sentry.data_rules.rego.ORIGIN_WRITTEN`); empty for a policy compiled before it
    #: was emitted, and a rule it does not name is an operator's.
    rule_origins: dict[str, str] = dataclasses.field(default_factory=dict)
    #: The revision of the compiled policy that answered (``policy_revision``:
    #: :func:`sentry.data_rules.rego.policy_revision`), distinct for two policies that compile
    #: differently whatever their ``policy_version``; ``None`` for a policy compiled before it
    #: was emitted.
    policy_revision: str | None = None


_SHOWN = 300  # characters of what OPA answered kept as an error's detail, never in its message


def _brief(value: Any) -> str:
    text = repr(value)
    return text if len(text) <= _SHOWN else f"{text[:_SHOWN]}… ({len(text)} chars)"


def _detail(exc: BaseException | None) -> str | None:
    """What *exc* says, as an :class:`OpaError`'s :attr:`~OpaError.detail`: its own detail
    for an OpaError, else its message cut as :func:`_brief` cuts (an httpx error's message
    may quote the bytes OPA sent)."""
    if exc is None:
        return None
    return exc.detail if isinstance(exc, OpaError) else _brief(str(exc))


def _retries_failed(
    failures: list[tuple[str, BaseException, str | None]], tries: int, at_deadline: str
) -> tuple[OpaError, BaseException | None]:
    """The error :meth:`OpaClient.evaluate` raises when no attempt answered, and what it is
    raised from: the last failure's type (:class:`OpaTimeoutError` for a timeout, else
    :class:`OpaRequestError`), with its detail, from the last failure. Its message names
    what each failure was (a timeout's or a transport error's type, a status), the last and
    the earlier ones, never what OPA said."""
    if not failures:  # the deadline passed before the first attempt
        return OpaRequestError(f"OPA request failed after {tries} attempt(s){at_deadline}"), None
    kind, cause, detail = failures[-1]
    earlier = f"; earlier: {', '.join(k for k, _, _ in failures[:-1])}" if len(failures) > 1 else ""
    if isinstance(cause, httpx.TimeoutException):
        error: OpaError = OpaTimeoutError(
            f"OPA did not respond after {tries} attempt(s) (last: {kind}{earlier}){at_deadline}", detail=detail
        )
    else:
        error = OpaRequestError(
            f"OPA request failed after {tries} attempt(s) (last: {kind}{earlier}){at_deadline}", detail=detail
        )
    return error, cause


# Identifiers (risk_level, enforcement_type, rule ids) are indexed columns of
# the risk record: a btree entry holds at most ~2.7 kB, so an over-long one
# fails the record insert after its decision is already cached, and every
# re-delivery reuses that decision. The cap keeps them far from the limit.
_MAX_IDENTIFIER = 256


def _is_identifier(value: Any) -> bool:
    return is_text(value) and 0 < len(value) <= _MAX_IDENTIFIER


def _optional_str(result: dict[str, Any], key: str, accept: Callable[[Any], bool] = is_text) -> str | None:
    value = result.get(key)
    if value is not None and not accept(value):
        raise OpaResponseError(f"OPA result {key!r} must be a string", detail=_brief(result))
    return value


def _str_list(result: dict[str, Any], key: str, accept: Callable[[Any], bool] = is_text) -> list[str]:
    value = result.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(accept(v) for v in value):
        raise OpaResponseError(f"OPA result {key!r} must be a list of strings", detail=_brief(result))
    return list(value)


def _explanations(result: dict[str, Any]) -> dict[str, str]:
    value = result.get("rule_explanations")
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(_is_identifier(k) and is_text(v) for k, v in value.items()):
        raise OpaResponseError(
            "OPA result 'rule_explanations' must map rule ids to their sentences", detail=_brief(result)
        )
    return dict(value)


def _origins(result: dict[str, Any]) -> dict[str, str]:
    value = result.get("rule_origins")
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(_is_identifier(k) and v in RULE_ORIGINS for k, v in value.items()):
        raise OpaResponseError(
            f"OPA result 'rule_origins' must map rule ids to one of {', '.join(RULE_ORIGINS)}", detail=_brief(result)
        )
    return dict(value)


def _confidence(result: dict[str, Any]) -> float | None:
    value = result.get("confidence")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
        raise OpaResponseError("OPA result 'confidence' must be a number in [0, 1]", detail=_brief(result))
    return float(value)


def _parse_decision(body: Any) -> OpaDecision:
    """Parse and shape-check OPA's answer. Every field is checked here, at
    the boundary, so a malformed answer surfaces as :class:`OpaResponseError`
    — which dg's leg-ready observer turns into a loud hold that an operator
    can fix by reloading the policy — rather than as a ``TypeError`` or
    ``ValueError`` deeper in the engine, which would crash the consumer and
    re-crash it on the same leg. A string must be one Postgres TEXT can
    store (no NUL, valid UTF-8), and an identifier — ``risk_level``,
    ``enforcement_type``, a rule id — one the record's indexes can hold
    (at most 256 characters), or the database write would fail the same
    way. Values are not checked against a vocabulary: ``risk_level`` /
    ``enforcement_type`` are open, policy-owned text (migration 0017), and
    the engine ranks an unknown value as it fails closed (an unknown enforcement type is
    restrictive, :mod:`sentry.data_rules.opa_input`). ``confidence`` may arrive as an
    integer: JSON has one number type."""
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict):
        raise OpaResponseError("OPA response missing 'result' object", detail=_brief(body))
    risk_level = result.get("risk_level")
    if risk_level is None:
        raise OpaResponseError("OPA result missing required 'risk_level'", detail=_brief(result))
    if not _is_identifier(risk_level):
        raise OpaResponseError(
            f"OPA result 'risk_level' must be a non-empty string of at most {_MAX_IDENTIFIER} characters",
            detail=_brief(result),
        )
    return OpaDecision(
        risk_level=risk_level,
        enforcement_type=_optional_str(result, "enforcement_type", _is_identifier),
        allowed_actions=_str_list(result, "allowed_actions"),
        explanation=_optional_str(result, "explanation"),
        triggered_rules=_str_list(result, "triggered_rules", _is_identifier),
        confidence=_confidence(result),
        policy_version=_optional_str(result, "policy_version"),
        rule_explanations=_explanations(result),
        rule_origins=_origins(result),
        policy_revision=_optional_str(result, "policy_revision", _is_identifier),
    )


class OpaClient:
    """Thin synchronous wrapper over one ``httpx.Client`` for OPA decision
    calls.

    *http_client* is injected (rather than constructed internally from a base
    URL) so tests can supply an ``httpx.MockTransport``-backed client with no
    real network, and so the caller controls the client's lifecycle
    (connection pooling, close on shutdown).
    """

    def __init__(
        self,
        *,
        http_client: httpx.Client,
        decision_path: str,
        max_retries: int,
        deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
        backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
        max_wait_seconds: float = DEFAULT_MAX_WAIT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        for name, value in (
            ("deadline_seconds", deadline_seconds),
            ("backoff_seconds", backoff_seconds),
            ("max_wait_seconds", max_wait_seconds),
        ):
            if not (isinstance(value, (int, float)) and math.isfinite(value) and value >= 0):
                raise ValueError(f"{name} is a finite number of seconds, at least 0, not {value!r}")
        if deadline_seconds <= 0:
            raise ValueError(f"deadline_seconds is more than 0, not {deadline_seconds!r}")
        self._http_client = http_client
        self._decision_path = decision_path
        # Clamped once, here, as the LLM client and upstream clamp theirs: a negative is no
        # retry, never no attempt. The attempts each evaluate makes.
        self._attempts = attempts(max_retries)
        self._deadline = float(deadline_seconds)
        self._backoff = float(backoff_seconds)
        self._max_wait = float(max_wait_seconds)
        self._clock = clock
        self._sleep = sleep

    def _wait(self, retry: int, error: BaseException | None) -> float:
        """The wait before retry *retry* (1 for the first): the error's ``Retry-After``
        when it asks for one, else the backoff doubled each time; at most the longest wait."""
        asked = retry_after(error)
        wait = self._backoff * 2 ** (retry - 1) if asked is None else asked
        return min(wait, self._max_wait)

    def _timeout(self, remaining: float) -> httpx.Timeout:
        """The client's timeout, each part at most *remaining* seconds: no attempt runs
        past the call's deadline."""
        configured = self._http_client.timeout

        def cap(value: float | None) -> float:
            return remaining if value is None else min(value, remaining)

        return httpx.Timeout(
            connect=cap(configured.connect),
            read=cap(configured.read),
            write=cap(configured.write),
            pool=cap(configured.pool),
        )

    def evaluate(
        self,
        *,
        interaction_id: str,
        opa_input: dict[str, Any],
    ) -> OpaDecision:
        """Call OPA once for this interaction and return the parsed decision.

        *opa_input* is the schema-conformant payload built by
        :func:`sentry.data_rules.opa_input.build_opa_input` — this
        method adds only the ``interaction_id`` routing key alongside it
        (OPA needs to know which interaction it is evaluating, but that is
        not part of ``opa_input.schema.json`` itself, which describes the
        event being evaluated, not routing metadata) and never mutates the
        dict it was given.

        Retries up to ``max_retries`` additional times (so ``max_retries=2``
        means at most 3 attempts total, and a negative is 0: one attempt), never
        back-to-back: before retry *n* it waits ``backoff_seconds * 2**(n-1)`` (0.1 s,
        0.2 s, ...), or the ``Retry-After`` a 429 or 5xx asks for
        (:func:`sentry.util.upstream.retry_after`), at most ``max_wait_seconds``. The
        whole call, attempts and waits, takes at most ``deadline_seconds`` (4 s by
        default, below DAM's 6 s gate wait): each attempt's timeout is capped to the time
        left, and a retry that would start past the deadline is not made; the last
        failure is raised, so the caller answers undecided: an :class:`OpaTimeoutError` when
        the last attempt timed out, an :class:`OpaRequestError` when it failed otherwise (a
        5xx after a timeout, say), with that failure's detail, its message naming the
        earlier failures' kinds. Retries a transient failure
        only: a timeout (``httpx.TimeoutException``: connect, read, write or pool), a
        connection or I/O error (:data:`_TRANSIENT_TRANSPORT_ERRORS`: ``ConnectError``,
        ``ReadError``, ``WriteError``, ``RemoteProtocolError``), and the statuses
        :func:`sentry.util.upstream.is_transient` treats as transient (a 5xx, a 408 or a
        429). Any other status (a 400 for an input OPA refuses) fails the same on every
        attempt, so it raises :class:`OpaRequestError` at once, as does any other httpx
        error: a permanent transport one (``UnsupportedProtocol`` for a base URL with no
        scheme, ``LocalProtocolError``, ``ProxyError``, ...) or one that is not a
        transport error. A response-parsing failure (malformed JSON, missing
        required field) is NOT retried either — retrying an unparseable response
        from a reachable, responding OPA would not help.
        """
        payload = {
            "input": {
                "interaction_id": interaction_id,
                **opa_input,
            }
        }

        # Each failed attempt, in order: (what it was, for the message; the error raised
        # from; its detail). The last decides what is raised.
        failures: list[tuple[str, BaseException, str | None]] = []
        # What the wait before the next retry reads its Retry-After from.
        last_failure: BaseException | None = None
        start = self._clock()
        tries = 0
        at_deadline = ""
        for retry in range(self._attempts):
            if retry:
                wait = self._wait(retry, last_failure)
                if self._clock() + wait >= start + self._deadline:
                    at_deadline = f", stopped at the {self._deadline:g} s deadline"
                    break
                self._sleep(wait)
            remaining = start + self._deadline - self._clock()
            if remaining <= 0:
                at_deadline = f", stopped at the {self._deadline:g} s deadline"
                break
            tries += 1
            try:
                response = self._http_client.post(self._decision_path, json=payload, timeout=self._timeout(remaining))
            except httpx.TimeoutException as exc:
                last_failure = exc
                failures.append((type(exc).__name__, exc, _detail(exc)))
                continue
            except httpx.HTTPError as exc:
                if not isinstance(exc, _TRANSIENT_TRANSPORT_ERRORS):
                    raise OpaRequestError(
                        f"OPA request failed ({type(exc).__name__})", detail=_brief(str(exc))
                    ) from exc
                last_failure = exc
                failures.append((type(exc).__name__, exc, _detail(exc)))
                continue

            if response.status_code // 100 != 2:
                error = OpaRequestError(f"OPA returned status {response.status_code}", detail=_brief(response.text))
                status = httpx.HTTPStatusError(str(error), request=response.request, response=response)
                if not is_transient(status):
                    raise error
                last_failure = status
                failures.append((f"status {response.status_code}", error, error.detail))
                continue

            try:
                body = response.json()
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise OpaResponseError(
                    f"OPA response was not valid JSON ({type(exc).__name__})", detail=_brief(str(exc))
                ) from exc
            return _parse_decision(body)

        error, cause = _retries_failed(failures, tries, at_deadline)
        raise error from cause

    def put_policy(self, rego: str, *, policy_id: str = DEFAULT_POLICY_ID) -> None:
        """PUT *rego* as the policy *policy_id* (OPA's policy API), once, with no retry:
        a publisher that wants retries is the caller (dg's ``_publish``).

        :class:`OpaPolicyRefused` when OPA refused it (a 4xx: it serves what it had);
        :class:`OpaTimeoutError` or :class:`OpaRequestError` when OPA could not be reached
        or answered anything else but 200, and so may or may not have taken it."""
        try:
            response = self._http_client.put(
                f"/v1/policies/{policy_id}", content=rego.encode(), headers={"Content-Type": "text/plain"}
            )
        except httpx.TimeoutException as exc:
            raise OpaTimeoutError(
                f"OPA did not respond to the policy PUT ({type(exc).__name__})", detail=_brief(str(exc))
            ) from exc
        except httpx.HTTPError as exc:
            raise OpaRequestError(f"OPA could not be reached ({type(exc).__name__})", detail=_brief(str(exc))) from exc
        if response.status_code // 100 == 4:
            raise OpaPolicyRefused(f"OPA refused the policy ({response.status_code})", detail=_brief(response.text))
        if response.status_code != 200:
            raise OpaRequestError(f"OPA did not take the policy ({response.status_code})", detail=_brief(response.text))

    def get_policy(self, *, policy_id: str = DEFAULT_POLICY_ID) -> str | None:
        """The text of the policy *policy_id* OPA serves (``GET /v1/policies/<id>``, its
        ``raw``), or ``None`` when OPA has none by that id (404: it restarted with no policy).
        Once, with no retry. :class:`OpaTimeoutError` or :class:`OpaRequestError` when OPA
        could not be reached or answered anything else; :class:`OpaResponseError` when its
        answer has no policy text."""
        try:
            response = self._http_client.get(f"/v1/policies/{policy_id}")
        except httpx.TimeoutException as exc:
            raise OpaTimeoutError(
                f"OPA did not respond to the policy GET ({type(exc).__name__})", detail=_brief(str(exc))
            ) from exc
        except httpx.HTTPError as exc:
            raise OpaRequestError(f"OPA could not be reached ({type(exc).__name__})", detail=_brief(str(exc))) from exc
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise OpaRequestError(f"OPA answered {response.status_code} for the policy", detail=_brief(response.text))
        try:
            raw = response.json()["result"]["raw"]
        except (ValueError, KeyError, TypeError) as exc:
            raise OpaResponseError(f"OPA's policy answer has no text ({type(exc).__name__})") from exc
        if not isinstance(raw, str):
            raise OpaResponseError("OPA's policy answer has no text")
        return raw


def create_opa_client(
    *,
    base_url: str,
    decision_path: str = DEFAULT_DECISION_PATH,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
) -> OpaClient:
    """Build an :class:`OpaClient` wired to a real ``httpx.Client`` for the OPA server
    at *base_url* (dg's is ``http://opa:8181``). Nothing is read from the environment:
    the caller passes its own settings. Tests that need control over the transport
    construct an :class:`OpaClient` directly."""
    http_client = httpx.Client(base_url=base_url, timeout=timeout_seconds)
    return OpaClient(
        http_client=http_client,
        decision_path=decision_path,
        max_retries=max_retries,
        deadline_seconds=deadline_seconds,
    )
