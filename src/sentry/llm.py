"""The LLM client for the policy split and the rules builder (needs the ``llm`` extra).

The ChatOpenAI client, its dedicated retry cadence, the schema-agnostic ``call_with_retry``
wrapper, and the sanitized LLM error vocabulary: one seam and one patch point for every
LLM consumer (the policy split, the rules builder, the policy digester).

**Settings are passed in.** ``build_llm`` and ``call_with_retry`` take an ``LLMSettings``;
a caller that has its own configuration (an integration, a test) builds one and passes it,
with no global state. With none given, ``load_llm_settings()`` reads today's ``LLM_*``
environment. A consumer with its own environment profile (the digester's ``DIGEST_LLM_*``)
passes ``load_llm_settings("DIGEST")``.

The client is built lazily (never at import). ``call_with_retry`` is error-agnostic: it
transport-retries transient failures and re-raises the ORIGINAL exception (never a tenacity
``RetryError``) so each caller can classify it. ``raise_sanitized`` turns a raw
transport/parse error into a typed, endpoint-free error (the raw error chained on
``__cause__`` for internal logs only); callers pass their own error subclasses so a
consumer can specialise the vocabulary.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, fields
from typing import Any, NoReturn, TypeVar

from langchain_core.messages import BaseMessage
from langchain_openai import ChatOpenAI
from pydantic import BaseModel, SecretStr

from sentry.util.env import env_num
from sentry.util.upstream import attempts, http_status, is_transient, upstream_retrying

_DEFAULT_LLM_REQUEST_TIMEOUT = 120.0
# Retries after the first attempt: three attempts in all, as the default has always made.
_DEFAULT_LLM_MAX_RETRIES = 2
_DEFAULT_LLM_RETRY_BACKOFF_MIN = 1.0
_DEFAULT_LLM_RETRY_BACKOFF_MAX = 30.0

_N = TypeVar("_N", int, float)
_Schema = TypeVar("_Schema", bound=BaseModel)


class LLMError(Exception):
    """Base for the sanitized LLM error vocabulary. Its message never carries the endpoint / host /
    API key; the raw transport error is chained on ``__cause__`` for internal logging only."""


class LLMAccessError(LLMError):
    """The LLM endpoint stayed unreachable after the transport retry budget was exhausted (a
    transient failure that never cleared)."""


class UnparseableLLMResponseError(LLMError):
    """The LLM was REACHABLE but its response could not be parsed / failed validation (a
    non-transient failure, so it is not retried). Distinct from ``LLMAccessError`` so a consumer can
    tell the two apart."""


class LLMCredentialsError(LLMError):
    """The LLM endpoint refused the request's credentials (HTTP 401: the API key is not valid) or
    their permissions (HTTP 403). Not transient, so not retried, and permanent until the key is
    fixed. Distinct from ``UnparseableLLMResponseError`` so the log names the real cause."""


# The HTTP statuses that mean the LLM endpoint refused the credentials, not the response.
_CREDENTIALS_STATUSES = frozenset({401, 403})


@dataclass(frozen=True)
class LLMSettings:
    """A single LLM consumer's fully-resolved parameter set — client params (endpoint, model, key,
    per-request timeout) and the dedicated retry cadence (``max_retries``, the retries after the
    first attempt, 0 for none; and the backoff bounds). Each
    consumer gets its OWN ``LLMSettings`` (built by the caller, or ``load_llm_settings`` from the
    environment) so consumers can differ on every knob.

    The key never appears in its ``repr`` or ``str`` (as :class:`sentry.util.secrets.Secret`):
    only whether it is set, ``api_key=<set>`` or ``api_key=<unset>``."""

    base_url: str | None
    model: str
    api_key: str
    request_timeout: float
    max_retries: int
    backoff_min: float
    backoff_max: float

    def __repr__(self) -> str:
        shown = (
            f"{f.name}=<{'set' if self.api_key else 'unset'}>"
            if f.name == "api_key"
            else f"{f.name}={getattr(self, f.name)!r}"
            for f in fields(self)
        )
        return f"LLMSettings({', '.join(shown)})"

    __str__ = __repr__


def _name(namespace: str, suffix: str) -> str:
    """The env var a setting is read from: ``{namespace}_LLM_{suffix}`` if ``namespace`` is set and
    the var is present; otherwise the shared ``LLM_{suffix}``. With an empty ``namespace`` (the
    default profile) this is the bare ``LLM_{suffix}``."""
    if namespace and f"{namespace}_LLM_{suffix}" in os.environ:
        return f"{namespace}_LLM_{suffix}"
    return f"LLM_{suffix}"


def _raw(namespace: str, suffix: str) -> str | None:
    """The value of the env var :func:`_name` names, or ``None`` when it is unset."""
    return os.getenv(_name(namespace, suffix))


def _num(namespace: str, suffix: str, default: _N, cast: type[_N], *, zero_ok: bool = False) -> _N:
    """A numeric setting, through :func:`sentry.util.env.env_num`: a missing, non-numeric,
    non-finite (``inf``, ``nan``) or non-positive value falls back to ``default``, so a knob can
    never set a zero, negative or endless backoff or timeout. With *zero_ok* (the retry budget)
    zero is kept: it means no retry."""
    zero = cast(0)
    return env_num(_name(namespace, suffix), default, cast, zero, exclusive=not zero_ok)


def load_llm_settings(namespace: str = "") -> LLMSettings:
    """Resolve an ``LLMSettings`` for one consumer from the environment. ``namespace=""`` reads the
    bare ``LLM_*`` vars (the default profile); a namespace like ``"DIGEST"`` reads ``DIGEST_LLM_*`` and
    falls back per-key to the shared ``LLM_*`` (then the built-in default). So an operator can set
    only ``LLM_*`` to drive both consumers, and override just the keys that must differ.

    The retry cadence is DELIBERATELY SEPARATE from the shared ``UPSTREAM_MAX_RETRIES``
    (``sentry.util.upstream``, which governs the other transport seams, for example the IdP): the LLM call is slower
    and fails differently, so it gets its own ``*_LLM_MAX_RETRIES`` / ``*_LLM_RETRY_BACKOFF_MIN`` /
    ``*_LLM_RETRY_BACKOFF_MAX`` knobs, each tolerant of unset / non-numeric values."""
    return LLMSettings(
        base_url=_raw(namespace, "BASE_URL"),
        model=_raw(namespace, "MODEL") or "",
        api_key=_raw(namespace, "API_KEY") or "",
        request_timeout=_num(namespace, "REQUEST_TIMEOUT", _DEFAULT_LLM_REQUEST_TIMEOUT, float),
        max_retries=_num(namespace, "MAX_RETRIES", _DEFAULT_LLM_MAX_RETRIES, int, zero_ok=True),
        backoff_min=_num(namespace, "RETRY_BACKOFF_MIN", _DEFAULT_LLM_RETRY_BACKOFF_MIN, float),
        backoff_max=_num(namespace, "RETRY_BACKOFF_MAX", _DEFAULT_LLM_RETRY_BACKOFF_MAX, float),
    )


def build_llm(settings: LLMSettings | None = None) -> ChatOpenAI:  # lazy -- NEVER called at import
    """The chat client for ``settings``; with none given, for ``load_llm_settings()`` (the ``LLM_*``
    environment, read at call time)."""
    if settings is None:
        settings = load_llm_settings()
    return ChatOpenAI(
        base_url=settings.base_url,
        model=settings.model,
        api_key=SecretStr(settings.api_key),
        temperature=0,
        # Fail fast on a stalled socket; retries are owned by call_with_retry's tenacity Retrying,
        # so disable the client's own so attempts don't multiply.
        timeout=settings.request_timeout,
        max_retries=0,
    )


def call_with_retry(runnable: Any, messages: list[BaseMessage], *, settings: LLMSettings | None = None) -> Any:
    """Invoke ``runnable`` on ``messages``, transport-retrying each ``.invoke()`` via a call-time
    tenacity ``Retrying`` on ``settings``' dedicated cadence. Schema-agnostic: the caller decides
    what the runnable is (a structured-output binding, or a bare chat model) and what its result
    means.

    The retry loop is the shared ``sentry.util.upstream.upstream_retrying`` on the LLM knobs: one
    attempt, then up to ``settings.max_retries`` retries (0: none). Only
    transient failures (``is_transient``: connection errors / timeouts / 5xx / HTTP 408 and 429) are
    retried; a 429 for an exhausted quota (``insufficient_quota``) and other permanent failures (bad
    request, validation error) fail identically on every attempt, so they surface immediately. A
    ``Retry-After`` on the error replaces the exponential backoff, up to ``settings.backoff_max``.
    ``reraise=True`` hands back the ORIGINAL last exception (never a tenacity ``RetryError``) so the
    caller can classify it exactly as the retry loop did — see ``raise_sanitized``.

    With no ``settings``, the cadence is read from the ``LLM_*`` environment (``load_llm_settings()``)
    at call time."""
    if settings is None:
        settings = load_llm_settings()
    retryer = upstream_retrying(
        attempts=attempts(settings.max_retries), backoff_min=settings.backoff_min, backoff_max=settings.backoff_max
    )
    return retryer(runnable.invoke, messages)


def raise_sanitized(
    err: BaseException,
    *,
    access_error: type[LLMError] = LLMAccessError,
    unparseable_error: type[LLMError] = UnparseableLLMResponseError,
    credentials_error: type[LLMError] = LLMCredentialsError,
) -> NoReturn:
    """Re-raise ``err`` as a typed, sanitized LLM error. A still-transient error (``is_transient``,
    also an HTTP 408 or a rate-limit 429) means the retry budget was exhausted against an unreachable
    LLM -> ``access_error``; an HTTP 401 / 403 means the LLM refused the credentials ->
    ``credentials_error``; anything else (also a 429 for an exhausted quota, which is permanent) means
    the LLM was reachable but its response was unusable -> ``unparseable_error``. The messages are
    STATIC (never ``str(err)``) so an endpoint / host / API key embedded in the raw error cannot leak;
    the raw error stays reachable via ``__cause__``. The access and unparseable messages end with the
    HTTP status of the error (``" (HTTP 404)"``) when it has one: a number only, so the ERROR log line
    (``log_by_type``) names the cause and still leaks nothing. Callers pass their own subclasses to
    specialise the error vocabulary (the rules builder folds these into its own error hierarchy)."""
    status = http_status(err)
    suffix = f" (HTTP {status})" if status is not None else ""
    if is_transient(err):
        raise access_error(f"LLM endpoint unreachable after exhausting transport retries{suffix}") from err
    if status in _CREDENTIALS_STATUSES:
        raise credentials_error("LLM endpoint rejected the credentials (HTTP 401/403)") from err
    raise unparseable_error(f"LLM returned an unparseable or schema-invalid response{suffix}") from err


#: The message of the access error a failure building the client raises: static, so the
#: endpoint and the key in the raw error never reach it (it is on ``__cause__``).
_BUILD_FAILED = "LLM client could not be built from its settings"


def structured_call(
    schema: type[_Schema],
    messages: list[BaseMessage],
    settings: LLMSettings | None,
    *,
    access_error: type[LLMError],
    unparseable_error: type[LLMError],
    credentials_error: type[LLMError],
) -> _Schema:
    """One structured LLM call: the client for ``settings`` (with none given, the ``LLM_*``
    environment, :func:`load_llm_settings`) bound to ``schema``, invoked on ``messages`` with
    :func:`call_with_retry`, and the answer validated against ``schema``. The seam of the
    rules builder (``graph._structured_call``) and the policy split (``split._split_call``),
    which pass their own error types.

    Every failure is raised as one of those, sanitised (its message static; the raw error
    on ``__cause__``, for internal logs only):

    - a failure building the client (:func:`build_llm`, or binding it to ``schema``: a bad
      setting, a client error naming the endpoint) is ``access_error``, the endpoint's
      configuration, as an unreachable endpoint is;
    - a failure of the call, or an answer that is not one (``None``, a dict that does not
      validate), is classified by :func:`raise_sanitized`: ``access_error`` (unreachable after
      the retries), ``credentials_error`` (401 or 403) or ``unparseable_error`` (anything
      else)."""
    if settings is None:
        settings = load_llm_settings()
    try:
        runnable = build_llm(settings).with_structured_output(schema)
    except Exception as err:  # noqa: BLE001 - a client error can name the endpoint and the key
        raise access_error(_BUILD_FAILED) from err
    try:
        result = call_with_retry(runnable, messages, settings=settings)
        return result if isinstance(result, schema) else schema.model_validate(result)
    except Exception as err:  # noqa: BLE001 - raw openai/httpx errors carry the URL and the body
        raise_sanitized(
            err, access_error=access_error, unparseable_error=unparseable_error, credentials_error=credentials_error
        )
