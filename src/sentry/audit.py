"""The optional audit span: a decision sent to dg's receiver, without waiting.

When an integration decides a call in-process (:func:`sentry.decide.decide`), dg's
pipeline never sees it, and dg's console would not show it. An :class:`AuditSender`
sends dg a record of each decided call, as the rossoctl sidecar's ``lineage-telemetry``
producer would have: the lineage wire contract's request span (v1.8.1, the Cortex fork's,
s-and-p-team/cortex branch ``sentry``, ``docs/lineage-wire-contract.md``) with the tool
call's arguments and the people behind it, and for a call that was not allowed, the
response span that completes the exchange as ``denied``. sentry's ``docs/audit-span.md``
lists every resource and span attribute emitted, and where they depart from that contract.

**It never changes or delays a decision.** :meth:`AuditSender.send` puts the encoded
spans on a bounded queue and returns; one daemon thread posts them. A receiver that is
missing, slow or failing costs a log line on that thread, and a full queue drops the
record (with a log line) rather than wait. :func:`sentry.decide.decide` also catches
anything the encoding raises.

Moved from the DAM data check (lab-data-governance
``demos/dam/policy-service/dg_check.py``): the OTLP span is encoded as protobuf by hand
(dg's receiver takes OTLP/HTTP protobuf, not JSON), with only the fields the contract
uses. Standard library only: no opentelemetry (the import guard bans it).
"""

from __future__ import annotations

import json
import logging
import queue
import re
import secrets
import struct
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any

from sentry.people import Principal

__all__ = [
    "DEFAULT_MAX_PAYLOAD_BYTES",
    "DEFAULT_MAX_PENDING",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_ARGUMENTS_DEPTH",
    "MCP_PATH",
    "SPAN_KIND_CLIENT",
    "NOT_SERIALISABLE",
    "ArgumentsTooDeep",
    "AuditSender",
    "arguments_json",
    "denied_response_span",
    "export_request",
    "principal_attributes",
    "request_span",
    "serialise_arguments",
    "utf8",
]

log = logging.getLogger(__name__)

#: The key of the text that stands for arguments JSON cannot serialise
#: (:func:`serialise_arguments`): its value names the error, beside a ``repr`` of them.
NOT_SERIALISABLE = "sentry.not_serialisable"
#: The longest repr of such arguments, in characters, and the deepest it goes.
_REPR_MAX_CHARS = 65_536
_REPR_MAX_DEPTH = 32
#: The deepest nesting of objects and arrays the arguments may have (a top-level object is
#: one level): deeper ones are not serialisable (:func:`serialise_arguments`), on every
#: Python. Without it, the limit was the interpreter's recursion limit as the JSON encoder
#: met it, which differs between versions (5000 levels raised on 3.11 and serialised on 3.13).
MAX_ARGUMENTS_DEPTH = 256

#: The request's ``input.value`` is cut at this many bytes (dg's ``DG_MAX_PAYLOAD_BYTES``).
DEFAULT_MAX_PAYLOAD_BYTES = 4096
#: Seconds one post to the receiver may take.
DEFAULT_TIMEOUT_SECONDS = 3.0
#: Records waiting to be posted; one more is dropped.
DEFAULT_MAX_PENDING = 1000
#: The MCP endpoint path the lineage record names: the calls decided are MCP tool calls.
MCP_PATH = "/mcp"
SPAN_KIND_CLIENT = 3

# lineage.self.namespace is an RFC 1123 DNS label (the contract, section 4).
_DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")

# --- protobuf, the few OTLP fields the contract uses ------------------------------------------


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _len(field: int, payload: bytes) -> bytes:
    return _varint(field << 3 | 2) + _varint(len(payload)) + payload


def utf8(text: str) -> bytes:
    """*text* as UTF-8, a lone surrogate (which UTF-8 has no form for) as one U+FFFD: the
    code units are read as UTF-16 (encoded with ``surrogatepass``, decoded with
    ``replace``), so a surrogate pair given as two code units is its character, and each
    lone one is a single replacement character, never a ``?`` that reads as the data's own.
    The span carries these bytes and the decision hashes them (:func:`sentry.decide.decide`),
    so a call whose arguments hold a lone surrogate is still recorded, as it was hashed."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace").encode("utf-8")


#: The most characters :func:`utf8_size` encodes at a time: the arguments' size is counted
#: in chunks, never by encoding the whole text in one (a copy as large as the arguments, on
#: the caller's thread).
_SIZE_CHUNK = 1 << 16


def _splits_pair(text: str, cut: int) -> bool:
    """Whether cutting *text* before index *cut* splits a surrogate pair: the code unit
    before the cut is a high surrogate and the one after it a low one. A pair is exactly
    that, read from the left (a high surrogate pairs with the low one after it, a low one
    with the high one before it), so a cut that is not between them splits none."""
    return 0 < cut < len(text) and "\ud800" <= text[cut - 1] <= "\udbff" and "\udc00" <= text[cut] <= "\udfff"


def utf8_size(text: str) -> int:
    """``len(utf8(text))``, without encoding *text* whole: an ASCII text's length is its
    size; any other is encoded about :data:`_SIZE_CHUNK` characters at a time. Exact: UTF-8
    encodes each character on its own, and a chunk never ends between the two code units
    of a surrogate pair (:func:`_splits_pair`: a chunk that would takes the low one too, so
    it ends on a low surrogate, which ends no pair), so :func:`utf8` reads each pair, and
    each lone surrogate, in a chunk as in the whole."""
    if text.isascii():
        return len(text)
    size, start = 0, 0
    while start < len(text):
        end = start + _SIZE_CHUNK
        if _splits_pair(text, end):
            end += 1
        size += len(utf8(text[start:end]))
        start = end
    return size


def _str(field: int, value: str) -> bytes:
    return _len(field, utf8(value))


def _fixed64(field: int, value: int) -> bytes:
    return _varint(field << 3 | 1) + struct.pack("<Q", value)


def _uint(field: int, value: int) -> bytes:
    return _varint(field << 3 | 0) + _varint(value)


def _any_value(value: Any) -> bytes:
    if isinstance(value, (list, tuple)):  # ArrayValue {repeated AnyValue values = 1}
        return _len(5, b"".join(_len(1, _any_value(v)) for v in value))
    if isinstance(value, bool):
        return _uint(2, int(value))
    if isinstance(value, int):
        return _uint(3, value & 0xFFFFFFFFFFFFFFFF)
    return _str(1, str(value))


def _attr(key: str, value: Any) -> bytes:
    return _str(1, key) + _len(2, _any_value(value))


def _span(
    trace_id: bytes,
    span_id: bytes,
    name: str,
    kind: int,
    start: int,
    end: int,
    attrs: dict[str, Any],
    parent: bytes = b"",
) -> bytes:
    body = _len(1, trace_id) + _len(2, span_id)
    if parent:
        body += _len(4, parent)
    body += _str(5, name) + _uint(6, kind) + _fixed64(7, start) + _fixed64(8, end)
    for key, value in attrs.items():
        body += _len(9, _attr(key, value))
    return body


def export_request(spans: list[bytes]) -> bytes:
    """One ExportTraceServiceRequest with the contract's resource and scope."""
    resource = b"".join(
        _len(1, _attr(k, v))
        for k, v in {"service.name": "authbridge", "authbridge.component": "lineage-telemetry"}.items()
    )
    scope = _str(1, "lineage-telemetry")
    scope_spans = _len(1, scope) + b"".join(_len(2, s) for s in spans)
    resource_spans = _len(1, resource) + _len(2, scope_spans)
    return _len(1, resource_spans)


# --- the exchange ------------------------------------------------------------------------------


def principal_attributes(principal: Principal | None) -> dict[str, Any]:
    """The span's principal facts: ``lineage.principal.sub`` names the people, and
    ``lineage.principal.roles`` holds the roles every one of them holds
    (:func:`sentry.people.principal`). None for a call nobody is behind."""
    if principal is None:
        return {}
    return {"lineage.principal.sub": principal.sub, "lineage.principal.roles": list(principal.roles)}


def arguments_json(arguments: Any) -> str:
    """A tool call's arguments as one JSON text: keys sorted, non-ASCII kept, and a value
    JSON has no form for (a date, an object) as its ``str``. No arguments (``None``) are
    the empty object ``{}``, as a ``tools/call`` without ``arguments`` has. The decision
    hashes this text (:func:`sentry.decide.decide`'s payload hash) and the request span
    carries it as ``input.value``, so the two always agree and odd arguments never lose
    their span. Never raises: arguments JSON cannot serialise are
    :func:`serialise_arguments`'s flagged text."""
    return serialise_arguments(arguments)[0]


def serialise_arguments(arguments: Any) -> tuple[str, str | None]:
    """:func:`arguments_json`'s text, and ``None``; or, for arguments JSON cannot serialise
    (keys of mixed types to sort, a cycle, nesting too deep, a value whose ``str`` raises),
    a JSON object flagging them, ``{NOT_SERIALISABLE: <the error's type>, "repr": <a safe
    repr>}``, and the error's type. Nesting deeper than :data:`MAX_ARGUMENTS_DEPTH` levels
    is :class:`ArgumentsTooDeep`, found before the encoder runs, so the same arguments are
    refused on every Python. The repr is bounded (``_REPR_MAX_CHARS``, depth
    ``_REPR_MAX_DEPTH``), shows a cycle as ``<cycle>``, and never raises. Never raises."""
    try:
        _check_depth(arguments)
        return (
            json.dumps({} if arguments is None else arguments, sort_keys=True, ensure_ascii=False, default=str),
            None,
        )
    except Exception as exc:  # noqa: BLE001 - any failure, also a str() that raises, is flagged
        error = type(exc).__name__
    flagged = {NOT_SERIALISABLE: error, "repr": _safe_repr(arguments)}
    return json.dumps(flagged, ensure_ascii=False), error


class ArgumentsTooDeep(ValueError):
    """Arguments nested deeper than :data:`MAX_ARGUMENTS_DEPTH` levels."""


_NESTED = (dict, list, tuple)  # what the JSON encoder nests: objects and arrays


def _children(value: Any) -> list[Any]:
    return list(value.values()) if isinstance(value, dict) else list(value)


def _check_depth(arguments: Any, limit: int = MAX_ARGUMENTS_DEPTH) -> None:
    """:class:`ArgumentsTooDeep` when *arguments* nest objects and arrays deeper than *limit*
    levels; ``ValueError`` for a cycle, as the encoder raises it. Walked without recursion,
    each container once (a container met again adds the height already found), so neither a
    deep value nor one shared many times runs away."""
    if not isinstance(arguments, _NESTED):
        return
    height: dict[int, int] = {}  # a finished container's levels, by id
    on_path = {id(arguments)}
    # Each open container: itself, what is left of its children, and its levels so far.
    stack: list[list[Any]] = [[arguments, iter(_children(arguments)), 1]]
    while stack:
        frame = stack[-1]
        for child in frame[1]:
            if not isinstance(child, _NESTED):
                continue
            if id(child) in on_path:
                raise ValueError("Circular reference detected")
            known = height.get(id(child))
            if known is not None:
                if len(stack) + known > limit:
                    raise ArgumentsTooDeep(f"the arguments nest deeper than {limit} levels")
                frame[2] = max(frame[2], known + 1)
                continue
            if len(stack) + 1 > limit:
                raise ArgumentsTooDeep(f"the arguments nest deeper than {limit} levels")
            on_path.add(id(child))
            stack.append([child, iter(_children(child)), 1])
            break
        else:
            stack.pop()
            on_path.discard(id(frame[0]))
            height[id(frame[0])] = frame[2]
            if stack:
                stack[-1][2] = max(stack[-1][2], frame[2] + 1)


def _safe_repr(value: Any) -> str:
    """A repr of *value* that never raises nor runs away: containers walked with each one
    on the current path at most once (a cycle is ``<cycle>``), at most ``_REPR_MAX_DEPTH``
    deep (deeper is ``...``), cut at ``_REPR_MAX_CHARS``; a leaf whose ``repr`` raises is
    its type's name."""
    out: list[str] = []
    size = 0

    def emit(part: str) -> None:
        nonlocal size
        out.append(part)
        size += len(part)

    def leaf(item: Any) -> str:
        try:
            text = repr(item)
        except Exception:  # noqa: BLE001 - a repr that raises is its type's name
            text = f"<{type(item).__name__}>"
        return text[:_REPR_MAX_CHARS]

    def walk(item: Any, depth: int, path: set[int]) -> None:
        if size > _REPR_MAX_CHARS:
            return
        if not isinstance(item, (dict, list, tuple, set, frozenset)):
            emit(leaf(item))
            return
        if id(item) in path:
            emit("<cycle>")
            return
        if depth >= _REPR_MAX_DEPTH:
            emit("...")
            return
        path.add(id(item))
        try:
            if isinstance(item, dict):
                emit("{")
                for i, (key, child) in enumerate(list(item.items())):
                    if size > _REPR_MAX_CHARS:
                        break
                    emit(", " if i else "")
                    walk(key, depth + 1, path)
                    emit(": ")
                    walk(child, depth + 1, path)
                emit("}")
            else:
                opening, closing = (
                    ("[", "]") if isinstance(item, list) else ("(", ")") if isinstance(item, tuple) else ("{", "}")
                )
                emit(opening)
                for i, child in enumerate(list(item)):
                    if size > _REPR_MAX_CHARS:
                        break
                    emit(", " if i else "")
                    walk(child, depth + 1, path)
                emit(closing)
        finally:
            path.discard(id(item))

    try:
        walk(value, 0, set())
    except Exception:  # noqa: BLE001 - a container that cannot be iterated: its type's name
        return f"<{type(value).__name__}>"
    text = "".join(out)
    return text if len(text) <= _REPR_MAX_CHARS else text[:_REPR_MAX_CHARS] + "…"


def request_span(
    trace_id: bytes,
    span_id: bytes,
    *,
    agent: str,
    namespace: str,
    host: str,
    tool: str | None,
    arguments: Any,
    principal: Principal | None = None,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
    arguments_text: str | None = None,
) -> bytes:
    """The contract's outbound MCP request span for one tool call, its arguments as
    ``input.value`` (:func:`arguments_json`, as :func:`utf8` encodes it, cut at
    *max_payload_bytes*). *arguments_text*
    is ``arguments_json(arguments)`` when the caller already holds it (the decision
    does), so the arguments are not serialised again."""
    now = time.time_ns()
    text = arguments_json(arguments) if arguments_text is None else arguments_text
    # Only a prefix is encoded for the value: every character is at least one byte, so the
    # first max_payload_bytes characters hold the first max_payload_bytes bytes (UTF-8 keeps
    # a prefix a prefix). The prefix is cut at a pair boundary (_splits_pair), so its bytes
    # are a prefix of utf8(text), never a U+FFFD for half a pair. The size is counted in
    # chunks (utf8_size), never by encoding the whole text on the caller's thread. A small
    # text's span is as it was.
    cut = max(max_payload_bytes, 0)
    if _splits_pair(text, cut):
        cut += 1
    head = utf8(text[:cut])
    size = utf8_size(text)
    value = head[:max_payload_bytes].decode("utf-8", errors="ignore")
    if size > max_payload_bytes:
        value += "…[truncated]"
    attrs: dict[str, Any] = {
        "lineage.role": "request",
        "lineage.direction": "outbound",
        "lineage.exchange.id": span_id.hex(),
        "lineage.self.id": agent,
        "lineage.self.namespace": namespace,
        "lineage.protocol": "mcp",
        "lineage.peer.host": host,
        "lineage.parent.source": "none",
        "http.method": "POST",
        "url.path": MCP_PATH,
        "url.scheme": "https",
        "http.request.body.size": size,
        "mcp.method": "tools/call",
        **({"mcp.tool": tool} if tool else {}),
        "input.value": value,
        **principal_attributes(principal),
    }
    name = f"{agent} mcp {tool}" if tool else f"{agent} mcp tools/call"
    return _span(trace_id, span_id, name, SPAN_KIND_CLIENT, now, now + 1000, attrs)


def denied_response_span(
    trace_id: bytes, request_id: bytes, *, agent: str, namespace: str, host: str, tool: str | None
) -> bytes:
    """The response half for an exchange that was refused: the row completes as denied."""
    now = time.time_ns()
    attrs = {
        "lineage.role": "response",
        "lineage.direction": "outbound",
        "lineage.exchange.id": request_id.hex(),
        "lineage.self.id": agent,
        "lineage.self.namespace": namespace,
        "lineage.protocol": "mcp",
        "lineage.peer.host": host,
        "lineage.outcome": "denied",
        "http.status_code": 403,
    }
    name = f"{agent} mcp {tool or 'tools/call'} response"
    return _span(trace_id, secrets.token_bytes(8), name, SPAN_KIND_CLIENT, now, now + 1000, attrs, parent=request_id)


def _post(url: str, body: bytes, timeout: float) -> None:
    request = urllib.request.Request(url, data=body, method="POST", headers={"content-type": "application/x-protobuf"})
    with urllib.request.urlopen(request, timeout=timeout):
        pass


class AuditSender:
    """Sends each decided call's spans to dg's receiver (*url*, OTLP/HTTP, e.g.
    ``http://data-governance-receiver.data-governance.svc:4318/v1/traces``), without waiting.

    *namespace* is ``lineage.self.namespace``, the namespace the agents are named in
    (required by the contract: dg keys an agent on namespace and id). *post* replaces the
    HTTP post (``post(url, body, timeout)``), for a test.

    One daemon thread, started on the first record, posts the records in order. Nothing
    it meets reaches the caller: :meth:`send` only enqueues."""

    def __init__(
        self,
        url: str,
        *,
        namespace: str,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_pending: int = DEFAULT_MAX_PENDING,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        post: Callable[[str, bytes, float], None] = _post,
    ) -> None:
        if not isinstance(namespace, str) or not _DNS_LABEL.fullmatch(namespace):
            raise ValueError(f"namespace {namespace!r} is not a DNS label (lowercase letters, digits and '-')")
        self.url = url
        self.namespace = namespace
        self.timeout = timeout
        self.max_payload_bytes = max_payload_bytes
        self._post = post
        self._queue: queue.Queue[bytes] = queue.Queue(maxsize=max_pending)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.sent = 0
        self.failed = 0
        self.dropped = 0

    def __repr__(self) -> str:
        return f"AuditSender({self.url!r}, namespace={self.namespace!r})"

    def record(
        self,
        *,
        agent: str,
        host: str,
        tool: str | None,
        arguments: Any,
        principal: Principal | None,
        refused: bool,
        arguments_text: str | None = None,
    ) -> tuple[str, str] | None:
        """Encode one decided call (its request span, and when *refused* the denied
        response) and :meth:`send` it. *arguments_text* is ``arguments_json(arguments)``
        when the caller holds it (:func:`request_span`). Returns the exchange's ``(trace id, exchange id)``,
        hex, as dg keys it, when the record was queued; ``None`` when the queue was full
        and it was dropped, so no id names a span that will never arrive."""
        trace_id, span_id = secrets.token_bytes(16), secrets.token_bytes(8)
        facts = {"agent": agent, "namespace": self.namespace, "host": host, "tool": tool}
        spans = [
            request_span(
                trace_id,
                span_id,
                **facts,
                arguments=arguments,
                principal=principal,
                max_payload_bytes=self.max_payload_bytes,
                arguments_text=arguments_text,
            )
        ]
        if refused:
            spans.append(denied_response_span(trace_id, span_id, **facts))
        if not self.send(export_request(spans)):
            return None
        return trace_id.hex(), span_id.hex()

    def send(self, body: bytes) -> bool:
        """Queue one export for the thread; ``False`` when the queue is full and it is dropped."""
        self._start()
        try:
            self._queue.put_nowait(body)
        except queue.Full:
            self.dropped += 1
            log.warning("audit: %d records wait for %s; one more is dropped", self._queue.maxsize, self.url)
            return False
        return True

    def flush(self, timeout: float | None = None) -> bool:
        """Wait until every queued record was posted or failed (for a test, or a shutdown).
        ``True`` when the queue emptied within *timeout* seconds."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.005)
        return True

    def _start(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="sentry-audit", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        while True:
            body = self._queue.get()
            try:
                self._post(self.url, body, self.timeout)
                self.sent += 1
            except Exception as exc:  # noqa: BLE001 - a failing receiver must not stop the thread
                self.failed += 1
                log.warning("audit: the receiver at %s did not take a record (%s)", self.url, type(exc).__name__)
            finally:
                self._queue.task_done()
