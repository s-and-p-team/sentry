"""The audit span: ``decide()`` sends dg's receiver a span of each decision without waiting,
and a missing, slow or failing receiver changes no decision (issue #12's fourth criterion).

The spans are read back with ``_otlp`` (a standard-library decoder of the fields the
encoder writes), checked against the lineage wire contract's attributes as the DAM data
check sent them."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentry.audit import AuditSender
from sentry.decide import ALLOW, BLOCK, UNDECIDED, decide
from tests.decide import _otlp, _probes
from tests.decide._fake_opa import FakeOpa
from tests.decide.test_decide import EMAIL, EMAIL_FINDING, _decide

BLOCKS = {"risk_level": "high", "enforcement_type": "block", "triggered_rules": ["org/R1"]}
BOB = [{"username": "bob", "roles": ["tester", "default-roles-platform"]}]


class Recorder:
    """A post that records each export, and can be held (a slow receiver) or fail."""

    def __init__(self) -> None:
        self.exports: list[bytes] = []
        self.release = threading.Event()
        self.release.set()
        self.fail: Exception | None = None

    def __call__(self, url: str, body: bytes, timeout: float) -> None:
        self.release.wait(10)
        if self.fail is not None:
            raise self.fail
        self.exports.append(body)


def _sender(post=None, **kwargs) -> AuditSender:
    return AuditSender("http://receiver.test/v1/traces", namespace="dam", post=post or Recorder(), **kwargs)


def test_a_refused_call_sends_its_request_and_the_denied_response():
    post = Recorder()
    audit = _sender(post)
    decision = _decide(FakeOpa(BLOCKS), people=BOB, audit=audit, tool="add_issue_comment")
    assert decision.outcome == BLOCK
    assert audit.flush(5)
    (export,) = post.exports
    request, response = _otlp.spans(export)
    trace_id, exchange_id = decision.audit
    assert request["resource"] == {"service.name": "authbridge", "authbridge.component": "lineage-telemetry"}
    assert request["trace_id"] == response["trace_id"] == trace_id
    assert request["span_id"] == exchange_id and response["parent"] == exchange_id
    assert request["name"] == "qa-signoff mcp add_issue_comment"
    assert request["attributes"] == {
        "lineage.role": "request",
        "lineage.direction": "outbound",
        "lineage.exchange.id": exchange_id,
        "lineage.self.id": "qa-signoff",
        "lineage.self.namespace": "dam",
        "lineage.protocol": "mcp",
        "lineage.peer.host": "api.github.com",
        "lineage.parent.source": "none",
        "http.method": "POST",
        "url.path": "/mcp",
        "url.scheme": "https",
        "http.request.body.size": len(f'"{EMAIL}"'),
        "mcp.method": "tools/call",
        "mcp.tool": "add_issue_comment",
        "input.value": f'"{EMAIL}"',
        "lineage.principal.sub": "bob",
        "lineage.principal.roles": ["default-roles-platform", "tester"],
    }
    assert response["attributes"] == {
        "lineage.role": "response",
        "lineage.direction": "outbound",
        "lineage.exchange.id": exchange_id,
        "lineage.self.id": "qa-signoff",
        "lineage.self.namespace": "dam",
        "lineage.protocol": "mcp",
        "lineage.peer.host": "api.github.com",
        "lineage.outcome": "denied",
        "http.status_code": 403,
    }


def test_an_allowed_call_sends_its_request_only():
    post = Recorder()
    audit = _sender(post)
    assert _decide(FakeOpa(), audit=audit).outcome == ALLOW
    assert audit.flush(5)
    (export,) = post.exports
    (request,) = _otlp.spans(export)
    assert request["attributes"]["lineage.role"] == "request"
    assert "mcp.tool" not in request["attributes"]
    assert "lineage.principal.sub" not in request["attributes"]


def test_an_undecided_call_is_recorded_as_denied():
    post = Recorder()
    audit = _sender(post)
    fake = FakeOpa()
    fake.status = 503
    assert _decide(fake, audit=audit).outcome == UNDECIDED
    assert audit.flush(5)
    assert [s["attributes"]["lineage.role"] for s in _otlp.spans(post.exports[0])] == ["request", "response"]


def test_several_people_are_on_the_span_as_on_the_flow():
    post = Recorder()
    audit = _sender(post)
    _decide(
        FakeOpa(), audit=audit, people=[*BOB, {"username": "alice", "roles": ["developer", "default-roles-platform"]}]
    )
    assert audit.flush(5)
    attributes = _otlp.spans(post.exports[0])[0]["attributes"]
    assert attributes["lineage.principal.sub"] == "alice,bob"
    assert attributes["lineage.principal.roles"] == ["default-roles-platform"]


def test_long_arguments_are_cut_on_the_span_not_in_the_decision():
    post = Recorder()
    audit = _sender(post, max_payload_bytes=64)
    arguments = {"body": "x" * 500 + " " + EMAIL}
    seen: list[str] = []

    class Reader:
        def detect(self, text):
            seen.append(text)
            return []

    _decide(FakeOpa(), arguments=arguments, audit=audit, detector=Reader())
    assert audit.flush(5)
    value = _otlp.spans(post.exports[0])[0]["attributes"]["input.value"]
    assert value.endswith("…[truncated]") and len(value.encode()) <= 64 + len("…[truncated]".encode())
    assert EMAIL in seen[0]  # the decision classified the arguments whole


def test_the_decision_does_not_wait_for_the_receiver():
    post = Recorder()
    post.release.clear()  # the receiver holds every post
    audit = _sender(post)
    started = time.monotonic()
    decisions = [_decide(FakeOpa(BLOCKS), audit=audit) for _ in range(5)]
    assert time.monotonic() - started < 1
    assert all(d.outcome == BLOCK and d.audit for d in decisions)
    assert post.exports == []
    post.release.set()
    assert audit.flush(5)
    assert len(post.exports) == 5 and audit.sent == 5


def test_a_full_queue_drops_the_record_not_the_decision():
    post = Recorder()
    post.release.clear()
    audit = _sender(post, max_pending=1)
    decisions = [_decide(FakeOpa(BLOCKS), audit=audit) for _ in range(4)]
    assert all(d.outcome == BLOCK for d in decisions)
    assert audit.dropped >= 2
    post.release.set()
    assert audit.flush(5)


def _until(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


def test_a_dropped_record_gives_no_ids_and_the_decision_names_no_span():
    post = Recorder()
    post.release.clear()  # the thread holds the first record in its post
    audit = _sender(post, max_pending=1)
    first = _decide(FakeOpa(BLOCKS), audit=audit)
    _until(lambda: audit._queue.qsize() == 0)  # the thread took it
    queued = _decide(FakeOpa(BLOCKS), audit=audit)  # fills the queue
    dropped = _decide(FakeOpa(BLOCKS), audit=audit)
    assert first.audit and queued.audit
    assert audit.dropped == 1
    assert dropped.outcome == BLOCK and dropped.audit is None
    post.release.set()
    assert audit.flush(5) and audit.sent == 2


def test_record_returns_none_when_send_drops_it():
    audit = _sender()
    audit.send = lambda body: False
    assert audit.record(agent="a", host="h", tool=None, arguments={}, principal=None, refused=True) is None


def test_a_failing_receiver_changes_nothing():
    post = Recorder()
    post.fail = ConnectionRefusedError("down")
    audit = _sender(post)
    with_audit = _decide(FakeOpa(BLOCKS), audit=audit, interaction_id="i")
    without = _decide(FakeOpa(BLOCKS), interaction_id="i")
    assert audit.flush(5) and audit.failed == 1
    assert {**vars(with_audit), "audit": None} == vars(without)
    # and the sender keeps working after a failure
    post.fail = None
    _decide(FakeOpa(BLOCKS), audit=audit)
    assert audit.flush(5) and audit.sent == 1


def test_a_dead_receiver_changes_nothing():
    """A real post to a port nobody listens on."""
    audit = AuditSender("http://127.0.0.1:9/v1/traces", namespace="dam", timeout=0.5)
    with_audit = _decide(FakeOpa(BLOCKS), audit=audit, interaction_id="i")
    without = _decide(FakeOpa(BLOCKS), interaction_id="i")
    assert {**vars(with_audit), "audit": None} == vars(without)
    assert audit.flush(5) and audit.failed == 1 and audit.sent == 0


def test_a_span_that_cannot_be_encoded_changes_nothing(monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("cannot encode")

    monkeypatch.setattr("sentry.audit.request_span", broken)
    audit = _sender()
    with_audit = _decide(FakeOpa(BLOCKS), audit=audit, interaction_id="i")
    without = _decide(FakeOpa(BLOCKS), interaction_id="i")
    assert with_audit.outcome == BLOCK and with_audit.audit is None
    assert vars(with_audit) == vars(without)


def _payload_hashes(monkeypatch) -> list[str | None]:
    """The payload hashes ``decide()`` itself gives the request leg's evidence, as it decides."""
    import sentry.decide as decide_module

    hashed: list[str | None] = []
    real = decide_module._request_input

    def spy(verdict, **kwargs):
        hashed.append(kwargs["payload_hash"])
        return real(verdict, **kwargs)

    monkeypatch.setattr(decide_module, "_request_input", spy)
    return hashed


def test_arguments_that_are_not_json_are_on_the_span_as_the_decision_hashed_them(monkeypatch):
    """The span's input.value is the arguments serialised as the decision serialises them
    for its content hash: a value JSON has no form for is its str, never a lost span."""
    import datetime
    import hashlib

    hashed = _payload_hashes(monkeypatch)

    class Unencodable:
        def __str__(self):
            return "unencodable"

    post = Recorder()
    audit = _sender(post)
    arguments = {"when": datetime.date(2026, 12, 9), "x": Unencodable(), "body": EMAIL}
    decision = decide(
        arguments,
        host="api.github.com",
        agent="qa-signoff",
        people=[],
        catalogue=_probes.CATALOGUE,
        detector=EMAIL_FINDING,
        opa=FakeOpa(BLOCKS).client,
        audit=audit,
    )
    assert decision.outcome == BLOCK and decision.audit is not None
    assert audit.flush(5)
    value = _otlp.spans(post.exports[0])[0]["attributes"]["input.value"]
    assert value == f'{{"body": "{EMAIL}", "when": "2026-12-09", "x": "unencodable"}}'
    assert hashed == [hashlib.sha256(value.encode()).hexdigest()]


def test_a_real_receiver_gets_the_export_as_otlp_protobuf():
    got: list[tuple[str, str, bytes]] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib signature
            got.append((self.path, self.headers["content-type"], self.rfile.read(int(self.headers["content-length"]))))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    try:
        audit = AuditSender(f"http://127.0.0.1:{server.server_port}/v1/traces", namespace="dam")
        _decide(FakeOpa(BLOCKS), audit=audit, tool="add_issue_comment")
        assert audit.flush(5) and audit.sent == 1
    finally:
        server.shutdown()
    ((path, content_type, body),) = got
    assert path == "/v1/traces" and content_type == "application/x-protobuf"
    assert [s["attributes"]["lineage.role"] for s in _otlp.spans(body)] == ["request", "response"]


@pytest.mark.parametrize("namespace", ["", "Dam", "a/b", None])
def test_the_namespace_is_a_dns_label(namespace):
    with pytest.raises(ValueError):
        AuditSender("http://receiver.test", namespace=namespace)


def test_no_arguments_are_on_the_span_as_the_decision_hashed_them(monkeypatch):
    """None arguments: the span's input.value and the payload hash decide() uses are of one text ({})."""
    import hashlib

    from sentry.audit import arguments_json

    hashed = _payload_hashes(monkeypatch)
    post = Recorder()
    audit = _sender(post)
    decision = _decide(FakeOpa(BLOCKS), arguments=None, audit=audit)
    assert decision.audit is not None and audit.flush(5)
    value = _otlp.spans(post.exports[0])[0]["attributes"]["input.value"]
    assert value == arguments_json(None) == "{}"
    assert hashed == [hashlib.sha256(value.encode()).hexdigest()]


# --- a lone surrogate is refused, and recorded (review round 4) ----------------------------


def _hash_of_the_span(monkeypatch):
    """The payload hash decide() computes, whatever path it then takes."""
    import sentry.decide as decide_module

    hashed: list[str] = []
    real = decide_module._text_hash

    def spy(text):
        hashed.append(real(text))
        return hashed[-1]

    monkeypatch.setattr(decide_module, "_text_hash", spy)
    return hashed


@pytest.mark.parametrize("arguments", [{"body": "SSN 123-45\ud800-6789"}, "lone \udfff low"])
def test_arguments_with_a_lone_surrogate_are_refused_and_their_span_is_sent(monkeypatch, arguments):
    """The span used to fail to encode (UnicodeEncodeError), so the refused call was never
    recorded. The span now carries one U+FFFD for each lone surrogate (review round 12,
    finding 5: it was one per byte of its surrogatepass encoding, three), and the payload
    hash is of those same bytes."""
    import hashlib

    from sentry.audit import arguments_json

    hashed = _hash_of_the_span(monkeypatch)
    post = Recorder()
    audit = _sender(post)
    decision = _decide(FakeOpa(), arguments=arguments, audit=audit, tool="add_issue_comment")
    assert decision.outcome == UNDECIDED and "well-formed" in decision.reason
    assert decision.audit is not None and audit.flush(5)
    request, response = _otlp.spans(post.exports[0])
    assert response["attributes"]["lineage.outcome"] == "denied"
    value = request["attributes"]["input.value"]
    expected = arguments_json(arguments).replace("\ud800", "�").replace("\udfff", "�")
    assert value == expected and value.count("�") == 1
    assert request["attributes"]["http.request.body.size"] == len(value.encode())
    assert hashed == [hashlib.sha256(value.encode()).hexdigest()]


def test_a_surrogate_pair_given_as_two_code_units_is_its_character():
    """utf8() made each surrogate three U+FFFD, one per byte of its surrogatepass form, and a
    valid pair given as two code units six, against its docstring (review round 12, finding 5).
    A pair is its character, and a lone surrogate one U+FFFD."""
    from sentry.audit import utf8, utf8_size

    pair = "\ud83d\ude00"
    assert len(pair) == 2
    assert utf8(pair) == "\U0001f600".encode()
    assert utf8(f"a{pair}b") == "a\U0001f600b".encode()
    assert utf8("😀") == "\U0001f600".encode()
    assert utf8("a\ud800b") == "a�b".encode()
    assert utf8("a\udfffb") == "a�b".encode()
    assert utf8("\ude00\ud83d") == "��".encode()  # reversed: two lone surrogates
    assert utf8(f"\ud83d{pair}") == "�\U0001f600".encode()
    assert utf8("plain é") == "plain é".encode()
    for text in (pair, "a\ud800b", "\ude00\ud83d", f"\ud83d{pair}"):
        assert utf8_size(text) == len(utf8(text))


@pytest.mark.parametrize("offset", [0, 1, 2])
def test_a_pair_across_a_size_chunk_is_counted_as_its_character(offset):
    """A chunk ending between a pair's two code units would count two U+FFFD, not the pair."""
    import sentry.audit as audit_module
    from sentry.audit import utf8, utf8_size

    text = "é" * (audit_module._SIZE_CHUNK - 2 + offset) + "\ud83d\ude00" * 3 + "\ud800" + "x"
    expected = 2 * (audit_module._SIZE_CHUNK - 2 + offset) + 4 * 3 + 3 + 1  # é, three pairs, U+FFFD, x
    assert utf8_size(text) == len(utf8(text)) == expected


def test_a_pair_given_as_two_code_units_is_refused_and_hashed_as_its_character(monkeypatch):
    """The span and the payload hash read the pair as its character; decide() still refuses
    the text as not well-formed (Python's UTF-8 has no form for a surrogate code point), and
    records it."""
    import hashlib

    hashed = _hash_of_the_span(monkeypatch)
    post = Recorder()
    audit = _sender(post)
    decision = _decide(FakeOpa(), arguments={"body": "hi \ud83d\ude00"}, audit=audit, tool="add_issue_comment")
    assert decision.outcome == UNDECIDED and "well-formed" in decision.reason
    assert decision.audit is not None and audit.flush(5)
    request, response = _otlp.spans(post.exports[0])
    assert response["attributes"]["lineage.outcome"] == "denied"
    value = request["attributes"]["input.value"]
    assert value == '{"body": "hi \U0001f600"}'
    assert request["attributes"]["http.request.body.size"] == len(value.encode())
    assert hashed == [hashlib.sha256(value.encode()).hexdigest()]


def test_a_lone_surrogate_in_any_fact_loses_no_span():
    from sentry.audit import request_span

    span = request_span(
        b"\x01" * 16,
        b"\x02" * 8,
        agent="qa\ud800",
        namespace="dam",
        host="h\udc00.example",
        tool="t\ud800",
        arguments=None,
        arguments_text='{"a": "\ud800"}',
    )
    assert "�".encode() in span


# --- arguments JSON cannot serialise are refused, and recorded (review round 5) -------------


def _cycle():
    arguments: dict = {"body": "Reach me at bob@example.com"}
    arguments["self"] = arguments
    return arguments


@pytest.mark.parametrize(
    ("arguments", "error"),
    [({1: "a", "b": "bob@example.com"}, "TypeError"), (_cycle(), "ValueError")],
    ids=["mixed key types", "a cycle"],
)
def test_arguments_json_cannot_serialise_are_refused_and_their_span_is_sent(arguments, error):
    """arguments_json raised (sort_keys over int and str keys; a circular reference), so
    neither the decision's text nor the span could be made, and the refused call was never
    recorded. The span now carries a safe repr flagged as not serialisable, with the
    denied response."""
    import json

    from sentry.audit import NOT_SERIALISABLE, arguments_json

    post = Recorder()
    audit = _sender(post)
    decision = _decide(FakeOpa(BLOCKS), arguments=arguments, audit=audit, tool="add_issue_comment")
    assert decision.outcome == UNDECIDED and "not serialisable" in decision.reason and error in decision.reason
    assert decision.audit is not None and audit.flush(5)
    request, response = _otlp.spans(post.exports[0])
    assert response["attributes"]["lineage.outcome"] == "denied"
    assert response["parent"] == request["span_id"]
    value = request["attributes"]["input.value"]
    assert value == arguments_json(arguments)
    flagged = json.loads(value)
    assert flagged[NOT_SERIALISABLE] == error
    assert "bob@example.com" in flagged["repr"]


def test_arguments_json_never_raises():
    from sentry.audit import NOT_SERIALISABLE, arguments_json, serialise_arguments

    deep: list = []
    node = deep
    for _ in range(5000):
        node.append([])
        node = node[0]

    class Hostile:
        def __repr__(self):
            raise RuntimeError("no repr")

        def __str__(self):
            raise RuntimeError("no str")

    twice: dict = {}
    twice["a"] = twice["b"] = twice
    for arguments in ({1: "a", "b": 2}, _cycle(), deep, {"x": Hostile()}, twice, [twice] * 1000):
        text = arguments_json(arguments)
        assert NOT_SERIALISABLE in text and len(text) < 70_000
        assert serialise_arguments(arguments)[1] is not None
    # Too deep on every Python (review round 7, finding 3): 3.13's encoder serialised it.
    assert serialise_arguments(deep)[1] == "ArgumentsTooDeep"
    assert serialise_arguments({"a": 1}) == ('{"a": 1}', None)


# --- one nesting-depth limit, the same on every Python (review round 7, finding 3) -------------


def _nested(levels: int) -> list:
    """A list nesting *levels* levels of lists (the outermost is one)."""
    root: list = []
    node = root
    for _ in range(levels - 1):
        node.append([])
        node = node[0]
    return root


def test_arguments_deeper_than_the_limit_are_not_serialisable_on_every_python():
    """5000 levels raised RecursionError in 3.11's encoder and serialised on 3.13, so the
    same arguments were refused on one and decided on the other. Deeper than
    MAX_ARGUMENTS_DEPTH is refused on both, flagged, before the encoder runs."""
    import json

    from sentry.audit import MAX_ARGUMENTS_DEPTH, NOT_SERIALISABLE, serialise_arguments

    assert MAX_ARGUMENTS_DEPTH == 256
    text, error = serialise_arguments(_nested(MAX_ARGUMENTS_DEPTH))
    assert error is None and text == json.dumps(_nested(MAX_ARGUMENTS_DEPTH))
    for levels in (MAX_ARGUMENTS_DEPTH + 1, 900, 5000):
        text, error = serialise_arguments(_nested(levels))
        assert error == "ArgumentsTooDeep", levels
        assert json.loads(text)[NOT_SERIALISABLE] == "ArgumentsTooDeep"
    deep_in_a_dict = {"a": [{"b": _nested(MAX_ARGUMENTS_DEPTH - 2)}]}
    assert serialise_arguments(deep_in_a_dict)[1] == "ArgumentsTooDeep"


def test_a_container_shared_deep_is_measured_where_it_is_deepest():
    """A container met again counts its height where it is met, the deeper place included."""
    from sentry.audit import MAX_ARGUMENTS_DEPTH, serialise_arguments

    def holding(shared: list, levels: int) -> list:
        outer = _nested(levels)
        node = outer
        while node:
            node = node[0]
        node.append(shared)
        return [shared, outer]  # shared first at level 2, then below *levels* + 1 levels

    shared = _nested(10)
    assert serialise_arguments(holding(shared, MAX_ARGUMENTS_DEPTH - 11))[1] is None  # its bottom at MAX
    assert serialise_arguments(holding(shared, MAX_ARGUMENTS_DEPTH - 10))[1] == "ArgumentsTooDeep"


def test_decide_refuses_too_deep_arguments_and_records_them():
    post = Recorder()
    audit = _sender(post)
    decision = _decide(FakeOpa(BLOCKS), arguments={"body": _nested(5000)}, audit=audit, tool="t")
    assert decision.outcome == UNDECIDED and "ArgumentsTooDeep" in decision.reason
    assert decision.audit is not None and audit.flush(5)


# --- arguments too large to classify are refused, and recorded (review round 9, finding 8) ---


class _Counting:
    def __init__(self) -> None:
        self.texts: list[str] = []

    def detect(self, text):
        self.texts.append(text)
        return []


@pytest.mark.parametrize(
    "arguments",
    [{"body": "x" * 80}, "x" * 100, [{"message.content": "x" * 100}]],
    ids=["serialised-whole", "a-string", "message-bodies"],
)
def test_arguments_past_the_cap_are_undecided_unclassified_and_their_span_is_sent(arguments):
    """A huge argument was classified whole: thousands of model windows in one pass. Past the
    cap the call is refused, never a prefix classified and allowed, and still recorded."""
    detector, fake, post = _Counting(), FakeOpa(), Recorder()
    audit = _sender(post)
    decision = _decide(fake, arguments=arguments, detector=detector, audit=audit, max_classifiable_text=60)
    assert decision.outcome == UNDECIDED and not decision.allowed
    assert decision.reason == "the arguments are too large to classify (more than 60 characters)"
    assert detector.texts == [] and fake.inputs == []
    assert decision.audit is not None and audit.flush(5)
    _, response = _otlp.spans(post.exports[0])
    assert response["attributes"]["lineage.outcome"] == "denied"


def test_arguments_at_the_cap_are_classified_whole():
    from sentry.classification import project

    detector = _Counting()
    text = project("x" * 60)
    decision = _decide(FakeOpa(), arguments="x" * 60, detector=detector, max_classifiable_text=60)
    assert decision.outcome == ALLOW and detector.texts == [text]


def test_the_default_cap_is_a_mebibyte_of_text():
    from sentry.decide import MAX_CLASSIFIABLE_TEXT

    assert MAX_CLASSIFIABLE_TEXT == 1 << 20
    detector = _Counting()
    decision = _decide(FakeOpa(), arguments="x" * (MAX_CLASSIFIABLE_TEXT + 1), detector=detector)
    assert decision.outcome == UNDECIDED and "too large to classify" in decision.reason and detector.texts == []
    assert _decide(FakeOpa(), arguments="x" * MAX_CLASSIFIABLE_TEXT, detector=detector).outcome == ALLOW
    assert len(detector.texts) == 1


# --- review round 11, finding 8: the arguments are never encoded whole on the caller's thread


def _request_attributes(span: bytes) -> dict:
    from sentry.audit import export_request

    return _otlp.spans(export_request([span]))[0]["attributes"]


@pytest.mark.parametrize(
    "text",
    [
        "é" * 200_000,
        "x" * 300_000,
        "😀a" * 70_000,
        "é" * 70_000 + "\ud800" + "x" * 70_000,  # a lone surrogate past the cut
        "a😀" * 40_000,
        "\ud83d\ude00a" * 40_000,  # a pair given as two code units, one across a chunk's end
    ],
    ids=["two-byte", "ascii", "four-byte", "lone-surrogate", "emoji-pairs", "split-pair"],
)
def test_a_large_arguments_text_is_cut_from_a_prefix_and_sized_in_chunks(monkeypatch, text):
    import sentry.audit as audit_module
    from sentry.audit import request_span, utf8

    expected = utf8(text)
    encoded: list[int] = []
    real = audit_module.utf8

    def counted(value):
        encoded.append(len(value))
        return real(value)

    monkeypatch.setattr(audit_module, "utf8", counted)
    span = request_span(
        b"\x01" * 16, b"\x02" * 8, agent="a", namespace="dam", host="h", tool="t", arguments=None, arguments_text=text
    )
    assert max(encoded) <= audit_module._SIZE_CHUNK + 1  # never the whole text in one encode
    attributes = _request_attributes(span)
    assert attributes["http.request.body.size"] == len(expected)
    assert attributes["input.value"] == expected[:4096].decode("utf-8", errors="ignore") + "…[truncated]"


@pytest.mark.parametrize("text", ['{"a": "é"}', "x" * 4096, "é" * 2048, '{"a": "\ud800"}', ""])
def test_a_small_arguments_texts_span_is_as_it_was(text):
    from sentry.audit import request_span, utf8

    span = request_span(
        b"\x01" * 16, b"\x02" * 8, agent="a", namespace="dam", host="h", tool="t", arguments=None, arguments_text=text
    )
    attributes = _request_attributes(span)
    assert attributes["input.value"] == utf8(text).decode("utf-8") and attributes["http.request.body.size"] == len(
        utf8(text)
    )


# --- review round 13, finding 4: a size chunk never splits a valid pair -------------------------


def test_a_size_chunk_ending_on_a_lone_high_surrogate_before_a_pair_counts_the_pair():
    """The reviewer's text: the chunk ends on a lone high surrogate, so it took the next code
    unit too; that one was itself a pair's high half, and the pair was split across the chunks:
    two U+FFFD counted where the whole has the pair's character."""
    import sentry.audit as audit_module
    from sentry.audit import utf8, utf8_size

    text = "a" * (audit_module._SIZE_CHUNK - 1) + chr(0xD800) + chr(0xD83D) + chr(0xDE00) + "x"
    expected = audit_module._SIZE_CHUNK - 1 + 3 + 4 + 1  # the a's, U+FFFD, U+1F600, x
    assert utf8_size(text) == len(utf8(text)) == expected


@pytest.mark.parametrize("chunk", [1, 2, 3, 4, 5, 8])
def test_utf8_size_is_the_whole_texts_size_over_random_surrogate_heavy_texts(monkeypatch, chunk):
    """A property test: over random texts mostly of surrogate code units (high, low, pairs,
    runs of either), with small chunks so that a chunk ends on every kind of code unit,
    utf8_size is len(utf8(text)), the size of the text encoded whole."""
    import random

    import sentry.audit as audit_module
    from sentry.audit import utf8, utf8_size

    monkeypatch.setattr(audit_module, "_SIZE_CHUNK", chunk)
    alphabet = [chr(0xD800), chr(0xDBFF), chr(0xD83D), chr(0xDC00), chr(0xDE00), chr(0xDFFF), "a", "é", "😀", "\x00"]
    rng = random.Random(13)
    for _ in range(3000):
        text = "".join(rng.choices(alphabet, k=rng.randint(1, 24)))
        assert utf8_size(text) == len(utf8(text)), [hex(ord(c)) for c in text]


# --- review round 13, finding 6: the span's prefix is cut at a pair boundary --------------------


def test_the_request_spans_prefix_is_cut_at_a_pair_boundary(monkeypatch):
    """request_span encoded the first max_payload_bytes code units, so a cut between a pair's
    two code units encoded its high half as U+FFFD, bytes utf8(text) does not begin with. The
    cut takes the pair whole: the prefix encoded is a prefix of utf8(text), and input.value is
    utf8(text) cut at max_payload_bytes (an incomplete character dropped)."""
    import random

    import sentry.audit as audit_module
    from sentry.audit import request_span, utf8

    real = audit_module.utf8
    alphabet = [chr(0xD800), chr(0xD83D), chr(0xDE00), chr(0xDFFF), "a", "é", "😀"]
    rng = random.Random(6)
    texts = [("a" * 9 + chr(0xD83D) + chr(0xDE00) + "b", 10)]
    texts += [("".join(rng.choices(alphabet, k=rng.randint(1, 16))), rng.randint(0, 20)) for _ in range(2000)]
    for text, limit in texts:
        encoded: list[str] = []
        monkeypatch.setattr(audit_module, "utf8", lambda value: encoded.append(value) or real(value))
        span = request_span(
            b"\x01" * 16,
            b"\x02" * 8,
            agent="a",
            namespace="n",
            host="h",
            tool="t",
            arguments=None,
            arguments_text=text,
            max_payload_bytes=limit,
        )
        monkeypatch.setattr(audit_module, "utf8", real)
        whole = utf8(text)
        assert whole.startswith(utf8(encoded[0])), [hex(ord(c)) for c in text]
        value = _request_attributes(span)["input.value"]
        assert value == whole[:limit].decode("utf-8", errors="ignore") + ("…[truncated]" if len(whole) > limit else "")


# --- review round 13, finding 7: one neutral reason for any surrogate code unit -----------------


@pytest.mark.parametrize(
    "arguments",
    [f"lone {chr(0xD800)} high", f"lone {chr(0xDFFF)} low", f"a pair {chr(0xD83D)}{chr(0xDE00)} as two code units"],
    ids=["lone-high", "lone-low", "pair"],
)
def test_a_lone_surrogate_and_a_pair_as_two_code_units_get_one_accurate_reason(arguments):
    """The reason said "(a lone surrogate)" for a valid pair given as two code units too."""
    from sentry.decide import _NOT_WELL_FORMED

    decision = _decide(FakeOpa(), arguments={"body": arguments})
    assert decision.outcome == UNDECIDED
    assert decision.reason == _NOT_WELL_FORMED == "the arguments are not well-formed Unicode (surrogate code units)"
