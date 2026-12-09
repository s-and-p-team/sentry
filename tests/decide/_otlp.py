"""A small decoder of the OTLP protobuf the audit span is sent as, for the tests: the
standard library's, reading only the fields the encoder writes, so the tests need no
opentelemetry. Each span comes back as ``{"trace_id", "span_id", "parent", "name",
"attributes"}``."""

from __future__ import annotations

import struct
from typing import Any


def _varint(data: bytes, i: int) -> tuple[int, int]:
    shift = value = 0
    while True:
        b = data[i]
        i += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, i


def fields(data: bytes) -> list[tuple[int, Any]]:
    out, i = [], 0
    while i < len(data):
        key, i = _varint(data, i)
        number, wire = key >> 3, key & 7
        if wire == 0:
            value, i = _varint(data, i)
        elif wire == 1:
            value, i = struct.unpack("<Q", data[i : i + 8])[0], i + 8
        elif wire == 2:
            size, i = _varint(data, i)
            value, i = data[i : i + size], i + size
        else:
            raise ValueError(f"wire type {wire}")
        out.append((number, value))
    return out


def _any_value(data: bytes) -> Any:
    ((number, value),) = fields(data)
    if number == 1:
        return value.decode()
    if number == 2:
        return bool(value)
    if number == 3:
        return value
    if number == 5:
        return [_any_value(v) for _, v in fields(value)]
    raise ValueError(f"AnyValue field {number}")


def _attributes(kvs: list[bytes]) -> dict[str, Any]:
    out = {}
    for kv in kvs:
        parts = dict(fields(kv))
        out[parts[1].decode()] = _any_value(parts[2])
    return out


def spans(export: bytes) -> list[dict[str, Any]]:
    """The spans of one ExportTraceServiceRequest, with the resource's attributes as ``resource``."""
    out = []
    for _, resource_spans in fields(export):
        rs = fields(resource_spans)
        resource = _attributes([v for n, v in fields(dict(rs)[1]) if n == 1])
        for _, scope_spans in (f for f in rs if f[0] == 2):
            for number, span in fields(scope_spans):
                if number != 2:
                    continue
                parts = fields(span)
                one = dict(parts)
                out.append(
                    {
                        "trace_id": one[1].hex(),
                        "span_id": one[2].hex(),
                        "parent": one.get(4, b"").hex(),
                        "name": one[5].decode(),
                        "attributes": _attributes([v for n, v in parts if n == 9]),
                        "resource": resource,
                    }
                )
    return out
