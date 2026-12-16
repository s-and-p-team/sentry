# The audit span

**As of sentry 0.1.0** (2026-12-16). What `sentry.audit` sends for each decision `sentry.decide.decide()` makes with an
`AuditSender`: the attributes below, exactly as the code emits them today. `tests/test_audit_span_doc.py` reads the
tables of this document and checks them against the spans `sentry.audit` encodes, so the two cannot drift.

## The contract it follows

The spans are shaped as the Cortex sidecar's `lineage-telemetry` producer shapes its own, by the
**lineage wire contract v1.8.1** of the Cortex fork:
[s-and-p-team/cortex, branch `sentry`, `docs/lineage-wire-contract.md`](https://github.com/s-and-p-team/cortex/blob/sentry/docs/lineage-wire-contract.md)
(read at
[e746d23](https://github.com/s-and-p-team/cortex/blob/e746d2343a9c63b8d10f9f2020a62b5db58cd605/docs/lineage-wire-contract.md)).
Its section 2 is the span model (two spans per exchange, the response naming its request by `lineage.exchange.id`)
and its section 4 the attributes. A receiver that reads the sidecar's spans (dg's) reads these as a sidecar's outbound
MCP exchange.

Where the audit span departs from that contract, it says so below ("Departures").

## The export

One OTLP/HTTP protobuf `ExportTraceServiceRequest` per decision, posted to the sender's URL
(`content-type: application/x-protobuf`), holding one resource, one scope and one or two spans:

- the **request span**, for every decision;
- the **response span**, for a decision that did not allow the call (blocked, or undecided), completing the exchange
  as `denied`.

The scope is named `lineage-telemetry`. Both spans are of kind `CLIENT` (3), in a new trace (16 random bytes); the
request span has a new span id (8 random bytes) and no parent; the response span has its own span id and the request
span as its parent. Each lasts 1 µs from when it was encoded.

Span names, as the contract names them: the request `<agent> mcp <tool>` (`<agent> mcp tools/call` when no tool is
named), the response the request's name with ` response` added.

## Resource attributes

| attribute | value | emitted |
|---|---|---|
| `service.name` | `authbridge` | always |
| `authbridge.component` | `lineage-telemetry` | always |

## Request span attributes

| attribute | value | emitted |
|---|---|---|
| `lineage.role` | `request` | always |
| `lineage.direction` | `outbound` | always |
| `lineage.exchange.id` | the request span's id, hex | always |
| `lineage.self.id` | the agent, as the caller names it | always |
| `lineage.self.namespace` | the sender's namespace (an RFC 1123 DNS label, checked when the sender is built) | always |
| `lineage.protocol` | `mcp` | always |
| `lineage.peer.host` | the host the call goes to, as the caller gives it | always |
| `lineage.parent.source` | `none` | always |
| `http.method` | `POST` | always |
| `url.path` | `/mcp` | always |
| `url.scheme` | `https` | always |
| `http.request.body.size` | the arguments' size in UTF-8 bytes, an integer | always |
| `mcp.method` | `tools/call` | always |
| `mcp.tool` | the tool's name | when the call names a tool |
| `input.value` | the arguments as one JSON text (`sentry.audit.arguments_json`), cut at `max_payload_bytes` (4096 by default) and then suffixed `…[truncated]` | always |
| `lineage.principal.sub` | the usernames of the people behind the call, sorted and joined with `,` | when the call names people |
| `lineage.principal.roles` | the roles every one of those people holds, sorted, an array (empty when they share none) | when the call names people |

## Response span attributes

| attribute | value | emitted |
|---|---|---|
| `lineage.role` | `response` | always |
| `lineage.direction` | `outbound` | always |
| `lineage.exchange.id` | the request span's id, hex | always |
| `lineage.self.id` | the agent, as the caller names it | always |
| `lineage.self.namespace` | the sender's namespace | always |
| `lineage.protocol` | `mcp` | always |
| `lineage.peer.host` | the host the call goes to | always |
| `lineage.outcome` | `denied` | always |
| `http.status_code` | `403` | always |

## Departures from v1.8.1

- **The principal on an outbound span.** v1.8.1 puts `lineage.principal.sub` on an inbound request only, when a gate
  validated a JWT; the audit span is outbound and states the people the caller gave `decide()`, which no gate
  validated. v1.8.1 has no `lineage.principal.roles` at all: dg's copy of the contract adds it (inbound only), and
  stamping the principal on the outbound span is dg#423 (wire contract v1.9.0).
- **No response for an allowed call.** The sidecar emits a response span for every exchange; the audit sends one only
  for a refusal, since sentry never sees the tool's answer. The response span carries no `lineage.denied_by` and no
  `http.response.body.size`.
- **`lineage.self.id` as given.** The producer reduces its identity to the last `/`-segment of a SPIFFE ID; the audit
  emits the agent's name as the caller gives it.
- **No `max_attr_bytes` cap.** The producer caps every variable string attribute and the span name at 256 bytes; the
  audit caps only `input.value` (at `max_payload_bytes`).
- **`url.scheme` is `https`** and `url.path` `/mcp` whatever the call's transport: the audit records an MCP tool call,
  not the wire it went over.
