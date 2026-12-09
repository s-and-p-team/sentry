# sentry

The platform-free core of Sentry. Sentry has two components, aiac (automated access
control management) and dg (data governance); this project holds the parts of both
that run anywhere: the policy split, the rules builder, the LLM client, the core
access-control models, payload classification, dg's rule format and its compiler, the
destination catalogue, the decision through OPA, and the stores. The plan is in #1.

## What sentry is not

- **No platform code.** No Kubernetes controller, no event bus, no OTLP pipeline, no
  console, no IdP configuration service. Those stay in aiac and dg.
- **No integration details.** Each integration (for example sentry-dam) keeps its own
  configuration, deployment and live checks in its own project.
- **No UI.**

A guard test (`tests/test_import_guard.py`) fails if any `sentry` module imports aiac
(`aiac`), dg (`data_governance`) or a platform-only package (`kubernetes`, `nats`,
`grpc`, `opentelemetry`, and `psycopg` outside `sentry.store.postgres`). It also checks
that importing the core loads neither the optional modules (`sentry.idp.keycloak`,
`sentry.classification.model`, ...) nor `torch` and `transformers`.

## Dependency direction

```
aiac ───────┐
dg ─────────┼──> sentry
sentry-dam ─┘
```

aiac, dg and sentry-dam depend on sentry. sentry never depends on any of them.

## Install

Python 3.11 or later (3.11 is the floor because dg's images run it; development uses
3.13).

```bash
uv sync --extra test                      # dev venv in .venv, from uv.lock
# or
pip install -e '.[test]'
# CI installs the LLM consumers too:
uv sync --extra test --extra llm --extra rules-builder
```

Extras (some filled by later slices):

| Extra | For |
|---|---|
| `classifier` | the NER model detector, `sentry.classification.model` (torch, CPU build, and transformers) |
| `keycloak` | the Keycloak realm-roles adapter, `sentry.idp.keycloak` |
| `postgres` | the Postgres rule and destination stores, `sentry.store.postgres` |
| `llm` | the LLM client for the policy split and the rules builder, `sentry.llm` (langchain-openai, tenacity); also the policy split, `sentry.policy_split`, and the policy digester, `sentry.policy_digester` |
| `rules-builder` | the rules builder, its baseline policy and its conflict diagnostics, `sentry.rules_builder` (`llm` plus langgraph) |
| `test` | pytest and testcontainers |

```bash
pip install -e '.[classifier,keycloak,postgres]'
```

Base carries pydantic, jsonschema and httpx. httpx is the OPA client's
(`sentry.data_rules.opa`): asking OPA is the core's decision, so it is not an extra.

## Deciding: the destination catalogue, OPA's input and the OPA client

```python
from sentry.data_rules import destinations, opa_input
from sentry.data_rules.opa import create_opa_client

catalogue = destinations.default_catalogue(["*.svc.cluster.local", "*.svc"])  # + a writer's entries
flow = opa_input.build_opa_input(
    legs=[opa_input.LegEvidence("request", "h")], span_ids=[],
    classifications={"request": verdict},          # a sentry.classification.Verdict
    caller_entity_id="agent-a", callee_entity_id=None,
    catalogue=catalogue,
    anchor=opa_input.AnchorFacts(direction="outbound", peer_host="api.partner.example", self_id="agent-a"),
)
opa = create_opa_client(base_url="http://opa:8181")
decision = opa.evaluate(interaction_id="ix-1", opa_input=flow)
```

- `sentry.data_rules.destinations`: the pure destination catalogue (`Entry`,
  `validate_entry`, `Catalogue.resolve`, `default_catalogue`, `hostname`). The operator's
  entries are sentry's `destinations.json` or a file you name; the internal-host patterns
  are yours to pass (dg's `RISK_INTERNAL_URL_WHITELIST_PATTERNS`). Storing written entries
  is the stores'.
- `sentry.data_rules.opa_input`: `build_opa_input` and its evidence types (`AnchorFacts`,
  `LegEvidence`, `PolicyDecision`), `fingerprint`, `strictest`, `classification_summary`.
  The catalogue is a required parameter; nothing reads a database or the environment.
- `sentry.data_rules.labels`: labels carried between hops (`Inherited`, `InheritedEdge`,
  `tiers`), an optional input of `build_opa_input`; `sentry.label_lineage` holds the pure
  nouns they rest on.
- `sentry.data_rules.trace`: the trace roll-up (`aggregate_trace_risk`).
- `sentry.data_rules.opa`: `OpaClient` and `create_opa_client`; the base URL is required,
  the decision path, timeout and retries default to dg's.

## Stores: written rules and destination entries

```python
from sentry.store import CachedCatalogue, publish_stored, write_and_publish
from sentry.store.postgres import PostgresDestinationStore, PostgresRuleStore, create_pool, migrate

migrate(dsn)                                  # sentry's schema, idempotent
pool = create_pool(dsn)
rules, destinations = PostgresRuleStore(pool), PostgresDestinationStore(pool)

policy = publish_stored(rules, "http://opa:8181")        # at start: OPA serves what is stored
policy = write_and_publish(rules, body, scope_kind="organisation", opa="http://opa:8181")
policy.sentences(decision.triggered_rules)              # from memory, no database read

destinations.replace_written("writer-a", [entry, ...])  # all or none
catalogue = CachedCatalogue(destinations, ttl=5, internal_patterns=["*.svc.cluster.local"]).get()
```

- `sentry.store`: the interfaces (`RuleStore`, `DestinationStore`), the in-memory stores
  (`MemoryRuleStore`, `MemoryDestinationStore`), store-then-publish (`write_and_publish`,
  `publish_stored`, `publish`, `PublishFailed`) and the live catalogue (`live_catalogue`,
  `CachedCatalogue`). No psycopg.
- A rule store's `replace(body, scope_kind=, agent_name=, before_commit=)` checks the
  write, composes and compiles the whole policy with it, runs `before_commit` and only
  then keeps it; any error (`WriteRefused`, or OPA refusing in `write_and_publish`)
  keeps nothing. It returns the `ComposedPolicy` (`sentry.data_rules.written`): the
  writes, the policy, its Rego and `sentences(triggered_rule_ids)`.
- A destination store's `replace_written(source, entries)` takes a source's entries all
  or none (each through `validate_entry`, no pattern twice, never the operator);
  `remove_written(source)` removes them.
- How often to publish, and the catalogue's TTL, are the caller's.
- `sentry.store.postgres` (the `postgres` extra) is dg's storage code. Its schema is
  sentry's own: `migrate(dsn)` applies a small versioned DDL (`sentry_schema_version`;
  version 1 is dg's migration 0034's two tables with `IF NOT EXISTS`), not alembic,
  under an advisory lock. On a database where dg's alembic made the tables already it
  creates nothing.

## decide(): one call that decides a tool call's data

```python
from sentry.audit import AuditSender
from sentry.decide import decide

decision = decide(
    arguments,                                   # the MCP tool call's arguments
    host="api.githubcopilot.com",                # resolved in the catalogue
    agent="agent-0a1b2c3d",                      # the processing agent, as rules name it
    people=[{"username": "bob", "roles": ["tester"]}],   # or Person(...); [] or None: nobody
    policy=policy,                               # the ComposedPolicy OPA serves
    catalogue=cached_catalogue,                  # a Catalogue, or a CachedCatalogue
    detector=model_detector,                     # a Detector; None: the no-op one
    opa=create_opa_client(base_url="http://opa:8181"),
    audit=AuditSender("http://dg-receiver:4318/v1/traces", namespace="dam"),  # optional
    tool="add_issue_comment",                    # for the audit span only
)
decision.outcome        # "allow" | "block" | "undecided"
decision.sentences      # the fired written rules' sentences, in order, each once
decision.carries        # for a block: what the data carries, in plain words
```

- `sentry.decide`: `decide` classifies the arguments, builds the request flow as dg does
  for the same outbound MCP call (the destination from the catalogue, the agent as the
  caller and processing agent, the people as one `accessing_user`), asks OPA (an
  `interaction_id` is generated unless given) and maps the fired rules to their
  sentences. `Decision` holds the outcome, OPA's enforcement type and risk level, the
  fired rules, the sentences, the data's labels (its findings' categories), `carries`,
  the caller's verdict (`caller_verdict`: a block, and mask, redact, require approval
  and escalate refused with a note), the interaction id and the audit span's ids.
  `decide_classified` takes a `Verdict` you classified yourself.
- **Fails closed:** OPA unreachable, slow or answering nonsense, or a detector that
  raises, is `undecided` with a `reason`, never `allow`.
- `sentry.people`: several people are one principal: the usernames joined (`alice,bob`)
  and the roles **every** person holds, so a rule's exception for a role holds only when
  each person holds it.
- `sentry.carries`: the labels in plain words (`labels_in_words`, `carries`); which
  labels are context only comes from the entity table.
- `sentry.audit`: `AuditSender` posts a span of each decision to dg's receiver (the
  lineage wire contract's request span, and a denied response for a call not allowed)
  from a daemon thread, through a bounded queue: a missing, slow or failing receiver
  never changes or delays a decision. Standard library only, no opentelemetry.

## Classification

`sentry.classification` turns a payload's content into a sensitivity verdict and its
findings, as dg's classification processor does:

```python
from sentry.classification import classify
from sentry.classification.model import ModelDetector   # needs sentry[classifier]

detector = ModelDetector()          # loads the weights once; reuse it
verdict = classify(content_hash, content, detector=detector, model_version=2)
verdict.sensitivity_level, verdict.regulatory_tags, verdict.findings
```

- `project(content)` is the Text projection rule (a payload's JSON to its classifiable
  text); `classify_text(text, annotations, metadata, config)` is the logic, ported from
  dg's reference tool and parity-tested against a copy of it; `classify(...)` wires them
  and returns a `Verdict`.
- The entity table and `classification_config.json` are read from `sentry.data`
  (`sentry.classification.config`). The table's `Data Type` (`personID`,
  `operationalID`, `data`) maps to the schema's `PID`, `OPID` and `DATA`.
- `Detector` is the text-in, `(start, end, tag)`-out seam. `NullDetector` (the default)
  finds nothing. `ModelDetector` is the fine-tuned NER model; it lives in
  `sentry.classification.model`, which the core never imports.

### The classifier extra and CPU-only torch

`sentry[classifier]` adds torch and transformers. torch is pinned to the **CPU build**
on Linux: `[tool.uv.sources]` in `pyproject.toml` takes it from the
`https://download.pytorch.org/whl/cpu` index, so `uv sync --extra classifier` and the
lock (`torch==2.15.0+cpu` on Linux) carry no `nvidia-*` or `triton` packages. On macOS
PyPI's wheel is already CPU (with MPS).

uv sources are not part of the wheel's metadata, so a project that depends on
`sentry[classifier]` sets the same index for torch in its own `pyproject.toml`. With
pip:

```bash
pip install --index-url https://download.pytorch.org/whl/cpu torch
pip install 'sentry[classifier]'
```

### The weights

The weights are a separate artifact; sentry never ships them. `ModelDetector` takes:

- `model_dir`: the directory with the fine-tuned `config.json` and `model.safetensors`.
  Default: `$CLASSIFICATION_MODEL_DIR`, else `/app/model` (dg's layout), read when the
  detector is built.
- `base_tokenizer`: the tokenizer the model was trained on, a Hub name or a local path.
  Default: `ibm-granite/granite-embedding-125m-english`.

The current generation is in dg's repo, `classification/model/20260304/`, as a git-LFS
object (about 475 MB). An image gets it the way dg's does (dg's ADR-0022 and ADR-0023,
`deploy/build-and-load.sh`):

1. Materialise the LFS object before the build:
   `git lfs pull --include="classification/model/**"`. Without it the build copies a
   134-byte pointer and the model fails to load at startup.
2. Copy `config.json` and `model.safetensors` into the image, at `/app/model` or wherever
   `CLASSIFICATION_MODEL_DIR` points.
3. Fetch the base tokenizer at build time into an HF cache in the image (`HF_HOME`), and
   run with `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`, so startup makes no network
   call.

The image tag is the model generation: weights, entity table and config move together,
and the caller passes the matching `model_version` to `classify`.

`examples/classifier/Containerfile` is a minimal image that does this, from
`python:3.11-slim-bookworm`, with the weights coming in through a named build context
(`--build-context weights=<dg>/classification/model/20260304`). Measured on arm64
(2026-12-09):

| Image | Size | torch |
|---|---|---|
| dg's `data-governance/classification` | 6.67 GB | `2.15.0+cu132` (torch 1.1 GB, `nvidia` 3.3 GB, `triton` 0.9 GB) |
| `examples/classifier/Containerfile` | 1.71 GB | `2.15.0+cpu` (torch 0.69 GB; the venv 1.1 GB, the weights 0.47 GB) |

## Tests

Selection is by marker only. A bare `pytest` is the offline lane: it deselects every
lane that needs a service. A command-line `-m` replaces the default.

| Lane | Command | Needs | Without it |
|---|---|---|---|
| offline (with the import guard) | `.venv/bin/pytest` | nothing | — |
| `opa` | `.venv/bin/pytest -m opa` | podman or docker | skips |
| `postgres` | `.venv/bin/pytest -m postgres` | podman or docker | skips |
| `llm` | `.venv/bin/pytest -m llm` | `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | skips |

The live env is not loaded for you; to use a gitignored `.env`:

```bash
set -a; . .env; set +a
.venv/bin/pytest -m llm
```

The container lanes use `DOCKER_HOST` when it is set, then docker's socket, then
podman's (rootless Linux, or the podman machine on macOS). OPA runs the image dg
deploys (`openpolicyagent/opa:1.19.0`); Postgres runs `postgres:16-alpine`.

Lint, as CI does:

```bash
uvx ruff@0.14.8 check .
uvx ruff@0.14.8 format --check .
```

CI (`.github/workflows/ci.yaml`) runs lint and the offline lane on Python 3.11 and 3.13
on every push and pull request. The marked lanes run on demand (Run workflow, with a
`-m` expression, by default `opa or postgres or llm`).

### Writing a test

- An untagged test is offline: it touches no service.
- A test that needs OPA or Postgres is marked `@pytest.mark.opa` or
  `@pytest.mark.postgres` and takes the `opa_url` or `postgres_dsn` fixture. Each
  starts one container per session, the first time a test asks for it. A fixture
  fails a test that asks for it without the marker.
- A test that calls a real LLM is marked `@pytest.mark.llm`.
- `tests/` is a package: a new test directory needs an `__init__.py`.
