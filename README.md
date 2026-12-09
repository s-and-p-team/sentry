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
that importing the core loads neither `sentry.idp.keycloak` nor `torch`.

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

Extras, filled by later slices:

| Extra | For |
|---|---|
| `classifier` | the NER model detector (torch, CPU build, and transformers) |
| `keycloak` | the Keycloak realm-roles adapter, `sentry.idp.keycloak` |
| `postgres` | the Postgres rule and destination stores, `sentry.store.postgres` |
| `llm` | the LLM client for the policy split and the rules builder, `sentry.llm` (langchain-openai, tenacity); also the policy digester, `sentry.policy_digester` |
| `rules-builder` | the rules builder, its baseline policy and its conflict diagnostics, `sentry.rules_builder` (`llm` plus langgraph) |
| `test` | pytest and testcontainers |

```bash
pip install -e '.[classifier,keycloak,postgres]'
```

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
