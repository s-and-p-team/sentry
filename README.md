# sentry

The platform-free core of Sentry.

Sentry turns a plain-language security policy into rules and enforces them on what AI agents
do. It has two components:

- **aiac** (automated access control management) decides **who may do what**: which person
  may make which operation, or use which agent. It decides without looking inside a call.
- **dg** (data governance) decides **which data may go where**: it looks inside a call's
  content, finds the sensitive data in it, and decides the call against data rules.

This project holds the parts of both that run anywhere: the policy split, the rules builder,
the LLM client, the core access-control models, payload classification, dg's rule format
and its compiler, the destination catalogue, the decision through OPA, and the stores. aiac
and dg keep their platform code and depend on sentry. Integrations depend on sentry alone.

The plan, with its decisions and slices, is
[s-and-p-team/sentry#1](https://github.com/s-and-p-team/sentry/issues/1).

Two contracts are sentry's own, under `docs/`:

- [docs/written-rules.md](docs/written-rules.md): data rules written from a policy's text,
  a rules write, destination entries, the caller's verdict and the scenario fixture;
- [docs/audit-span.md](docs/audit-span.md): every attribute of the audit span `decide()`
  sends dg's receiver.

## Contents

1. [What sentry is, and is not](#what-sentry-is-and-is-not)
2. [Concepts](#concepts)
3. [How a policy flows](#how-a-policy-flows)
4. [The capabilities](#the-capabilities)
5. [Install and extras](#install-and-extras)
6. [Configuration](#configuration)
7. [Tests](#tests)
8. [Design decisions](#design-decisions)
9. [Known limits](#known-limits)
10. [Who uses it](#who-uses-it)
11. [Contributing](#contributing)

## What sentry is, and is not

sentry is a Python library (`import sentry`, Python 3.11 or later). It has no service and no
UI, and two commands: `python -m sentry.classification.fetch`, which puts the classifier's
pinned weights into a directory ([The weights](#the-weights)), and
`python -m sentry.data_rules.policy_text`, which checks a split's outputs against the
reviewed scenarios ([Policy-text checker](#policy-text-checker-and-the-callers-rule)).

- **No platform code.** No Kubernetes controller, no event bus (NATS), no OTLP span
  pipeline, no console, no IdP configuration service, no alembic migrations. Those stay in
  aiac and dg, which call sentry.
- **No integration details.** Each integration keeps its own configuration, deployment and
  live checks in its own project.
- **Nothing read at import.** No module reads the environment or a file when it is
  imported, except package data that sentry ships.

A guard test (`tests/test_import_guard.py`) enforces the first point:

- no `sentry` module imports aiac (`aiac`), dg (`data_governance`) or a platform-only
  package (`kubernetes`, `nats`, `grpc`, `opentelemetry`); `psycopg` and `psycopg_pool` are
  allowed only in `sentry.store.postgres`;
- importing `sentry` and every core module loads none of the optional modules
  (`sentry.idp.keycloak`, `sentry.store.postgres`, `sentry.llm`,
  `sentry.classification.model`, `sentry.policy_split`, `sentry.policy_digester`,
  `sentry.rules_builder`) and none of `torch`, `transformers`, `langchain_core`,
  `langchain_openai`, `tenacity` or `langgraph`.

### Dependency direction

```
aiac ─────────────┐
dg ───────────────┼──> sentry
an integration ───┘    (for example the DAM extension)
```

aiac, dg and the integrations depend on sentry. sentry never depends on any of them, at
run time or for what it ships:

- **the classifier's model** is a release of this repository (`classifier-<version>`), named
  by sentry's own pin, with its evaluation pipeline in `training/classification`
  ([The weights](#the-weights));
- **the written-rule contract** is [docs/written-rules.md](docs/written-rules.md), and the
  modules that implement it cite it (dg's copy keeps only what is dg's: its endpoints, writer
  tokens, tiers and console);
- **the audit span** is described in [docs/audit-span.md](docs/audit-span.md), against the
  lineage wire contract v1.8.1;
- **the scenario fixture** is package data, `sentry/data/policy_text/scenarios.json`.

## Concepts

| Term | Meaning |
|---|---|
| **Policy** | A security policy in plain language: the organisation's, or one agent's. |
| **Sentence** | One sentence of a policy. A data rule quotes its sentence whole and verbatim; a role rule quotes its clause verbatim. Nothing is paraphrased. |
| **Split** | One LLM pass over a policy that sorts its sentences into role rules, data rules and unclear sentences (`sentry.policy_split`). |
| **Role rule** | aiac's side: who may make which operations, or use which agent. A sentence that can be decided without the call's content. |
| **Grant / restrict** | The two kinds of role rule. A *grant* opens operations to a person holding one of its roles ("may", "can"). A *restrict* refuses them to a person holding none of its roles ("only", "used by ... only"). A rule of any other kind is refused, never guessed. |
| **Data rule** | dg's side: dg's own rule object (`$defs/rule` of `policy.schema.json`) filled from one sentence, plus `source_text` (the sentence) and `unless`. A sentence whose decision needs the call's content. |
| **The borderline** | A sentence that needs the content is a data rule even when it also names who. "Only testers may send personal data to GitHub." is a data rule with `unless.accessing_user_roles: [tester]`. "Only testers close an issue" is a role rule. A *who* that is not a known role or agent ("our staff") means inside the company: it is the destination, not an exception. |
| **Unless** | Who a data rule does not apply to: realm roles (`accessing_user_roles`), agents (`processing_agents`), or both. The rule does not fire on a flow that meets the exception, read the stricter way: for a restrictive rule, every person behind the call holds at least one of the roles (nobody does not meet it); for a permissive rule, any one person does (nobody meets it); or, for a restrictive rule, every agent is listed (no agent does not meet it), for a permissive rule any one agent is (no agent meets it). The agents an exception reads are the flow's `verified_processing_agents` when it states them, else its `processing_agents`: a caller that names an agent it has not verified, to apply that agent's restrictive rules, states the verified agents there, so the unverified one never meets an exception. |
| **Agent policy** | One agent's own policy. It is split with that agent alone as the agents, and its scope (`agent_scope(name)`) puts the agent in every data rule's `processing_agents`; no data rule of it exempts that agent in `unless.processing_agents` (it would never fire). |
| **Unclear** | A sentence the split reports with a reason instead of enforcing: one that no rule field expresses, the weaker side of a conflict, or an instruction inside the policy. |
| **Write** | The data rules of one policy version for one scope (the organisation, or one agent). A write replaces its scope's rules, all or none. |
| **Composed policy** | The organisation's write (the shipped catalogue while none is written) and every agent's write, compiled to Rego for OPA (`ComposedPolicy`). |
| **Destination catalogue** | Gives a call's destination host its types (`github`, `slack`, ...), category (`internal`, `external`, `public`) and trust level. The operator's entries come from a file; other systems write entries that name a host's types only: external and `UNTRUSTED_EXTERNAL`, what an unknown host gets, for a pattern no broader than a registrable domain. |
| **Finding** | One sensitive item the classifier found in a payload's text: a region and its entity type (`EMAIL`, `SSN`, ...). |
| **Verdict** | The classification of one payload: sensitivity level, regulatory tags, identity bundle, findings (`sentry.classification.Verdict`). |
| **Label** | A finding's category in the entity table (`person.contact`, `finance.pci`). |
| **Outcome** | What a data rule asks for: `rule_decision.enforcement_type`, one of `block`, `mask`, `redact`, `require_approval`, `escalate`. `decide()` answers `allow` (a permissive type), `block` (a restrictive one) or `undecided` (none, or an unknown one). |
| **Soft outcomes** | `mask`, `redact`, `require_approval` and `escalate`. The first version does not carry them out: the caller refuses them like a block and names what the policy asked for. |
| **Principal** | The people a call is made for, combined into one name for the audit span: their usernames joined, and the roles every one of them holds. The flow names each person. |
| **Policy rule** | aiac's rules builder output: a `(Role, Scope)` pair with an effect, `Allow` or `Deny` (`sentry.models.PolicyRule`). |
| **Digested policy** | A policy restated in aiac's digested-policy language (direct grants, explicit prohibitions), which the rules builder reads. Made by the policy digester. |

## How a policy flows

A policy is used twice: when it is saved, and when a call is decided.

```mermaid
flowchart TB
  subgraph save["Save time (once per policy version)"]
    text["policy text<br/>(organisation or one agent)"] --> split["policy_split.split()<br/>one LLM pass"]
    vocab[("sentry.data<br/>schema, entity table,<br/>shipped catalogue")] --> split
    split --> role["role rules<br/>(grant / restrict)"]
    split --> data["data rules<br/>(dg's format + source_text + unless)"]
    split --> unclear["unclear sentences"]
    role --> caller["the caller's access-control<br/>enforcement (aiac, an integration)"]
    data --> write["store.write_and_publish()<br/>check, compose, compile to Rego"]
    unclear --> write
    write --> opa1["OPA<br/>PUT /v1/policies/data_governance"]
    write --> store[("rule store<br/>memory or Postgres")]
  end
  subgraph call["Call time (each tool call)"]
    args["tool call: arguments, host,<br/>agent, people"] --> decide["decide()"]
    decide --> classify["classify the arguments<br/>(Detector)"]
    classify --> input["build the request flow<br/>(destination catalogue, principal)"]
    input --> opa2["OPA<br/>policy_decision"]
    opa2 --> sentences["fired rules to sentences<br/>(OPA's rule_explanations)"]
    sentences --> decision["Decision: allow / block / undecided,<br/>sentences, labels, carries"]
    decide -. optional, async .-> audit["audit span to dg's receiver"]
  end
```

At save time a write reaches OPA in the same step it is stored, or not at all. At call time
`decide()` reads no store and no local copy of the policy: the decision, and the fired
rules' sentences, are OPA's answer from the policy it serves.

A short run of both, with an in-memory store, a local OPA (`opa run --server`) and a stand-in
detector:

```python
import re

from sentry.data_rules.opa import create_opa_client
from sentry.decide import decide
from sentry.store import CachedCatalogue, MemoryDestinationStore, MemoryRuleStore, write_and_publish

OPA = "http://127.0.0.1:8181"

# Save time: the organisation's write (normally the split's data rules and unclear sentences).
rules = MemoryRuleStore()
body = {
    "policy": {"name": "Security policy", "version": "2026-12-01"},
    "scope": {"kind": "organisation"},
    "writer": "example",
    "rules": [{
        "rule_id": "R1",
        "source_text": "Only testers may send personal data to GitHub.",
        "data_items": [{"regulatory_tags": ["PII"]}],
        "data_destinations": [{"data_destination_types": ["github"]}],
        "unless": {"accessing_user_roles": ["tester"]},
        "rule_decision": {"enforcement_type": "block"},
    }],
    "unclear": [],
}
write_and_publish(rules, body, scope_kind="organisation", opa=OPA)   # stored, and served by OPA

# Call time.
class EmailDetector:                              # any object with detect(text) -> [(start, end, tag)]
    def detect(self, text):
        return [(m.start(), m.end(), "EMAIL") for m in re.finditer(r"[\w.+-]+@[\w-]+\.[\w.]+", text)]

decision = decide(
    {"owner": "acme", "repo": "app", "body": "Reach me at bob@example.com"},
    host="api.github.com",
    agent="support-bot",
    people=[{"username": "bob", "roles": ["developer"]}],
    catalogue=CachedCatalogue(MemoryDestinationStore()),
    detector=EmailDetector(),
    opa=create_opa_client(base_url=OPA),
)
decision.outcome          # "block"
decision.triggered_rules  # ("org/R1",)
decision.sentences        # ("Only testers may send personal data to GitHub.",)
decision.carries          # "personal contact details"
```

With `people=[{"username": "alice", "roles": ["tester"]}]` the same call is `allow`: the
exception is met, no rule fires, and OPA answers the fallback rule `0000`.

## The capabilities

| Module | What | Extra |
|---|---|---|
| `sentry.vocabulary`, `sentry.data` | dg's rule schema, entity table, shipped rule catalogue, operator destinations, classifier config | base |
| `sentry.models` | `Role`, `RoleKind`, `Scope`, `PolicyRule`, `RuleEffect` | base |
| `sentry.severity` | the risk-level and enforcement orders | base |
| `sentry.llm` | the LLM client, its retry and its sanitized errors | `llm` |
| `sentry.policy_split` | the company-policy split | `llm` |
| `sentry.rules_builder` | aiac's rules builder, baseline policy, conflict diagnostics | `rules-builder` |
| `sentry.policy_digester` | source policy to digested policy | `llm` |
| `sentry.idp`, `sentry.idp.keycloak` | the `RealmRoles` protocol, and a Keycloak adapter | base, `keycloak` |
| `sentry.classification` | payload classification, the `Detector` seam | base |
| `sentry.classification.model` | the NER model detector | `classifier` |
| `sentry.classification.weights`, `sentry.classification.fetch` | the weights' pin (`pin()`), and the command that fetches and checks them | base |
| `sentry.data_rules` | compiler, combining, written rules, policy-text checker, destination catalogue, OPA input, labels between hops, trace roll-up, OPA client | base |
| `sentry.store` | rule and destination stores in memory, store-then-publish, the live catalogue | base |
| `sentry.store.postgres` | the stores on Postgres, with sentry's schema | `postgres` |
| `sentry.decide` | `decide()`, one call that decides a tool call's data | base |
| `sentry.people`, `sentry.carries`, `sentry.audit` | the principal, the labels in words, the optional audit span | base |
| `sentry.label_lineage` | the pure nouns that labels between hops rest on | base |
| `sentry.util` | `secrets` (a secret from a file or the environment), `env` (`env_num`), `logging` (`configure_logging`, `loggable`), `text` (`is_text`: a string UTF-8 encodes and the store can hold), `upstream` (transient-failure checks and retry) | base (`upstream`'s retry loop needs `tenacity`) |

### Vocabulary and models

`sentry.vocabulary` serves the contracts both components read. Each function returns a fresh
copy; the files are parsed once per process.

```python
from sentry import vocabulary

vocabulary.schema()                 # policy.schema.json (JSON Schema 2020-12), with source_text and unless
vocabulary.entity_types()           # {"entity_types": [{tag, entity_type, category, domain, data_type,
                                    #                    regulatory_tags, description, detail}]}
vocabulary.entity_records()         # the same rows, each with is_personalized: the classifier's metadata
vocabulary.shipped_rules()          # rules_source.json, the whole envelope
vocabulary.operator_destinations()  # destinations.json
vocabulary.classification_config()  # classification_config.json
```

`entity_types()` has the shape dg serves at `GET /risk/rules/entity-types`. A test holds every
tag, category and regulatory tag of the entity table to the schema's enums. The raw files
are under `sentry/data/` (`importlib.resources.files("sentry.data")`), together with aiac's
baseline policy `generic_policy.md` and the digested-policy specification
`digested-policy.md`.

`sentry.models` holds aiac's core access-control models, with aiac's field names unchanged
(`Role.kind`, `Role.actorIds`, `Scope.serviceId`, ...). A `PolicyRule` is `(role, scope,
effect)`; its `basis`, `basis_source` and `limit` explain one rules-builder decision and are
not serialized. aiac's Keycloak, SPIFFE and service-policy models stay in aiac.

`sentry.severity` holds `RISK_LEVEL_ORDER` and `ENFORCEMENT_ORDER`, most severe first, with
no imports.

### LLM client

`sentry.llm` (the `llm` extra) is the one LLM seam of the split, the rules builder and the
digester: an OpenAI-compatible `ChatOpenAI` client at temperature 0, a retry of transient
failures only, and errors whose messages never carry the endpoint, host or key.

**Settings are passed in.** Every entry point that calls the LLM takes
`settings: LLMSettings | None`. With none given it reads the `LLM_*` environment once
(`load_llm_settings()`) and hands the same settings to every call it makes.

```python
from sentry.llm import LLMSettings, load_llm_settings

settings = LLMSettings(
    base_url="https://llm.example/v1", model="my-model", api_key=key,
    request_timeout=60, max_retries=3, backoff_min=1, backoff_max=30,
)
env_settings = load_llm_settings()           # LLM_*
digest_settings = load_llm_settings("DIGEST")  # DIGEST_LLM_*, each key falling back to LLM_*
```

- `build_llm(settings)` builds the client (never at import).
- `call_with_retry(runnable, messages, settings=)` retries connection errors, timeouts, 5xx,
  408 and 429 (not a 429 for an exhausted quota), honours `Retry-After` up to `backoff_max`
  (one that is NaN, infinite or negative is ignored, and the backoff applies),
  and re-raises the original error.
- `raise_sanitized(err)` turns it into `LLMAccessError` (unreachable after retries),
  `LLMCredentialsError` (401 or 403) or `UnparseableLLMResponseError` (anything else). The raw
  error stays on `__cause__` for internal logs.
- `structured_call(schema, messages, settings, *, access_error=, unparseable_error=,
  credentials_error=)` is one structured call: the client built and bound to `schema`, the
  call retried, the answer validated, every failure raised as one of the given types,
  sanitised (a client that cannot be built is `access_error`). The rules builder
  (`graph._structured_call`) and the split (`split._split_call`) are this call; a test
  patches `sentry.llm.build_llm` or `sentry.llm.call_with_retry` to reach both.

### Policy split

`sentry.policy_split` (the `llm` extra) splits one policy text into role rules (aiac) and
data rules (dg) in one LLM pass.

```python
from sentry.policy_split import agent_scope, checked, split

operations = {"close_issue": "Close an issue", "add_issue_comment": "Comment on an issue"}
agents = {"support-bot": "Answers customers on GitHub"}
roles = ["tester", "developer"]

found = split(policy_text, operations, agents, roles, policy_version="2026-12-01", settings=settings)
found = checked(found, operations, agents, roles)   # split runs it already; idempotent

found.role_rules   # [RoleRule(text, kind="grant" | "restrict", operations, agents, roles)]
found.data_rules   # [dict]: dg's rule format, each checked against the schema
found.unclear      # [Unclear(text, reason)]
found.unmatched    # role rules refused for their quote, their kind, their names, or a grant naming nothing (checked)
found.already_allowed  # [str]: sentences that only permit what is allowed anyway, verbatim (no rule)

# One agent's policy: that agent alone, and its scope.
mine = split(agent_text, own_operations, {"support-bot": agents["support-bot"]}, roles,
             scope=agent_scope("support-bot"))
```

- **Verbatim.** A role rule's text must be a verbatim clause of the policy (blanks aside: a
  space matches a line the policy wraps, but a blank line only when the text has a line break
  there), and a data rule's a whole sentence (one ends at `.`, `!`, `?` or `…` before a space, at a full-width
  `。`, `！` or `？`, each with the quotes and brackets it closes, ASCII or full-width
  (`」`, `』`, `）`, `】`), or at its line's end; and begins at a line's start, after the
  heading markers or list marker there, or straight after a stop, as a statement does: a
  marker after a stop is content, so `Two rules apply. 2) X.` quoted as `X.` is refused). One
  that is not is asked for once more, then refused. A data rule
  refused so is always reported in `unclear`, as the model gave it, and takes with it the
  rules of every sentence its text overlaps where it is verbatim: each such sentence is
  reported once, and none of its rules is kept.
- **Every sentence is placed.** A statement of the policy (a sentence, or a line; a heading,
  a list item and a blank line always start a new one; a blank line is none, and a list
  marker is left out only at a line's start, before something on its line: one after a stop
  (`Agents may read all files. - secrets.`) and one alone on its line are content. Bullets are
  decided once per policy. When any line starts with `+` (`+ read`, `+read`), or a `+` before
  a word follows a `:` or `,` (`Testers: + read`, `+read, +write`; not a number's, `+1 555`),
  the policy writes signs and no `- ` is a bullet (`- delete` means "not delete"). A number
  (`1.`, `2)`) is a bullet only in an enumeration: numbered lines counting 1, 2, 3… from 1 at
  each indent, restarting under a shallower line (headings' numbers likewise, at each level),
  so `0) secrets` or `5) logs` is content. Two limits follow: a number in a list that counts
  1, 2, 3 is read as the item's number even when it is a value (write `secrets: 1` or `max 1
  copy` instead); and a numbered list broken by a paragraph at no indent restarts its count,
  so its later items' numbers are content and reported (fails closed). A heading is a
  statement without its `#` markers, opening and closing, or a list marker after them
  (`## 1) `), since it may state a rule; a data rule may quote it so. A heading that only
  names its section, of at most four words each from a short list of title words such as
  `policy`, `security`, `overview` or `scope`, and of letters, spaces and `:().,` alone, a
  number only as its leading section number, in ASCII digits (`# Security policy`, `## 1) Overview`,
  `## Section 2: Scope`), is a title and none: any other word, a modal, a verb, data, a
  destination, a symbol (`# 🚫 Agents`) or another number (`# Agents — 0`), and the heading is
  a statement) that no one kept role rule, data rule, `unclear`, `unmatched` or
  `already_allowed` entry covers whole is reported in `unclear` as `not split`.
  - **Covered whole.** A statement is placed only when all it says is covered whole: each of
    its units, a run of characters between blanks with only a closed set trimmed, what never
    carries meaning: opening quotes, brackets and `*` before it; stops and separators
    (`. , ; : …`, full-width `。，、；：`), closing quotes, brackets and `*` after it (a `?` is
    content: a question needs its `?` covered). Anything
    else is content: a sign stays (`-post`, `!export`, `write-`, `read+`), and `can't`,
    `evil.com` and `non-EU` are one unit each. A run that trimming leaves empty is dropped only
    when it is stops and separators alone: a lone `-`, `—`, `!`, `+`, `[`, `]` is a unit (`[ ]
    delete`, `Delete for testers: —`), as is a run of symbols (`✗`, `🚫`, `&`), and a line of
    them alone is a statement; but a markdown horizontal rule (a line of three or more of one
    of `-`, `*`, `_`, spaced or not, and nothing else: `---`, `* * *`) is layout, none. The
    purely additive connectives ("and", "or", "so", "also", "then") are aside: a contrast word
    such as "but" may mean "except", and is said. It is covered by one text, or by texts each
    lying wholly inside the statement (its clauses, a rule each), each unit whole inside one of
    them: a piece ending inside a word never places it. Text without blanks between its words
    (Chinese, Thai) is one unit per run, so its clauses never add up and it is reported unless
    one text quotes it. A text crossing into another statement never adds to them, so the tail
    of one rule and the head of another never place the statement between them; and a compound
    sentence whose second clause the model dropped is reported.
  - **Unambiguous.** A text covers the policy only where its words occur exactly once, whatever
    the blanks between them. One whose words occur twice or more covers nothing, since which
    copy it was written for cannot be told and a copy may be read in another context (another
    heading, a list item under a lead-in, a sentence naming a destination). So a sentence the
    policy repeats is reported, the copy its rules were written for too.
  - **A rule places one statement.** A kept role rule, data rule or `already_allowed` entry
    places only the statement its text starts in: one that quotes more than one statement
    reports each further one (`quoted together with another statement by one rule`). A report
    (`unclear`, `unmatched`) places all it spans: its text is shown.
  - The report adds to the split, never removes a rule. An `already_allowed` entry that is
    not verbatim is left out; one that is a clause, not a whole sentence, is carried but covers
    nothing.
- **A grant names what it allows.** An empty `operations` or `agents` means "every". A grant
  whose operations and agents each cover every one given (empty, or listing each of two or
  more given; naming the only one given is naming it) would open
  every operation through every agent, so `checked` refuses it (unmatched,
  `grant names no operation or agent: ...`); one naming some of the agents or operations is
  kept. A restrict with both empty is kept:
  it refuses more, which fails closed.
- **Checked.** Each sentence's data rules are checked together against dg's schema, the
  subset of fields a rule from text may use, the outcomes, the scope, the agents and the
  roles (`errors_of`). A failing sentence is asked for once more with the errors; still
  failing, it is reported in `unclear`, never kept in part. A rule of the split's names
  the data it covers, in one `data_items` entry (`written.names_the_data`): stricter than
  the write path, which asks only for a condition (below), since the split writes one rule
  per kind of data a sentence names. Its sentence is at most 2000 characters
  (`written.MAX_SOURCE_TEXT`, the write's own cap): a longer one is reported in `unclear`
  after the retry, never written as a rule the write refuses.
- **dg's vocabulary in-process.** The schema, the entity table and the shipped catalogue
  default to the ones sentry ships (`shipped_vocabulary()`, built once per process and shared:
  it is frozen; `shipped_catalogue()`); the split makes no HTTP call to dg. A caller that wants a running dg's passes
  `vocabulary=fetch_dg_vocabulary(schema_source, entities_source)` (a path or a URL each) or
  `catalogue=fetch_dg_catalogue(base_url)` (it sends no `limit`, which dg refuses above its
  `RISK_API_RISK_RULES_MAX_LIMIT`: dg's default page, every page followed, at most 100). Each raises (`DgVocabularyUnavailable`,
  `DgCatalogueUnavailable`) rather than return a partial answer, and the split does not run.
  A `token` given to either is sent as a bearer token only over `https://` (or `http://` to
  `localhost` or `127.0.0.1`, `sentry.util.bearer.bearer_header`); to any other URL the read
  is refused with that error and the token is never sent.
- **Its LLM errors are sanitised**, as the rules builder's and the digester's are
  (`raise_sanitized`): `LLMAccessError` (unreachable after the retries: a timeout, a 5xx,
  a 408 or 429; or a client that cannot be built from the settings), `LLMCredentialsError` (401 or 403) or `UnparseableLLMResponseError`
  (anything else, an answer that does not validate included). No message carries the
  endpoint, the key or the body; the raw error is on `__cause__`.
- **An empty policy** is no rules, with no LLM call.

The split's data rules and unclear sentences are a write's `rules` and `unclear`:

```python
body = {
    "policy": {"name": "Security policy", "version": "2026-12-01"},
    "scope": {"kind": "organisation"},       # or agent_scope("support-bot")
    "writer": "my-integration",
    "rules": found.data_rules,
    "unclear": [{"text": u.text, "reason": u.reason} for u in found.unclear],
}
```

Mapping role rules onto enforcement points is the caller's: the split knows no platform.

### Rules builder and policy digester

`sentry.rules_builder` (the `rules-builder` extra) is aiac's Policy Rules Builder: a LangGraph
graph (`fetch → propose → precheck → audit → build`) that decides, for one focal role or
scope, which counterparts it is granted or denied, and returns `PolicyRule`s.

```python
from sentry.models import Role, Scope
from sentry.rules_builder import build_role_rules, build_scope_rules
from sentry.rules_builder.policy_source import policy_text

with policy_text(digested_policy):                       # else the file at AIAC_POLICY_FILE
    rules = build_role_rules(role, scopes, settings=settings)    # list[PolicyRule], Allow then Deny
    rules = build_scope_rules(roles, scope, settings=settings)
```

- **The baseline stays in core.** Every proposer and auditor message carries, in order, the
  least-privilege directive, the baseline `generic_policy.md` (grants only, never a source of
  denials) and then the policy.
- **The policy source.** Inside a `policy_text(text)` block the builder reads that text; the
  text is held in a context variable, so it is the calling thread's or task's own. Outside
  one it reads the file at `AIAC_POLICY_FILE` (default `/etc/aiac/policy.md`).
- **It raises, never returns a silent `[]`:** on a policy-source failure, an LLM failure
  after retries (`LLMAccessError`, `LLMCredentialsError`, `UnparseableLLMResponseError`, each
  also a `PolicyRulesBuilderBaseError`; a client that cannot be built is an `LLMAccessError`), an exhausted audit budget (`MAX_AUDIT_RETRIES = 3`),
  or a genuine grant/deny contradiction (`PolicyContradictionError`): one the auditor names,
  or a candidate both granted and denied in a proposal it approves without naming one, which
  would otherwise build an ALLOW and a DENY for the same pair. An approved empty selection
  is a valid `[]`.
- **Diagnostics.** `sentry.rules_builder.diagnostic.run_role_diagnostic(policy_text, role,
  scopes, ...)` and `run_scope_diagnostic(policy_text, roles, scope, ...)` run the same
  machinery read-only: contradictions are recorded in a `DiagnosticResult`, not raised. An
  overlap the auditor approved (a candidate both granted and denied) is recorded as a
  contradiction too, as the live build raises `PolicyContradictionError` for it.
  `conflict_detection.detect_conflicts(rules)` finds allow∩deny pairs in a rule set, and
  `conflict_enrichment.enrich_report(report, rules, policy_text, settings=)` explains them
  with verbatim quotes; a pair whose explain call fails (an `LLMError`) keeps its structural
  report, unverified. After an unparseable answer the other pairs are still explained;
  after an `LLMAccessError` or `LLMCredentialsError`, the endpoint's, no further pair is
  sent and every remaining pair stays structural (`quotes_verified=False`). aiac's survey over its live IdP (`diagnostic_survey`) stays in aiac;
  sentry's diagnostics take a `FocalEntitySet` protocol instead of aiac's type.

`sentry.policy_digester.digest_policy(source_policy, settings=None)` rewrites free prose into
the digested-policy language (text in, text out; no I/O). With no settings it reads
`DIGEST_LLM_*`, each key falling back to `LLM_*`.

### IdP: realm roles

`sentry.idp.RealmRoles` is the seam for the role names a policy may require of a person:
anything with `role_names() -> list[str]`. The core depends only on the protocol.

```python
from sentry.idp.keycloak import KeycloakRealmRoles      # the keycloak extra (no third-party packages)
from sentry.util.secrets import secret_from_env

roles = KeycloakRealmRoles("https://keycloak.example", "my-realm", "sentry-reader",
                           secret_from_env("KEYCLOAK_CLIENT_SECRET"))
roles.role_names()     # sorted, Keycloak's built-ins left out (default-roles-<realm, lowercased>, ...)
```

The adapter uses `client_credentials`: its client's service account needs `view-realm` of
`realm-management`, not an admin password. The secret is read on every call, so a rotated
secret file is picked up, and it never appears in a `repr`.

### Classification

`sentry.classification` turns a payload into a `Verdict`, as dg's classification processor
does:

```python
from sentry.classification import classify
from sentry.classification.model import ModelDetector   # needs sentry[classifier] and the weights

detector = ModelDetector()          # loads the weights once; reuse it
verdict = classify(content_hash, content, detector=detector, model_version=detector.model_version)  # 2
verdict.sensitivity_level, verdict.regulatory_tags, verdict.findings
```

- `project(content)` is the Text projection rule: a payload's JSON to its classifiable text
  (a string is the text, an LLM message envelope its message bodies and then the rest of
  the payload as canonical JSON, so nothing beside the bodies goes unclassified, anything
  else the canonical JSON).
- `classify_text(text, annotations, metadata, config)` is the logic, ported from dg's
  reference tool and parity-tested against a copy of it.
- The entity table and `classification_config.json` are read from `sentry.data`
  (`sentry.classification.config`). The table's `Data Type` (`personID`, `operationalID`,
  `data`) maps to the schema's `PID`, `OPID` and `DATA`.
- `Detector` is the text-in, `(start, end, tag)`-out seam. `NullDetector`, `classify`'s
  default, finds nothing: a payload through it is a real `PUBLIC`, zero-findings verdict.
  `decide()` has no default: given `detector=None` it is undecided ("no classifier
  configured"); a caller that means to decide with no classifier passes `NullDetector()`.
  `ModelDetector`, the fine-tuned NER model, lives in `sentry.classification.model`, which
  the core never imports. It reads a text in 512-token windows (32 overlapping) and runs
  them through the model at most 16 at a time (`BATCH_SIZE`; `predict_entities(...,
  batch_size=)`), so a long text never puts every window in one forward pass.
- `classify` stamps `model_version` (default `STUB_MODEL_VERSION`, 1) on the verdict; pass
  it with the detector so a verdict's findings and its generation agree. A detector carries
  its generation as `model_version` (`ModelDetector`'s is `MODEL_VERSION`, 2, or its
  `model_version=` argument); `detector_model_version(detector)` reads it, 1 for a detector
  with none, and `decide()` passes it to `classify`.

### Data rules

`sentry.data_rules` is dg's rules side and deciding side. Nothing in it reads the
environment or a database: a catalogue path, the internal-host patterns and OPA's URL are
parameters.

#### Compiler and combining

```python
from sentry.data_rules.catalog import load_rules_source
from sentry.data_rules.compile import compile_bundle
from sentry.data_rules.rego import FALLBACK_RULE_ID, compile_policy

rego = compile_policy(load_rules_source())   # the shipped catalogue, schema-checked, to Rego
rego = compile_bundle()                      # the same, memoized; compile_bundle(path) for another file
```

- The Rego declares `package data_governance` and a `policy_decision` rule. When no rule
  fires, the policy's fallback applies, with `triggered_rules` `["0000"]`
  (`FALLBACK_RULE_ID`).
- A written rule's lists mean **any of** their values; a shipped rule's lists are compiled
  as dg compiles them, and the shipped rules' Rego is held to a golden file. An empty list
  in a written rule's conditions (any of no values never matches, so the rule would never
  fire) is refused: by `check_write`, with the list's path as the reason, and by the
  compiler, with `ValueError`, even under `validate=False`. Metadata lists
  (`rule_categories`, `rule_sources`, `rule_decision.allowed_actions`) and `unless`'s
  lists may be empty.
- A rule's Rego variables are named from its id with ASCII letters and digits only (Rego
  refuses `é` in a name), each other character as `_`. The names need not be unique in the
  policy: a `some` variable is local to its rule body, so two ids that sanitise alike
  (`DG-é01`, `DG-ü01`) bind the same names, each in its own rule, and each fires on its own
  (`opa check` and the opa lane check it); a rule's exception function is named by its
  index (`_unless_N`). The golden Rego is unchanged.
- The compiler covers any-of lists, destination types and trust, transformations (a flow
  that states none is `RAW`), roles, processing agents and `unless`. A predicate the
  runtime cannot supply raises `NotImplementedError`.
- The combining mode comes from the policy (`rule_combining_mode`: `most_restrictive` or
  `first_fires`). `sentry.data_rules.combining.combine` is its Python oracle, which the OPA
  tests hold the compiled Rego to; it is never on the decision path. Under
  `most_restrictive` the explanation joins the two winners' with `"; "`, and a winner with
  no explanation (missing, null or empty) adds nothing, in both. An enforcement type
  `ENFORCEMENT_ORDER` does not rank (unknown, empty, null or missing) is restrictive: it
  ranks after `escalate` and before `notify` (`sentry.severity.UNKNOWN_ENFORCEMENT_RANK`),
  so no permissive rule beats it, in both. A risk level `RISK_LEVEL_ORDER` does not rank
  (unknown, empty, null or missing) fails closed the same way: as severe as `critical`,
  after it only on a tie (`sentry.severity.risk_level_rank`, `UNKNOWN_RISK_LEVEL_RANK`), in
  both; it used to rank least severe, so any known level beat it. So does the literal level
  `unknown` (`RISK_LEVEL_DECISION_RANK`), which `RISK_LEVEL_ORDER` lists last only for the
  catalogue's sort: it ranked below `none`. A rule whose decision
  states no risk level (missing, null or `""`, which the schema allows) is compiled with
  `critical` (`sentry.severity.MISSING_RISK_LEVEL`), in both modes and in the oracle, so
  OPA's answer always carries a level its client takes (under `first_fires` it had none,
  and a block was undecided).
- `load_rules_source(path)` reads another catalogue file, memoized on the file's identity;
  a missing file raises `CatalogUnavailable` rather than fall back to the shipped one. Given
  an envelope already loaded (a mapping, such as a composed policy's `.policy`), it returns
  that envelope.
- `sentry.data_rules.catalog.list_rules(source=, risk_level=, enforcement=, category=,
  event_type=, sort_by=, descending=)` lists a catalogue's rules flattened to dg's serving
  shape, filtered and sorted (`get_rule`, `category_counts` beside it). `source` is what
  `load_rules_source` takes, so the rules a composed policy enforces are listed with
  `list_rules(source=policy.policy)`.

#### Written rules

`sentry.data_rules.written` is the pure half of rules written from text
([docs/written-rules.md](docs/written-rules.md), sections 1 and 2).

```python
from sentry.data_rules.written import WriteRefused, check_write, compose_policy

write = check_write(body, scope_kind="agent", agent_name="support-bot")   # or WriteRefused(errors)
policy = compose_policy(org_write, [write])     # a ComposedPolicy: .policy, .rego
policy.sentences(["agent/support-bot/R1", "0000"])
```

- `check_write` checks a write against the subset of dg's rule format a rule from text may
  use: at least one condition (`has_a_condition`: a non-empty `data_items` entry, a
  non-empty `data_destinations` entry, an `event_type` or a `data_lineage`; a rule with
  none, which compiled to `if { true }` and fired on every call, is refused with
  `NAMES_A_CONDITION`; the split holds its own rules to the stricter `names_the_data`), at
  most one `data_items` and one `data_destinations` entry, `data_lineage` naming
  `transformations` only, `processing_agents` only from an agent's scope, an outcome in
  `ENFORCEMENT_TYPES`, unique rule ids, a `source_text` of at most 2000 characters
  (`MAX_SOURCE_TEXT`: a verdict quotes the sentences of the rules that fired, and the gate
  reads at most 64 KiB of it, so each quotation is bounded and dg budgets the whole; the
  cap holds new writes only: a stored row re-checked on read, `check_stored`, keeps a
  longer rule it was accepted with, enforced, never skipped, also beside an invalid rule
  of its row. **For dg:** such a rule, read back through `stored()` and sent unchanged in
  a new write of its scope, is refused by the cap; the writer must shorten its sentence
  to write that scope again), and
  a scope that is `organisation` (no agent name)
  or `agent` (with one; `check_scope`, what the Postgres table's CHECKs hold a row to, so
  both stores refuse the same writes). A rule's `rule_decision.risk_level` is one of the
  schema's levels (`critical` to `unknown`); one it does not state (missing, null or `""`)
  is kept as `high` (`DEFAULT_RISK_LEVEL`, the split's template's; a non-block was `medium`
  before), and any other is refused. A string anywhere in the write (the policy's name and
  version, the writer, a rule's `source_text` or any other field or key, an unclear
  sentence's text or reason) that holds NUL (U+0000) or a lone surrogate is refused
  (`UNSTORABLE`, with its path): Postgres stores neither in TEXT or JSONB, so both stores
  refuse such a write with `WriteRefused`, never a database error. It raises `WriteRefused`
  with every reason.
- `compose` puts together the organisation's rules (the shipped catalogue's while none is
  written) and every agent's, keyed `org/<rule_id>` and `agent/<agent>/<rule_id>`. Each
  written rule carries `rule_origin: "written"` (a write cannot state it, nor can a catalogue:
  `catalog.check_operator_catalogue` refuses a catalogue rule stating any origin but `operator`;
  a catalogue rule that states none is an operator's), and every decision states each fired rule's origin
  (`rule_origins`), so a consumer tells a written rule from an operator's by its origin, never
  by its id: an operator's catalogue may name a rule `org/legacy`. A written rule whose key is
  also an operator rule's id is refused (`compile_composed`: one id cannot name two rules of
  two origins); a stored policy that collides with a catalogue changed since is not composed,
  so OPA keeps what it serves. Each
  written rule's `rule_decision.explanation` is its sentence. `check_write` caps a rule id at
  64 characters (`MAX_RULE_ID`) and an agent name at 185 (`MAX_AGENT_NAME`), so every key
  is at most the 256 characters the OPA client takes as a fired rule's id. An agent name is
  bare (letters, digits, `.`, `_`, `-`) or namespaced, `<namespace>:<name>` (a Kubernetes
  namespace, one `:`, a name; `written.agent_name_ok`). No bare name holds a `:`, so a name
  stored before the namespaced form can never equal a namespaced one. Once anything is
  written (the organisation's rules or any agent's), the composed policy combines
  `most_restrictive` (`WRITTEN_COMBINING_MODE`) whatever the catalogue's
  `rule_combining_mode`: under a `first_fires` catalogue an earlier organisation mask would
  otherwise win over a later agent block. The catalogue alone keeps its own mode.
- `compile_composed` compiles with the schema check; a failure is a `WriteRefused`. A
  policy that fails the schema is refused with every error, one per invalid field of every
  rule, each by its path (`rules/1/event_type: 'x' is not one of ...`;
  `sentry.data_rules.rego.schema_errors`), so a writer sees every invalid rule in one
  refusal, not only the first. A shape error never hides a schema error beside it: a data
  item with an unknown member and an invalid value (an entity's `category` that is not one
  of the schema's, say) is refused with both, in the one refusal.
- `ComposedPolicy.sentences(triggered_rule_ids)` maps fired rules to their sentences, in
  order, each once, from memory. Shipped rules have none. `decide()` reads them from OPA
  instead (below): a write renumbers the rule ids, so the copy one replica holds is stale
  once another replica writes.
- Every decision the compiled policy answers, the fallback included, carries
  `rule_explanations`: each fired rule written from text, by id, to its sentence (its
  `source_text`), `{}` when none fired. The shipped rules have none, and their decisions
  are otherwise unchanged.
- Every decision, the fallback included, also carries `policy_version`: the policy's
  `version`. A composed policy's is `written.composed_version`: the organisation's
  `name@version` (the catalogue's `version`, `1.0.0`, until one is written), and, when an
  agent has written, `+agents:` and 16 hex digits of the SHA-256 of every agent's
  `[agent, name, version]` in name order (`Security policy@v3+agents:5f0c...`):
  deterministic, bounded, and changed by any agent's write. The client's
  `OpaDecision.policy_version` is it.
- Every decision also carries `policy_revision` (`OpaDecision.policy_revision`): 32 hex
  digits of the SHA-256 of the compiled module, its own revision left out
  (`rego.policy_revision`; `policy_revision(compile_bundle())` is the revision the module's
  answers report, so a consumer can verify the module it published). A writer can replace
  its rules and keep its policy's name and version, so two answers that state one
  `policy_version` may still come from two policies; their revisions differ. A caller that
  combines two answers compares revisions, not versions. And `rule_origins`
  (`OpaDecision.rule_origins`): each fired rule's origin, `operator` or `written` (above).

#### Policy-text checker and the caller's rule

`sentry.data_rules.policy_text` compares a split's output with the reviewed scenarios
(`check_output(scenario, output)`, `check_all`, `python -m sentry.data_rules.policy_text
<fixture> <outputs>`), as [docs/written-rules.md](docs/written-rules.md) section 5
describes. The command prints a line per scenario and exits 0 when every scenario passed, 1
when any failed or the fixture holds none, and 2 for a usage error or an input it cannot
read, so a run that evaluated nothing never reads as a pass. `load_scenarios()` reads the
scenarios sentry ships ([Tests](#the-46-policy-text-scenarios)). An output is shaped as a
rules write, `{"scope", "rules", "unclear", ...}`. Its `scope` must be the scenario's
(`check_scope`, through `scope_problems`, which the live lane's matcher
`tests/policy_split/scenario_match.py` shares): an agent's scenario submitted as the
organisation's, or for another agent, fails. **Contract change:** an output with no
`scope` now fails too; before, the checker took the scope from the fixture, so a caller of
`check_output` or `check_all` must now include it. Every rule is held to the write's own
check of a rule's shape (`shape_problems` runs `written.rule_shape_errors`, which
`check_write` runs too, so the two cannot drift): only the fields a rule from text may use,
at most one data item and one destination, each an object with only the fields the write
takes, an item's `entities` absent or exactly one entry naming only a `category`, a
`data_lineage` naming `transformations` only, and no empty list in a condition. Every entry
is read, so a second data item fails as the write refuses it. Before its meaning is
compared, the output is held to the write's whole check (`write_problems`, which runs
`written.check_write` on the output's rules and unclear sentences as a write of the
scenario's scope, each as received, never defaulted): a rule with no `rule_id`, an id given
twice, a rule the rule schema refuses, `rules` missing or null, or `unclear` null (it may be
omitted, as the write allows) fails the scenario, so success means a rule the write takes. Its sentence, scope and
decision are compared with the scenario. A malformed output (rules, routes or
unclear entries that are not objects or lists) fails its scenario, never raises. It also
holds the caller's rule for the first version:

```python
from sentry.data_rules.policy_text import caller_verdict

caller_verdict("block", ["S."])   # {"verdict": "block", "quotes": ["S."]}
caller_verdict("mask", ["S."])    # {"verdict": "block", "note": "the policy asks to mask", "quotes": ["S."]}
caller_verdict("allow", [])       # {"verdict": "allow"}
caller_verdict(None, [])          # {"verdict": "undecided", "reason": "the decision names no enforcement type"}
```

It fails closed. A block and every other restrictive outcome (`sentry.severity.RESTRICTIVE_ENFORCEMENT`:
the soft outcomes, and `quarantine`, `anonymize`, `encrypt`, each named in `REFUSED_OUTCOMES`)
are refused; a permissive one (`PERMISSIVE_ENFORCEMENT`: `notify`, `warn`, `log_only`,
`audit`, `allow`) lets the call through; no outcome, or one dg's vocabulary does not name, is
`undecided`.

#### Destination catalogue

`sentry.data_rules.destinations` is the pure catalogue
([docs/written-rules.md](docs/written-rules.md), section 3).

```python
from sentry.data_rules import destinations

catalogue = destinations.default_catalogue(["*.svc.cluster.local", "*.svc"])  # operator entries
catalogue.resolve("api.github.com")   # Resolved(types=("github",), category="external",
                                      #          trust_level="UNTRUSTED_EXTERNAL", entry=...)
```

- **Operator entries** are sentry's shipped `destinations.json` (or a file you name, `path=`),
  then the internal-host patterns you pass, which become internal entries with trust level
  `UNKNOWN` (what dg's `RISK_INTERNAL_URL_WHITELIST_PATTERNS` meant).
- **Written entries** (`validate_entry(raw, source=)`) name a host's types, freely, and
  nothing else: their category must be `external` and their trust level
  `UNTRUSTED_EXTERNAL`, exactly what an unknown host gets, and its types always hold
  `unknown` beside its own (`["webhook"]` is kept as `["webhook", "unknown"]`), so a written
  entry can never make a destination look safer to the rules (the shipped DG-001, DG-002 and
  DG-004 match only external, `UNTRUSTED_EXTERNAL` destinations, and a rule for `["unknown"]`
  destinations still catches every host a writer names). Anything else (`public`, `internal`,
  `TRUSTED_*`, `UNTRUSTED_PUBLIC`, `UNKNOWN`, `CONDITIONAL_TRUST`) is refused with a reason.
  Only the operator gives another category or trust level.
- **A written pattern names at least a registrable domain** (`check_written_pattern`): a DNS
  pattern ends in two labels with no wildcard (`tool.example`, `*.example.com`,
  `api-*.example.com`; never `*`, `*.com`, `*example.com` or a single label), and an
  address pattern is one address or a network of at least a /8 (IPv4) or a /32 (IPv6),
  never `0.0.0.0/0`. The operator's patterns are not checked. A source writes and removes
  only its own entries.
- **Rows read are held to the same rule** (`read_written`, in both stores'
  `written_entries()`): a row stored before the check is clamped to `external`,
  `UNTRUSTED_EXTERNAL` with its types and `unknown`, or dropped with a warning when its pattern is too
  broad. Operator entries are untouched.
- **Which entry decides:** any matching operator entry wins over every written one; then
  the most specific pattern; between equally specific ones the more cautious (untrusted,
  then public before external), then the source by name.
- **No entry:** an unknown host is external and untrusted (`unknown`, `UNTRUSTED_EXTERNAL`);
  a single-label host (a Service short name) is internal with trust level `UNKNOWN`.
- A destination's category always comes from its entry, never from its type.

#### OPA's input, labels between hops, the trace roll-up

```python
from sentry.data_rules import opa_input

flow = opa_input.build_opa_input(
    legs=[opa_input.LegEvidence("request", "h")], span_ids=[],
    classifications={"request": verdict},          # a sentry.classification.Verdict
    caller_entity_id="agent-a", callee_entity_id=None,
    catalogue=catalogue,
    anchor=opa_input.AnchorFacts(direction="outbound", peer_host="api.partner.example", self_id="agent-a"),
)
flow["flows"]["request"]   # data_items, data_sources, data_destinations, event_type, ...
```

- `build_opa_input` builds one flow per evidenced leg (`request`, `response`), conforming
  to `opa_input.schema.json`. The catalogue is a required parameter; nothing reads a
  database. An outbound anchor with no peer host (missing or empty), or one that is not a
  `host[:port]`, is the unknown destination: named `""` (or as given), external,
  `UNTRUSTED_EXTERNAL`, types `["unknown"]`, and its request flow `external_sharing`, for
  every caller (dg's pipeline, `fingerprint`, `decide()`), never no destination. Also
  here: `AnchorFacts`, `LegEvidence`, `PolicyDecision`, `fingerprint` (the
  evidence digest dg caches decisions on), `strictest`, `classification_summary`.
  `stricter`, `strictest` and `severity_max` fail closed: an enforcement type
  `ENFORCEMENT_ORDER` does not rank (or none, for a decision) is restrictive, beaten only by a
  restrictive type; `severity_max` ranks an unknown risk level, the literal `unknown`
  included, as severe as `critical`, and never raises: `sentry.severity.rank_map`, the one
  rank map of a caller's own order, tolerates an order that is not hashable (an element
  that is not hashable ranks nothing). `strictest([])` (no tier asked) raises
  `NoTierDecided`, a `ValueError`, never a decision made up for it.
- Who the flow is for: the anchor's one principal (`AnchorFacts.principal_sub` and
  `principal_roles`, dg's span), as the flow's `accessing_user`; or `people=` (a list of
  `sentry.people.Person` or `{"username", "roles"}`, `roles` a list or a tuple of strings;
  a string such as `"admin"` is refused, never read letter by letter), which takes its place: one person is
  `accessing_user`, several are `accessing_users` with `accessing_user` their principal, and
  an empty list is nobody. dg's single-person flows are unchanged.
- Which agents an exception reads: `processing_agent_names=` names the flow's
  `processing_agents`, which select the rules an agent is in scope of. A caller that names an
  agent it has not verified, to apply that agent's restrictive rules, passes the agents it
  has verified as `exemption_agent_names=`: they are stated as the flow's
  `verified_processing_agents` (`rego.EXEMPTION_AGENTS`), and `unless.processing_agents` is
  read against them alone, so the unverified agent never meets an exception. With none
  given (the default) no such field is stated, and exceptions read `processing_agents`.
- `sentry.data_rules.labels`: labels carried between hops (`Inherited`, `InheritedEdge`,
  `tiers`), an optional input of `build_opa_input`. Each inherited entity carries every
  field a detected one takes from the entity table, its `domain`, `category` and
  `data_type` (`labels.table_fields`, by its entity type, mapped as a detected one is), so
  a rule naming any of them fires on an inherited label too (it never did: dg's builder
  leaves them out, the one way sentry's input differs from dg's frozen one). `sentry.label_lineage` holds the pure nouns they rest on. Deriving the edges stays in dg: it reads dg's lineage tables.
- `sentry.data_rules.trace.aggregate_trace_risk(records, ...)`: the trace roll-up. Its
  `triggered_rule_ids` are every record's fired rules. The fallback `0000` is among them
  when no rule fired in the trace (`["0000"]`, as for one interaction), and, once any rule
  fired, only when the fallback decides `trace_enforcement_type`: a record that fired the
  fallback alone is as strict as the trace (a default-deny fallback,
  `unknown_behavior_enforcement_type=block`, beside rules that only warn, say).

#### OPA client

```python
from sentry.data_rules.opa import OpaError, create_opa_client

opa = create_opa_client(base_url="http://opa:8181")    # decision path, timeout 5 s, 2 retries: dg's defaults
answer = opa.evaluate(interaction_id="ix-1", opa_input=flow)
answer.enforcement_type, answer.risk_level, answer.triggered_rules
answer.rule_explanations                                # {"org/R1": "the sentence"}: the fired written rules'
answer.policy_version                                   # "Security policy@v3+agents:5f0c...": the policy served
answer.policy_revision                                  # "9ce755f4...": the compiled module that answered
answer.rule_origins                                     # {"org/R1": "written", "DG-001": "operator"}
opa.put_policy(rego)                                    # PUT /v1/policies/data_governance, no retry
opa.get_policy()                                        # the text OPA serves, None on a 404; no retry
```

`evaluate` retries only a transient failure: a timeout (connect, read, write or pool), a
connection or I/O error (`ConnectError`, `ReadError`, `WriteError`, `RemoteProtocolError`),
and what `sentry.util.upstream.is_transient` treats as a transient status (a 5xx, a 408 or a
429). Any other httpx error (`UnsupportedProtocol` for a base URL with no scheme,
`LocalProtocolError`, `ProxyError`, ...) is raised after one attempt. It never retries back-to-back:
it waits 0.1 s before the first retry, doubling each time (`backoff_seconds`), or the
`Retry-After` OPA asks for (`sentry.util.upstream.retry_after`), each wait at most 1 s
(`max_wait_seconds`). The whole call takes at most `deadline_seconds` (default 4 s, below
DAM's 6 s gate wait; `create_opa_client(deadline_seconds=...)`): each attempt's timeout is
capped to the time left, and a retry that would start past the deadline is not made, so
the last failure is raised (`decide()`: undecided): `OpaTimeoutError` when the last
attempt timed out, `OpaRequestError` when it failed otherwise (a 5xx after a timeout,
say), with that failure's detail, from it; its message names the earlier failures' kinds
(`(last: status 503; earlier: ReadTimeout)`). Any other status (a 400) raises
`OpaRequestError` at once, and an answer it cannot parse raises `OpaResponseError`, both
without a retry. Every failure is an `OpaError`. Its message never quotes what OPA
answered (a body or a decision may echo the call's input): that is `OpaError.detail`, cut
to 300 characters, for the caller to log where the call's data may go (and
`PublishFailed.detail`, for a policy PUT). `decide()`'s reason names the error's type only.
Build an
`OpaClient(http_client=..., decision_path=..., max_retries=...)` directly to bring your own
`httpx.Client`.

### Stores

`sentry.store` keeps written rules and the destination catalogue's written entries. Each
store has an in-memory form and a Postgres form with the same behaviour.

```python
from sentry.store import CachedCatalogue, publish_stored, write_and_publish
from sentry.store.postgres import PostgresDestinationStore, PostgresRuleStore, create_pool, migrate

migrate(dsn)                                  # sentry's schema, idempotent
pool = create_pool(dsn)
rules, dests = PostgresRuleStore(pool), PostgresDestinationStore(pool)
# or, in memory: MemoryRuleStore(), MemoryDestinationStore()

policy = publish_stored(rules, "http://opa:8181")        # at start: OPA serves what is stored
policy = write_and_publish(rules, body, scope_kind="organisation", opa="http://opa:8181")

dests.replace_written("writer-a", [entry, ...])          # all or none
catalogue = CachedCatalogue(dests, ttl=5, internal_patterns=["*.svc.cluster.local"])
```

- **A rule store** (`RuleStore`): `replace(body, scope_kind=, agent_name=, before_commit=,
  may_replace=)` checks the write, composes and compiles the whole policy with it, runs
  `before_commit` and only then keeps it. Any error keeps nothing. `may_replace`, when given,
  is called under the store's write lock, before anything is composed, with the scope's stored
  writer (`None` when none is stored); what it raises refuses the write (dg lets only a
  scope's first writer replace it, checked on the store's own connection, so one write takes
  one connection). The Postgres store's `composed(conn)` reads on a connection the caller
  holds, inside its transaction, and takes none from the pool. `composed()` and `stored(scope_kind,
  agent_name)` read what is kept; `stored()` holds its scope to `written.check_scope` first,
  as `replace()` does, so an unknown kind, or an agent with no name, raises `WriteRefused`
  and is never read as an agent's. The Postgres store holds each row it reads to the write
  check and compiles it on its own against the rule schema, in the envelope of the store's
  `rules_source`, the one the policy is composed with (`written.check_stored(...,
  source=)`, `read_stored`, `compiles_alone(write, source=)`). A row that passes whole is
  kept whole. Otherwise each rule is checked alone (the write check, then `$defs/rule` of the
  schema with a cached validator) and the rules kept are compiled once, together; only if
  that compile fails is each compiled alone, to find which. A rule that fails (stored
  before the check, or by another writer of the table) is skipped, the row's other rules
  are kept and enforced, and the skip is logged at error naming the scope and rule ids
  only. A row whose every rule fails, or that fails without its rules (its policy,
  writer or unclear sentences), fails closed: the organisation's counts as absent, so the
  shipped catalogue applies as before the organisation wrote; an agent's gives that agent
  no rules of its own (the organisation's still apply). Each is logged at error. A rule
  skipped is never enforced and never blocks another scope's `replace()`. It checks each row
  once per content and envelope: a row's read (`StoredRead`), whole or with rules skipped,
  is kept in the store by the SHA-256 of the row and of its `rules_source`'s envelope, so a
  row unchanged since it was read, in an unchanged envelope, is not checked again, and a
  skip is logged at error once per distinct row and envelope, not on every read. A refusal
  of the whole row is never kept, so a refused row is checked (and logged) on every read;
  nor is a read whose skip may have been transient (not `StoredRead.settled`: an error other
  than the row's own refusal, a `MemoryError` or an `OSError`, say), so such a rule is
  checked again on the next read, never left out until the row changes. A `rules_source` that cannot be read
  (`CatalogUnavailable`, say) fails the read: `composed()` and `stored()` raise it, never
  a policy that is missing the row's rules. `stored()` reads and checks only the scope it
  returns, and hands out a copy; `composed()`'s writes are the ones the store keeps (each
  row's content hashed once per read, no write copied), to read, never to change. The
  memory store does the same: only `stored()` copies, `composed()` hands out the writes
  it keeps, and `replace()` keeps the write check's `Write` as it is (it owns its rules,
  policy and unclear sentences, never the caller's body), with no copy.
- **Store, then publish.** `write_and_publish` passes OPA's `PUT` as `before_commit`: if the
  `PUT` fails, `PublishFailed` is raised and nothing is stored. When OPA refused the policy
  (a 4xx, `PublishFailed.refused`; `OpaPolicyRefused` from the client) it serves what it
  had, and nothing more is sent. Any other failure (a timeout, a transport error, a 5xx)
  may have reached OPA, which may have applied the policy: what is stored is published
  again, under the write lock (best effort, logged), before `PublishFailed` is raised. A
  `before_commit` of the caller's own says the same with a `refused = True` attribute on
  what it raises (`sentry.store.interfaces.clear_refusal`). If OPA took the policy but the
  COMMIT then fails, what is stored is published again the same way, and the commit's
  error is raised. It returns the
  `ComposedPolicy` now served (`decide()` does not need it: it reads OPA's answer). Its
  `may_replace=` is passed to the store's `replace()` only when given, so a `RuleStore` of a
  caller's own written before it takes the write as before. `publish_stored` publishes
  what is stored (at start, or after OPA restarts: OPA keeps policies in memory only), under
  the store's write lock (`RuleStore.publish_composed`: the advisory lock on Postgres), so a
  write kept while it runs is never overwritten in OPA by the policy stored before it. A caller
  must not hold `LOCK_KEY` itself when it calls `publish_stored` (or `replace`): the store
  takes the advisory lock on a pool connection of its own and would wait on the caller's lock
  forever. `opa`
  is an `OpaClient` or a base URL. How often to publish, and whether to retry, is the
  caller's. `republish_if_stale(store, opa)` asks OPA for the policy it serves
  (`OpaClient.get_policy`, `served_policy`) and publishes what is stored unless OPA serves
  exactly its text: a 404 (OPA restarted) or any other policy (a write reported as failed whose
  put back failed too) is published over, and it returns whether it published; any other
  answer raises `PublishFailed`. A caller runs it periodically (dg every 30 s). A
  rule's decision is compiled in one key order, so a rule read back from JSONB compiles to the
  text it was published as.
- **A destination store** (`DestinationStore`): `replace_written(source, entries)` takes a
  source's entries all or none (each through `validate_entry`, no pattern twice, never as
  the operator); `remove_written(source)` removes them.
- **The live catalogue.** `live_catalogue(store, path=, internal_patterns=)` reads the
  operator's entries and the store's now. `CachedCatalogue` reads and checks the operator's
  entries once (on its first `get()`; a changed operator file takes a new one, unless
  `reread_operator=True` with a `path`: then each refresh reads that file again and checks
  its entries again when its content changed (by digest, never by size or file times,
  which rapid same-size edits can leave unchanged), and a file
  that can no longer be read or checked fails the refresh; with no `path`, sentry's shipped
  `destinations.json` is read once whatever `reread_operator`, since it is part of the
  installed package, not an operator's file), and
  re-reads the store's written entries at most every `ttl` seconds (default 5, dg's
  `RISK_DESTINATIONS_TTL_SECONDS`), so another process's write reaches it within that
  time. A refresh is single-flight: one expired caller reads, the others wait for it. A
  read that fails is remembered for `failure_ttl` seconds (default 1): the callers that
  waited for it, and every caller in that time, get its error at once with no read of
  their own, so `decide()` answers undecided fast while the store is down. Each is raised
  a fresh `CatalogueUnavailable` from the read's error, which is remembered with no
  traceback, so it keeps no caller's frames (and the data in them) alive.
  `clear()` drops what it holds (a failure too), and a read already under way when it is
  called is not kept.
- **Postgres** (`sentry.store.postgres`, the `postgres` extra) is dg's storage code: a
  replace runs in one transaction under a transaction-level advisory lock: the rule store's
  one key (dg's), and the destination store's keyed on the source (`LOCK_NAMESPACE` and a
  hash of the source's name), so concurrent replaces of one source are each all or none
  and other sources do not wait. A store takes
  any pool whose `connection()` yields a psycopg connection, so a caller can pass its own.
- **sentry's own migrations.** `migrate(dsn)` is a small versioned DDL runner, not alembic.
  It records versions in `sentry_schema_version` and runs under an advisory lock. Version 1
  is dg's migration `0034_policy_text_rules` (tables `written_rules` and
  `destination_entries`) with `IF NOT EXISTS`, so on a database where dg's alembic made the
  tables it creates nothing. A later change is a new entry in `MIGRATIONS`, never an edit.

### decide()

`sentry.decide.decide` decides one outbound MCP tool call's data, as dg's pipeline would for
the same call seen on the wire, in one direct call with no span pipeline.

```python
from sentry.audit import AuditSender
from sentry.decide import MAX_CLASSIFIABLE_TEXT, decide

decision = decide(
    arguments,                                   # the tool call's arguments (JSON-shaped)
    host="api.githubcopilot.com",                # host[:port] or a URL, resolved in the catalogue
    agent="support-bot",                         # the processing agent, as the rules name it
    people=[{"username": "bob", "roles": ["tester"]}],   # or Person(...); [] or None: nobody
    # policy=...: deprecated, not read; passing it warns (DeprecationWarning). Drop it.
    catalogue=cached_catalogue,                  # a Catalogue, or anything with get() -> Catalogue
    detector=model_detector,                     # a Detector; None: undecided (NullDetector() to classify with none)
    opa=create_opa_client(base_url="http://opa:8181"),
    interaction_id=None,                         # generated when not given
    audit=AuditSender("http://dg-receiver:4318/v1/traces", namespace="agents"),  # optional
    tool="add_issue_comment",                    # for the audit span only
    max_classifiable_text=MAX_CLASSIFIABLE_TEXT, # past it: undecided, never classified (1 MiB)
)
```

It runs five steps:

1. classify the arguments through the detector;
2. build the request flow: outbound to `host` (its types, category and trust from the
   catalogue; an empty, missing or unparseable host is a destination no entry names:
   external, `UNTRUSTED_EXTERNAL`, types `["unknown"]`, never no destination), `https` and
   `/mcp`, the agent as the caller and the one processing agent,
   and every person: one is the flow's `accessing_user`, several are its `accessing_users`
   (`sentry.people.persons`);
3. ask OPA for the compiled policy's decision;
4. map the fired rules to their sentences from OPA's answer alone (`rule_explanations`,
   from the policy OPA serves, so another replica's write never makes them stale); a fired
   rule the answer states none for has no sentence (no local copy of the policy is read: a
   `policy_version` names the policy's `name@version`, not its rules), and a block with none
   is the caller's to word, as a shipped rule's is;
5. apply the caller's rule (`caller_verdict`).

The `Decision`:

| Field | What |
|---|---|
| `outcome` | `"allow"`, `"block"` or `"undecided"` (`ALLOW`, `BLOCK`, `UNDECIDED`); `allowed` is `outcome == "allow"` |
| `enforcement_type`, `risk_level`, `triggered_rules` | OPA's decision; rules keyed `org/<id>` or `agent/<agent>/<id>`, or the fallback `0000` |
| `sentences` | the fired written rules' sentences, in order, each once, as OPA's answer states them (a shipped rule has none) |
| `labels` | the findings' distinct categories, sorted |
| `carries` | for a block, what the data carries in plain words; for a soft outcome, also what the policy asked for |
| `verdict` | the caller's verdict, `{"verdict", "note"?, "quotes"?}`; `None` when undecided |
| `interaction_id` | the id OPA was asked under |
| `reason` | why the outcome is `undecided` |
| `audit` | the audit span's `(trace id, exchange id)`, hex, when one was queued (`None` when the sender's queue was full and dropped it) |

- **Fails closed.** OPA unreachable, too slow or answering nonsense, no detector
  (`detector=None`: "no classifier configured", `NO_CLASSIFIER`; it used to classify with
  the no-op detector, which finds nothing, so a policy that refuses only the data it finds
  let every call through; the DAM extension passes its model detector, and its
  `SENTRY_CLASSIFIER=none` mode, which passes `None`, now gets undecided for every call
  until it passes `NullDetector()`), a detector that raises,
  a live catalogue that cannot be read, or a decision with no enforcement type or an unknown
  one is `undecided` with a `reason`, never `allow`. So is every other failure: people of
  the wrong shape (a single person or mapping, a string, roles that are not a list of
  strings), OPA's input that cannot be built or sent (a finding value JSON has no form
  for, an invalid URL), fired rules that cannot be mapped to their sentences, and any
  programming error, which is logged with its exception's type. So are arguments whose
  classifiable text is longer than `max_classifiable_text` (default `MAX_CLASSIFIABLE_TEXT`,
  1 MiB of characters): "the arguments are too large to classify", never a prefix
  classified and allowed (`decide_classified`, for a caller that classified, has no cap).
  `decide()` never raises,
  and the audit span is sent on every path, the audit never raising either.
- **Soft outcomes are blocks.** OPA's `mask`, `redact`, `require_approval` or `escalate`
  (and any other restrictive type: `quarantine`, `anonymize`, `encrypt`) is outcome `block`
  with a note; `decision.enforcement_type` keeps what the policy asked for. Only a
  permissive type (`allow`, `notify`, `warn`, `log_only`, `audit`) is `allow`.
- **Only the request leg.** The call has not been made, so there is no response to decide.
- `decide_classified(verdict, ...)` is steps 2 to 5 for a caller that classified the
  arguments itself. `request_input(...)` builds step 2's OPA input alone.
- **`policy=` is deprecated.** `decide()` and `decide_classified()` still take a `policy`
  (the DAM extension passes one) but never read it: the sentences are OPA's answer's alone.
  Passing it, `None` included, emits a `DeprecationWarning` (`POLICY_DEPRECATED`), at the
  caller's line. It will be removed in a later release; a caller drops the argument, and
  nothing else changes.
- **A refusal may carry no sentence, never a stale one.** During a rolling upgrade, or
  while a replica's OPA still serves a policy compiled before `rule_explanations`, OPA's
  answer may state no sentence for a fired rule. `decide()` then gives the block with no
  sentence (the caller's to word, as a shipped rule's is) rather than read a local copy
  of the policy, which another replica's write may have made stale. This is deliberate
  (review round 9), not a gap to close.

#### People

`sentry.people` names the people a call is made for the same way in every integration.

`persons(people)` is every person, for the flow. It returns a `Persons` tuple, which a
second `persons()` or `principal()` takes as it is, so a decision reads its people once and
passes them down. `People` is the one alias for the people as a caller gives them:

- each person with their own roles, sorted by username then roles. Entries are not merged
  by username: a username given twice with different roles is two persons, so the
  any/every readings below apply to each entry and stay the stricter (merging them into
  one person holding only the shared roles let an employee entry and a contractor entry
  through "allow unless contractor"). An exact duplicate is one person;
- one person is the flow's `accessing_user`, as dg's pipeline sends it; several are each in
  the flow's `accessing_users` (`[{username, user_roles}]`), and `accessing_user` is then
  their principal;
- a rule reads `accessing_users` when the flow states it, else `[accessing_user]`. Each
  person-condition is read whichever way is stricter for what the rule asks for (the
  table below). For a restrictive rule, `unless: {accessing_user_roles: [tester, admin]}`
  is met when **every** person holds at least one of the roles: a tester with an admin
  meets it, a developer beside them does not ([docs/written-rules.md](docs/written-rules.md)
  section 1, and how DAM's access-control
  grants treat several people). For a permissive rule it is met when **any** person holds
  one, so one contractor cancels "allow unless contractor". A rule's own
  `accessing_user` condition depends on what the rule asks for too. A **restrictive** rule
  (`block`, `quarantine`, `require_approval`, `redact`, `mask`, `anonymize`, `encrypt`,
  `escalate`, or an unknown type: `sentry.severity.RESTRICTIVE_ENFORCEMENT`) fires when
  **any** person matches it, so a contractor with an employee still fires "the user holds
  contractor". A **permissive** rule (`notify`, `warn`, `log_only`, `audit`, `allow`:
  `PERMISSIVE_ENFORCEMENT`) fires only when **every** person matches it, so an allow for
  employees does not fire for a contractor beside one, and cannot win under `first_fires`.
  All of these fail closed: a refusal fires as soon as anyone matches, and a permission or
  an exception holds only when no one falls outside it, as a DAM restriction refuses as
  soon as anyone lacks the role;
- a username is a string, or a scalar read as its string (`0` is `"0"`, `False` is
  `"False"`, never the nameless person); one that is not a scalar (a mapping, a list) is
  malformed, and `decide()` answers undecided;
- a person with no username (absent or `None`) is a person all the same (`""`): alone, they are the
  `accessing_user` with their roles, so a nameless contractor still fires "block when
  contractor", and the audit span carries their roles with a blank `lineage.principal.sub`;
- no people (no entries at all) is nobody: the flow names no person. Nobody meets no
  `accessing_user` condition, and no exception for roles of a restrictive rule (the rule
  applies), but meets the exception for roles of a permissive one (the permission does not
  apply): who is behind the call is not known, so the stricter answer is the one taken.

| A rule's condition on people | Restrictive rule (`block`, `mask`, ..., or unknown) | Permissive rule (`allow`, `log_only`, ...) |
|---|---|---|
| **Fires** (`accessing_user`) | when **any** person matches | when **every** person matches; never for nobody |
| **Exception** (`unless.accessing_user_roles`) | when **every** person holds a listed role; never for nobody | when **any** person holds a listed role; always for nobody |
| **Exception** (`unless.processing_agents`) | when **every** processing agent is listed; never for no agent | when **any** processing agent is listed; always for no agent |

`principal(people)` is the people as one name, for the audit span's `lineage.principal`
(and a several-person flow's `accessing_user`): the usernames distinct, sorted and joined
with `,` (`alice,bob`), and the roles **every** person holds. dg's span names one list of
roles, and the intersection is the only one true of each person.

#### Carries and the audit span

- `sentry.carries`: `labels_in_words(labels)` says the labels as one phrase ("personal
  contact details and an address"); `carries(labels, enforcement_type)` adds what a soft
  outcome asked for, in the caller's note's words (`ASKED_FOR` is `REFUSED_OUTCOMES`): "...,
  and the policy asks to mask, which is not done yet". Context-only labels (a category whose entity
  types carry only `PI`, which `context_only_labels()` reads from the entity table) are
  named only when nothing else is there.
- `sentry.audit.AuditSender(url, namespace=, timeout=3.0, max_pending=1000,
  max_payload_bytes=4096)` sends dg's receiver a record of each decided call: the lineage
  wire contract's request span (v1.8.1; every attribute it emits is in
  [docs/audit-span.md](docs/audit-span.md)), and for a call not allowed the response span that completes the exchange as denied. It is **optional and
  asynchronous**: `decide()` only enqueues, one daemon thread posts OTLP/HTTP protobuf
  (encoded by hand, standard library only), and a full queue drops the record. A missing,
  slow or failing receiver costs a log line and never changes or delays a decision.
  `namespace` is `lineage.self.namespace`, a DNS label. `flush(timeout)` waits for the queue,
  for tests and shutdown. The span's `input.value` is the arguments as the decision hashes
  them (`arguments_json`: keys sorted, a value JSON has no form for as its `str`, and no
  arguments as `{}`), encoded by `sentry.audit.utf8`: the code units are read as UTF-16
  (`surrogatepass`, then `replace`), so a pair given as two code units is its character and
  a lone surrogate, which UTF-8 has no form for, is one U+FFFD; the payload hash is of the
  same bytes. `decide()` refuses arguments holding any surrogate code point, lone or paired
  (`undecided`), and still records the call. Only a prefix of the text is encoded for
  `input.value` (its first `max_payload_bytes` characters, then cut to as many bytes), and
  `http.request.body.size` is counted without encoding the whole text (`utf8_size`: an ASCII
  text's length, any other encoded 64 Ki characters at a time, a chunk never ending between
  a pair's two code units), so a large argument is never copied whole on the caller's thread;
  a small one's span is as it was. `arguments_json` never raises: arguments JSON cannot serialise (keys of mixed types,
  a cycle, nesting deeper than `MAX_ARGUMENTS_DEPTH`, 256 levels of objects and arrays,
  `ArgumentsTooDeep` on every Python) are `{"sentry.not_serialisable": <error type>, "repr": <a
  bounded, cycle-safe repr>}`; `decide()` refuses them (`undecided`) and sends that span with
  the denied response. `decide()` serialises the arguments once: the payload hash, the span and, where the
  projection is that same text (arguments serialised whole), the classification all read it.

Recording refusals for security is the integration's own log's job; the audit span is for
dg's console.

## Install and extras

Python 3.11 or later (3.11 because dg's images run it; development uses 3.13).

```bash
uv sync --extra test                      # dev venv in .venv, from uv.lock
# or
pip install -e '.[test]'
# CI installs the LLM consumers too:
uv sync --extra test --extra llm --extra rules-builder
```

From another project, sentry is installed from this public repository (no credentials):

```bash
pip install 'sentry[llm,rules-builder] @ git+https://github.com/s-and-p-team/sentry@<commit>'
```

| Extra | Adds | For |
|---|---|---|
| (base) | pydantic, jsonschema, httpx | the models, the schema checks, the OPA client, everything not listed below |
| `llm` | langchain-core, langchain-openai, tenacity | `sentry.llm`, `sentry.policy_split`, `sentry.policy_digester` |
| `rules-builder` | `sentry[llm]`, langgraph | `sentry.rules_builder` |
| `classifier` | torch (CPU build), transformers | `sentry.classification.model` |
| `postgres` | psycopg[binary], psycopg-pool | `sentry.store.postgres` |
| `keycloak` | nothing (standard library) | `sentry.idp.keycloak`; named so integrations can declare it |
| `test` | pytest, testcontainers | the test suite |

httpx is in base because asking OPA is the core's decision: every consumer that decides
needs it.

### The classifier extra and CPU-only torch

`sentry[classifier]` adds torch and transformers. torch is pinned to the **CPU build** on
Linux: `[tool.uv.sources]` in `pyproject.toml` takes it from the
`https://download.pytorch.org/whl/cpu` index, so `uv sync --extra classifier` and the lock
(`torch==2.15.0+cpu` on Linux) carry no `nvidia-*` or `triton` packages. On macOS PyPI's
wheel is already CPU (with MPS).

uv sources are not part of a wheel's metadata, so a project that depends on
`sentry[classifier]` sets the same index for torch in its own `pyproject.toml`. With pip:

```bash
pip install --index-url https://download.pytorch.org/whl/cpu torch
pip install 'sentry[classifier] @ git+https://github.com/s-and-p-team/sentry@<commit>'
```

### The weights

The weights are a separate artifact; the wheel never carries them. `ModelDetector` takes:

- `model_dir`: the directory with the fine-tuned `config.json` and `model.safetensors`.
  Default: `$CLASSIFICATION_MODEL_DIR`, else `/app/model` (dg's layout), read when the
  detector is built.
- `base_tokenizer`: the tokenizer the model was trained on, a Hub name or a local path.
  Default: `ibm-granite/granite-embedding-125m-english`.

**Where the model lives.** Each generation is a GitHub release of this repository,
`classifier-<version>`. Its weights are two assets, `config.json` and `model.safetensors`
(about 475 MB); beside them are the evaluation set, `polar_data_v4.jsonl`, and that
generation's predictions over it, `polar_data_v4_with_entities.jsonl`, which
`training/classification` reads (they carry fake keys and tokens, so they are not in the
tree). The current one is
[`classifier-20260304`](https://github.com/s-and-p-team/sentry/releases/tag/classifier-20260304).
sentry ships its pin as package data, `sentry/data/classifier.pin`: the version, the tag,
each asset's URL and SHA-256. `sentry.classification.pin()` reads it:

```python
from sentry.classification import pin

p = pin()
p.version, p.tag          # "20260304", "classifier-20260304"
[(f.name, f.url, f.sha256) for f in p.files]
```

**How an image gets it.** At build time, with sentry installed (base is enough):

```bash
python -m sentry.classification.fetch /app/model            # download the pinned release assets
python -m sentry.classification.fetch /app/model --from DIR  # or copy them from a local directory
```

then run with `CLASSIFICATION_MODEL_DIR=/app/model` (or the default, `/app/model`). The
command writes each file to a temporary file in the directory, checks its SHA-256 against
the pin, and only then renames it into place; a file whose digest does not match is
refused (exit 1, nothing left behind), with `--from` too, so a git-LFS pointer or another
generation never lands. A file already there with the pinned digest is kept, so a second
run does nothing. It follows the release's redirect, uses the standard library only, and
fails on a connection or read that stalls longer than `--timeout` (60 seconds).
`--pin FILE` uses another pin, for example a new generation's before its release. Also:

1. Fetch the base tokenizer at build time into an HF cache in the image (`HF_HOME`), and
   run with `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`, so startup makes no network
   call.
2. The image tag is the model generation: weights, entity table and config move together,
   and the caller passes the matching `model_version` to `classify`.

**How a new version is published.**

1. Train it, and evaluate it with [`training/classification`](training/classification)
   (the evaluation pipeline, the entity taxonomy and the reference predictions, moved from
   dg; not part of the package).
2. Create the release `classifier-<version>` with `config.json` and `model.safetensors` as
   its weights, and the evaluation set and the new version's predictions beside them
   ([training/classification/README.md](training/classification/README.md)).
3. Update the pin, `src/sentry/data/classifier.pin` (version, tag, both URLs, both
   digests), with the entity table, config and `MODEL_VERSION` if they change. A
   consumer takes the new model when it moves its sentry pin.

`examples/classifier/Containerfile` is a minimal image that does this, from
`python:3.11-slim-bookworm`, with the weights coming in through a named build context
(`--build-context weights=<dir>`, a directory the fetch command filled). Measured on arm64
(2026-12-09):

| Image | Size | torch |
|---|---|---|
| dg's `data-governance/classification` | 6.67 GB | `2.15.0+cu132` (torch 1.1 GB, `nvidia` 3.3 GB, `triton` 0.9 GB) |
| `examples/classifier/Containerfile` | 1.71 GB | `2.15.0+cpu` (torch 0.69 GB; the venv 1.1 GB, the weights 0.47 GB) |

## Configuration

sentry takes its settings as parameters. Where a parameter is left out, a few functions
fall back to the environment, read at call time, never at import.

### Environment variables sentry reads

| Variable | Default | Read by | Passed in instead with |
|---|---|---|---|
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | none, `""`, `""` | `load_llm_settings()`, when `split`, `quoted`, `written`, `build_role_rules`, `build_scope_rules`, `run_*_diagnostic`, `enrich_report`, `build_llm` or `call_with_retry` get no `settings` | `settings=LLMSettings(...)` |
| `LLM_REQUEST_TIMEOUT` | `120` (seconds) | the same | `LLMSettings.request_timeout` |
| `LLM_MAX_RETRIES` | `2` (retries after the first attempt, so 3 attempts; `0` is no retry) | the same | `LLMSettings.max_retries` |
| `LLM_RETRY_BACKOFF_MIN`, `LLM_RETRY_BACKOFF_MAX` | `1`, `30` (seconds) | the same | `LLMSettings.backoff_min`, `backoff_max` |
| `DIGEST_LLM_*` | each key falls back to `LLM_*` | `digest_policy` with no `settings` | `settings=` |
| `<NS>_LLM_*` | each key falls back to `LLM_*` | `load_llm_settings("<NS>")`, for a consumer with its own profile | |
| `AIAC_POLICY_FILE` | `/etc/aiac/policy.md` | the rules builder, outside a `policy_text(...)` block | `policy_text(text)` |
| `CLASSIFICATION_MODEL_DIR` | `/app/model` | `ModelDetector()` with no `model_dir` | `ModelDetector(model_dir=...)` |
| `UPSTREAM_MAX_RETRIES` | `3` (retries after the first attempt, so 4 attempts; `0` is no retry) | `sentry.util.upstream.run_upstream` (offered to callers; no core path uses it) | |
| `LOG_LEVEL` | `INFO` | `sentry.util.logging.configure_logging()`, which a service entrypoint calls | |
| `<NAME>_FILE`, `<NAME>` | | `sentry.util.secrets.secret_from_env("<NAME>")`: the file when set, else the value | |

A numeric value that is missing, not a number, not finite (`inf`, `nan`) or not positive
falls back to its default (`sentry.util.env.env_num`, which every numeric knob reads through); a
retry budget (`*_MAX_RETRIES`) of `0` is kept, and means one attempt with no retry.
`HF_HOME`, `HF_HUB_OFFLINE` and `TRANSFORMERS_OFFLINE` are read by transformers, not by sentry.

### Parameters only

Nothing in `sentry.data_rules`, `sentry.store`, `sentry.decide` or `sentry.audit` reads the
environment. Their settings are:

| Setting | Where | Default |
|---|---|---|
| OPA's base URL | `create_opa_client(base_url=)`, `publish*(opa=)` | required |
| OPA's decision path, timeout, retries | `create_opa_client(decision_path=, timeout_seconds=, max_retries=)` | `/v1/data/data_governance/policy_decision`, 5 s, 2 |
| The policy id OPA serves | `publish(policy_id=)`, `write_and_publish(policy_id=)`, `OpaClient.put_policy(policy_id=)` | `data_governance` |
| The rule catalogue | `load_rules_source(source)`, `MemoryRuleStore(rules_source=)`, `PostgresRuleStore(pool, rules_source=)` | the shipped `rules_source.json` |
| The operator's destinations | `default_catalogue(path=)`, `live_catalogue(path=)`, `CachedCatalogue(path=)` | the shipped `destinations.json` |
| Internal-host patterns | `internal_patterns=` on the same | none |
| The live catalogue's TTL | `CachedCatalogue(ttl=)` | 5 s |
| How long a failed read is remembered | `CachedCatalogue(failure_ttl=)` | 1 s |
| Whether the operator's file is read again when it changes | `CachedCatalogue(reread_operator=)` | `False`: read once |
| Postgres | `migrate(dsn)`, `create_pool(dsn, min_size=, max_size=, timeout=)` | pool 1 to 4, 30 s |
| dg's receiver | `AuditSender(url, namespace=, timeout=, max_pending=, max_payload_bytes=)` | 3 s, 1000, 4096 bytes |
| The classifier's generation | `classify(model_version=)`; `decide()` reads the detector's `model_version` | 1 (`ModelDetector`: 2) |
| The most text `decide()` classifies | `decide(max_classifiable_text=)` | 1 MiB (`MAX_CLASSIFIABLE_TEXT`, 1,048,576 characters) |
| The split's vocabulary and catalogue | `split(vocabulary=, catalogue=)` | sentry's shipped ones |

## Tests

Selection is by marker only. A bare `pytest` is the offline lane: it deselects every lane
that needs a service. A command-line `-m` replaces the default.

| Lane | Command | Needs | Without it |
|---|---|---|---|
| offline (with the import guard) | `.venv/bin/pytest` | nothing | — |
| `opa` | `.venv/bin/pytest -m opa` | podman or docker | skips |
| `postgres` | `.venv/bin/pytest -m postgres` | podman or docker | skips |
| `llm` | `.venv/bin/pytest -m llm` | `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | skips |

The container lanes use `DOCKER_HOST` when it is set, then docker's socket, then podman's
(rootless Linux, or the podman machine on macOS). OPA runs the image dg deploys
(`openpolicyagent/opa:1.19.0`); Postgres runs `postgres:16-alpine`. Each starts one container
per session, the first time a test asks for it.

### The 46 policy-text scenarios

`sentry/data/policy_text/scenarios.json` holds the 46 reviewed scenarios of the written-rules
contract ([docs/written-rules.md](docs/written-rules.md), section 5), with 111 probes. It ships
in the wheel as package data; read it with `sentry.data_rules.policy_text.load_scenarios()`, a
fresh copy each call (or `load_fixture()`, which with a path reads another file), or open it
as `importlib.resources.files("sentry.data") / policy_text.SCENARIOS`. They are run four ways:

| Test | Lane | Checks |
|---|---|---|
| `tests/policy_split/test_policy_text_scenarios.py` | `llm` | each scenario's text, split live, matches its expected rules, unclear sentences and routing |
| `tests/data_rules/test_policy_text_scenarios.py` | `opa` | each probe, against the expected rules compiled and in OPA, gets its expected enforcement type and caller's verdict |
| `tests/decide/test_scenarios.py` | `opa` | each probe through `decide()` and a real OPA, from the expected rules |
| `tests/decide/test_scenarios_live.py` | `llm` and `opa` | each probe through `decide()`, from a live split of the scenario's text |

### Live tests

The live environment is not loaded for you. With a gitignored `.env`:

```bash
set -a; . .env; set +a
.venv/bin/pytest -m llm                                              # the split and the rules builder
.venv/bin/pytest -m "llm and opa" tests/decide/test_scenarios_live.py
POLICY_TEXT_RESULTS=/tmp/split-run .venv/bin/pytest -m llm tests/policy_split/test_policy_text_scenarios.py
```

`POLICY_TEXT_RESULTS` writes each scenario's split output there as `<id>.json`, for a report.

`tests/decide/test_model_detector.py` runs `decide()` with the real NER model. It needs the
`classifier` extra and `CLASSIFICATION_MODEL_DIR` naming the weights, and skips otherwise.

### Lint and CI

```bash
uvx ruff@0.14.8 check .
uvx ruff@0.14.8 format --check .
```

CI (`.github/workflows/ci.yaml`) runs lint and the offline lane on Python 3.11 and 3.13 on
every push and pull request. The marked lanes run on demand (Run workflow, with a `-m`
expression, by default `opa or postgres or llm`).

### Writing a test

- An untagged test is offline: it touches no service.
- A test that needs OPA or Postgres is marked `@pytest.mark.opa` or `@pytest.mark.postgres`
  and takes the `opa_url` or `postgres_dsn` fixture (`postgres_database` for a database of
  its own). A fixture fails a test that asks for it without the marker.
- A test that calls a real LLM is marked `@pytest.mark.llm`.
- Patch sentry's own module (`sentry.rules_builder.graph._structured_call`,
  `sentry.classification.verdict`, ...): a patch on a re-export in aiac or dg does not reach
  the code.
- `tests/` is a package: a new test directory needs an `__init__.py`.

## Design decisions

Each was decided in [#1](https://github.com/s-and-p-team/sentry/issues/1) (2026-12-09); the
slice issues it names hold the detail.

| Decision | Why |
|---|---|
| **One public core, platform-free** (#1, #2) | The DAM integration needed about 2,900 lines of aiac and 3,850 of dg but depended on both projects whole. One core is changed and reviewed in one place, and installs with no credentials. |
| **sentry owns the rule schema and the entity table** (#3) | The split and the decision read the same files, so they can never read them differently. A CSV/JSON mismatch and an agent-naming mismatch between aiac and dg were found only at deploy time. dg serves sentry's copies. |
| **The split reads dg's vocabulary in-process** (#5) | The split needs no running dg and no HTTP call. Reading another copy from a path or a URL stays possible. |
| **LLM settings passed in, the environment as the default** (#4) | An integration configures each consumer without global state; aiac keeps working on its `LLM_*` environment unchanged. |
| **The rules builder's baseline stays in core** (#6) | Every integration onboards agents the same way: `generic_policy.md` is prepended to every decision, as in aiac. |
| **A realm-roles protocol, Keycloak beside it** (#7) | The core does not depend on Keycloak; an integration plugs in its own IdP. |
| **The classifier is an optional extra, with CPU-only torch** (#8) | Only the processes that classify install the model. The CPU build makes the image a quarter of dg's 6.67 GB. The weights stay a separate artifact, a release of this repository named by sentry's pin, versioned with the image. |
| **OPA decides, with dg's compiler** (#9) | The rossoctl path and every integration decide identically; the shipped rules decide as they did (their Rego differs from dg's only in how `most_restrictive` joins explanations, which skips an empty one, and ranks an unknown enforcement type, as restrictive). Rules as data in one fixed Rego is a possible follow-up, not part of this. |
| **No environment read at import in the data rules** (#9, #10) | dg's single config module is split into parameters, so a caller with its own settings needs no environment and tests need no patching. |
| **Stores in memory and on Postgres, with sentry's own migrations** (#11) | Every integration keeps rules the same durable way. Two tables need no alembic; `IF NOT EXISTS` lets the same schema sit on dg's database until dg's switch-over. |
| **Store, then publish, all or none** (#11) | A write OPA does not take is not kept, so what is stored and what is enforced never differ. |
| **`decide()` is a direct call with no span pipeline, and fails closed** (#12) | It replaces a span through about seven dg processes and Postgres, and a wait of up to three seconds for a verdict. Fewer parts can fail, and any failure is `undecided`, never `allow`. |
| **Every person is in the flow; an exception for roles is read the stricter way** | The written-rules contract ([docs/written-rules.md](docs/written-rules.md), section 1) says "every person the flow names" holds one of the roles, as DAM's access-control grants treat several people: that is the stricter reading for a restrictive rule. For a permissive rule the stricter reading is "any person", so one contractor cancels "allow unless contractor", and nobody cancels it too. An exception for agents is read the same way: every agent listed for a restrictive rule, any one for a permissive rule (so "allow unless the support agent" does not allow when the support agent is among them), and no agent meets a permissive rule's. Merging the people into one principal holding only the shared roles was stricter still: a tester with an admin did not meet `unless: [tester, admin]`. The audit span still names one principal, with the roles all hold. |
| **The audit span is optional and asynchronous** (#12) | dg's console still sees calls decided outside dg's pipeline, and dg's receiver can never slow or change a decision. |
| **Soft outcomes are refused in the first version** (#12, [docs/written-rules.md](docs/written-rules.md) section 4) | dg decides `mask`, `redact`, `require_approval` and `escalate` as the policy asks, but nothing carries them out yet; the caller refuses them and names what the policy asked for. |
| **Access control versus data rules** (#5) | A sentence decidable without the call's content is a role rule; one whose decision needs the content is a data rule, even when it also names who (its who becomes `unless`). Each rule then goes to the component that can decide it. |
| **No UI, no integration details** (#1) | sentry is a library; consoles and deployments belong to their platforms. |

## Known limits

- **Soft outcomes are not carried out.** `mask`, `redact`, `require_approval` and
  `escalate` are refused like a block, with a note.
- **One request leg.** `decide()` decides a call's arguments before it is made; the
  response is not decided.
- **One principal on the audit span.** dg's span names one `lineage.principal`, so a call
  made for several people is recorded with their usernames joined and only the roles all of
  them hold; the decision itself reads each person.
- **Shipped rules have no sentences.** A block from the shipped catalogue (before an
  organisation write) has empty `sentences`; what to tell the person is the caller's choice.
  So has a block from a policy OPA serves without `rule_explanations` (a rolling upgrade):
  a refusal with no sentence is chosen over one with a stale sentence.
- **`decide(policy=)` is deprecated.** It is not read, and passing it warns; it will be
  removed in a later release.
- **A rule from text uses a subset of dg's format:** at most one data item and one
  destination, one classification level per rule, `processing_agents` only from an agent's
  scope. A sentence that needs more is reported as unclear.
- **No policy cache in `decide()`.** dg caches decisions on the evidence fingerprint;
  `decide()` asks OPA every time, and with OPA down every call is `undecided`.
- **OPA keeps its policy in memory.** After OPA restarts, what is stored must be published
  again: `republish_if_stale` finds a restarted OPA (or one serving another policy) and
  publishes, and `publish_stored` publishes unconditionally. When and how often is the
  caller's.
- **The rules builder's policy source is a whole file or text.** aiac's planned retrieval
  source (Phase 2) is not here.
- **A written pattern's registrable domain is two labels.** sentry holds no public-suffix
  list, so a writer may name `*.co.uk`. Such an entry still gives its hosts only what an
  unknown host gets (external, `UNTRUSTED_EXTERNAL`), and an operator entry wins over it.
- **Written entries stored before this check are held to it when read, not rewritten.**
  Both stores' `written_entries()` (`destinations.read_written`) give a `public`,
  `UNKNOWN` or other row its types with category `external` and trust level
  `UNTRUSTED_EXTERNAL`, and drop a row whose pattern is too broad (`*`), with a warning
  naming its source and pattern. The rows themselves stay in the table until their writer
  rewrites them; no migration changes them.
- **Written rules stored before the write check are skipped when read, not deleted.** A
  rule of a `written_rules` row that `check_write` refuses, or that does not compile on its
  own (an `unless` or a list entry of the wrong type, which the schema refuses), stays in
  the table, unenforced, until its scope is written again; the row's other rules are
  enforced. An organisation row with no rule left counts as absent: the shipped catalogue
  applies. Each rule is compiled alone when read, so a bad one never refuses another
  scope's write. The skip is logged at error once per distinct row and catalogue envelope; a
  row refused whole is checked, and logged, on every read.
- **A failed COMMIT's or publish's re-publish is best effort.** It takes the advisory lock again, reads
  what is stored then (a writer that committed in between included) and publishes that;
  if OPA cannot be reached, OPA may serve a policy that is not the stored one until
  `republish_if_stale` or `publish_stored` runs.
- **The classifier's tokenizer** is fetched from the Hugging Face Hub unless it is baked
  into a cache and the offline switches are set.

## Who uses it

| Consumer | Uses | Plan |
|---|---|---|
| **aiac** (rossoctl/aiac), on the rossoctl platform | the split, the rules builder and its diagnostics, the digester, the LLM client, the models, the realm roles. Its Kagenti controller, NATS consumer, IdP configuration service and policy writers stay in aiac. | [#14](https://github.com/s-and-p-team/sentry/issues/14) |
| **dg** (rossoctl/lab-data-governance), on the rossoctl platform | classification, the schema and entity table, the compiler and checker, the destination catalogue, OPA's input and client, the stores (on dg's own pool). Its OTLP pipeline, processors, Postgres migrations, verdict service and console stay in dg, and its `RISK_*` settings are passed to sentry as parameters. | [#13](https://github.com/s-and-p-team/sentry/issues/13) |
| **The DAM extension** (an optional extension inside DAM) | the split, the rules builder, `decide()`, the stores on Postgres, the classifier. Its data check's image gets the weights at build time with `python -m sentry.classification.fetch`, from the release sentry's pin names (or `--from` a local directory), so the model moves with its sentry pin. Its configuration and deployment live in DAM. | [#15](https://github.com/s-and-p-team/sentry/issues/15) |

aiac and dg keep re-export modules at their old import paths while they move.

## Contributing

- Work on a branch; a slice lands as a merge commit named after its issue (`Merge #12:
  decide(), ...`).
- Commit messages follow the repo's form: `feat(<module>): ...`, `test(<module>): ...`,
  `build(<area>): ...`, with `Closes #<n>` in the body where a commit closes an issue.
- Sign off every commit (`git commit -s`, the `Signed-off-by:` trailer).
- When an AI assistant wrote part of a commit, add its `Co-Authored-By:` trailer, as the
  history does (`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`).
- Keep the code 3.11-compatible, run the offline lane and ruff before pushing, and run the
  marked lanes your change touches.
- Keep it platform-free: the import guard fails a module that imports aiac, dg or a
  platform package. A new optional module goes in the guard's `OPTIONAL_MODULES`.
- No secrets in code, tests or fixtures; live tests read `LLM_*` from your environment.

The project's license is Apache-2.0 (`pyproject.toml`).
