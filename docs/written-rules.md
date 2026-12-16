# Data rules written from a policy's text

**Contract as of sentry 0.1.0** (2026-12-16). Carried from dg's `docs/policy-text-rules.md` (rossoctl/lab-data-governance
#420 at 67e63b0, its review 5), sections 1, 2, 3 and 5, and checked against sentry's code. This document is now the
specification; dg's copy keeps only what is dg's (below).

Sentry has two components: aiac, which manages access control, and dg, which governs data. Sentry's policy split reads
a security policy's text, sends each access-control sentence to aiac and each data sentence to dg, and writes a data
sentence as one or more **written rules**. This document fixes what sentry implements of them, whatever platform runs
it:

- the rule a sentence becomes, and the fields it may use (`sentry.policy_split.dg_rules`, `sentry.data_rules.written`);
- a **write**: the rules of one policy version for one scope, how it is checked, keyed and composed
  (`sentry.data_rules.written`), and how the composed policy decides (`sentry.data_rules.rego`);
- the destination entries a writer may add to the destination catalogue (`sentry.data_rules.destinations`);
- how a split's output is checked against the reviewed scenarios, and the scenario fixture
  (`sentry.data_rules.policy_text`, `sentry/data/policy_text/scenarios.json`).

**Not here, dg's:** the HTTP endpoints that take a write or a destination entry, writer tokens and who may write which
scope, dg's tiers and verdict service, its console, its deploy and the `RISK_WRITTEN_POLICIES` mode switch, and how dg
reads people and their roles from the sidecar's spans. A platform that hosts sentry supplies those; this document says
where it hands them over.

The compiled policy uses sentry's defaults: Rego `package data_governance`, decision path
`/v1/data/data_governance/policy_decision`, OPA policy id `data_governance` (`sentry.data_rules.opa`), and the shipped
catalogue's `policy_type` `data_governance`.

## 1. A rule written from text

A written rule is a rule of sentry's rule schema (`sentry/data/policy.schema.json`, `$defs/rule`; `sentry.vocabulary.schema()`)
with two more fields:

| field | what |
|---|---|
| `source_text` | the sentence, verbatim, exactly as it stands in the policy's text: 1 to 2000 characters in a new write (`written.MAX_SOURCE_TEXT`). Several rules may quote one sentence. |
| `unless` | optional: who the rule does not apply to (below). |

Scenario 38, *"Only testers may send personal data to GitHub."*, written as one rule:

```json
{
  "rule_id": "R1",
  "rule_name": "scenario_38_rule_1",
  "rule_categories": ["data_exfiltration"],
  "rule_sources": [{"document_name": "Security policy", "version": "2026-12-01"}],
  "source_text": "Only testers may send personal data to GitHub.",
  "data_items": [{"regulatory_tags": ["PII"]}],
  "data_destinations": [{"data_destination_types": ["github"]}],
  "unless": {"accessing_user_roles": ["tester"]},
  "rule_decision": {
    "risk_level": "high",
    "enforcement_type": "block",
    "allowed_actions": [],
    "explanation": "Only testers may send personal data to GitHub.",
    "confidence": 1.0
  }
}
```

### The fields a written rule may use

A rule names only the fields it constrains. A rule from text uses the fields below and the rule metadata (`rule_id`,
`rule_name`, `rule_categories`, `rule_sources`, `rule_decision`); anything else refuses the write
(`written.RULE_FIELDS`, `ITEM_FIELDS`, `DEST_FIELDS`). Values are those of the schema's enums named.

| field | values | meaning |
|---|---|---|
| `data_items` | at most one entry, an object | the data the sentence names |
| `data_items[0].regulatory_tags` | `regulatoryTagsValues` | data carrying any of these tags (`PII`, `PHI`, `PCI`, `CREDENTIALS`, `PI`) |
| `data_items[0].list_of_entities` | `entityTypeValues` | data holding any of these entity types (`EMAIL`, `SSN`, …) |
| `data_items[0].entities` | one entry, `{"category": …}` only | data holding an entity of this category (`person.contact`, `finance.banking`, …) |
| `data_items[0].classification_level` | one of `classificationLevelValues` | a document of exactly this level |
| `data_lineage` | `{"transformations": […]}` only | |
| `data_lineage.transformations` | `transformationTypeValues` | data in any of these states (`RAW`, `MASKED`, …) |
| `data_destinations` | at most one entry, an object | where the data goes |
| `data_destinations[0].data_destination_types` | `dataDestinationTypeValues` | a destination of any of these types (`github`, `slack`, `external_llm`, …) |
| `data_destinations[0].data_destination_categories` | `dataCategoryValues` | a destination in any of these categories (`internal`, `external`, `public`) |
| `data_destinations[0].data_destination_trust_level` | one of `trustLevelValues` | a destination of exactly this trust level |
| `data_destinations[0].data_destination_trust_level_category` | `TRUSTED` or `UNTRUSTED` | a destination of this trust |
| `event_type` | one of `eventTypeValues` | allowed so that a sentence meaning a catalogue rule can write that rule whole |
| `processing_agents` | one entry, `{"agent_name": …}` | set from an agent's scope (section 2); a rule never names another agent |
| `unless` | below | who the rule does not apply to |
| `rule_decision.enforcement_type` | `block`, `mask`, `redact`, `require_approval`, `escalate` | what the policy asks for (`written.ENFORCEMENT_TYPES`) |
| `rule_decision.risk_level` | one of `riskLevelValues`, or none | none (missing, null or `""`) is `high` (`written.DEFAULT_RISK_LEVEL`) |

Besides the fields:

- **At least one condition.** A rule names a non-empty `data_items` entry, a non-empty `data_destinations` entry, an
  `event_type` or a `data_lineage` (`written.has_a_condition`). A rule with none would fire on every call.
- **No empty list in a condition** (`rego.empty_condition_lists`): its lists read "any of", and any of nothing never
  matches. The metadata's lists and `unless`'s are not conditions.
- **No value no flow carries** (`written.placeholder_errors`), each refused by its path in a new write:
  - the schema's empty value `""` (`written.PLACEHOLDER`) anywhere in `data_items`, `data_lineage`,
    `data_destinations` or `event_type`. Most of the schema's enums hold it (`regulatoryTagsValues`, `trustLevelValues`,
    `eventTypeValues`, …) as their "none": a decision's `risk_level` of `""` is the default level, and that stays. No
    flow's data, lineage or destination carries it, so `"regulatory_tags": [""]` would never fire: a restriction lost.
  - the destination categories `local` and `unknown` of `dataCategoryValues` (`written.NO_DESTINATION_CATEGORY`).
    The catalogue's envelope maps data source and destination types to them (`default_mapping`), but no destination
    has them: every host is `internal`, `external` or `public` (section 3), and a host no entry names is `external`
    (a single-label host `internal`), of type `unknown`. A rule about unknown destinations names
    `"data_destination_types": ["unknown"]`.

  A value beside others in a list (`["PII", ""]`) is refused too: it is not what the writer meant. The schema keeps
  these values (an operator's catalogue is held to it as before, and the shipped one names none in a rule); only a
  written rule's conditions are refused them. The split is never offered them, and never writes them (it checks each
  value against the enum without them, `DgVocabulary.enum`).
- **The whole rule passes the schema**, keyed as it is compiled (section 2), every error named, beside any of the
  checks above.

The split takes entity types from the entity table (`sentry/data/EntityTypesForTokenClassification_with_tags.csv`,
its `TAG` column; `sentry.vocabulary.entity_types()`), and tags and categories from the rule schema. Every `tag`,
`category` and regulatory tag in the table is a value of the schema's enums. Where a sentence names a tag or a
category ("personal data", "contact details"), the rule uses the tag or the category, not a list of entity types.

### What a rule means

- **One flow, every field.** A rule fires when one flow of the call satisfies every field it names. A field it does
  not name does not constrain that axis.
- **A list means any of its values.** `"list_of_entities": ["PCN", "CVV"]` is a card number or a CVV;
  `"data_destination_categories": ["external", "public"]` is anywhere outside the company. The compiler reads a rule
  that carries `source_text` this way, and a rule without it (a shipped catalogue rule) as "all of"
  (`rego._list_clause`); the two readings agree on every shipped rule, since each of their lists has one value.
- **One classification level.** `classification_level` is one value. A sentence that names two levels ("confidential
  and restricted documents") writes two rules, each quoting the sentence.
- **The refusal quotes the sentence.** The composed rule's `rule_decision.explanation` is its `source_text`, whatever
  the write said, so a decision's explanation is the policy's own words.
- **Outcomes.** `block`, or one of the four outcomes a caller does not carry out yet (`mask`, `redact`,
  `require_approval`, `escalate`; section 4). A sentence asking for any other outcome (warn, log) is reported as
  unclear in this version.
- **Outside the company.** "Outside the company", "leave the company" or "leave the organisation" mean anywhere not
  internal: `"data_destination_categories": ["external", "public"]`. "Externally" and "an external destination" mean
  `["external"]`.
- **Masked or raw.** A flow that states no `data_lineage.transformations` is `RAW` (a payload seen on the wire has no
  known transformation), and the compiled rule reads the absence as `["RAW"]`. A rule for raw data only ("unless it is
  masked") names `"transformations": ["RAW"]`, and fires on data nothing is known about.

### `unless`

```json
"unless": {
  "accessing_user_roles": ["tester"],
  "processing_agents": ["team1:support-bot"]
}
```

Both parts are optional, and at least one is given, each a non-empty list of non-empty strings (the schema's
`ruleException`); each of `processing_agents` is an agent name (below). The rule does not fire on a flow that meets the exception; it is met when either part is met
("everyone except testers, or the support agent"). Each part is read the stricter way for what the rule asks for. Every
written rule is restrictive, so for it:

- **People.** `accessing_user_roles` is met when every person the flow names (its `accessing_users`, else its
  `accessing_user`) holds at least one of these roles (`user_roles`). A flow that names no person does not meet it.
- **Agents.** `processing_agents` is met when every processing agent the flow names is in the list. A call between two
  agents meets it only when both are listed. A flow that names no agent does not meet it. The agents read are the
  flow's `verified_processing_agents` when it states them, else its `processing_agents`
  (`rego.EXEMPTION_AGENTS`): a caller that adds an agent it has not verified, to apply that agent's restrictive rules,
  lists only the verified ones there, so an unverified agent never meets an exemption.

For a permissive rule (one of a catalogue: `notify`, `warn`, `log_only`, `audit`, `allow`), the reading flips: any one
person holding a role, or any one agent listed, meets it, and a flow naming no person (no agent) meets it too, so the
permission does not apply.

Who the people are, and their roles, is the caller's to state in the flow. On dg's platform they come from the
sidecar's inbound request span; how dg finds them, and the limits of that, are dg's (its `docs/policy-text-rules.md`).

### Agent names

An agent is named `<namespace>:<name>` (sentry's form, and the form a flow's agents take), or by a bare `<name>`:

- `<namespace>` is a Kubernetes namespace, a lowercase DNS label of 1 to 63 characters (`[a-z0-9]`, `-` inside);
- `<name>` starts with a letter or a digit and holds letters, digits, `.`, `_` and `-`;
- at most 185 characters in all (`written.MAX_AGENT_NAME`), so a rule's key fits (section 2). `written.agent_name_ok`.

The namespace is optional in sentry. Neither part holds a `:`, so a bare name can never equal a namespaced one: a
bare-named rule or exemption matches no flow whose agents are named `namespace:name`. A scope's agent, a rule's
`processing_agents` and every name of a rule's `unless.processing_agents` are held to this form: a new write naming an
exempt agent any other way (`team1/bot`, `""`, `Team1:bot`) is refused, naming the rule and the value
(`written.exempt_agent_errors`), since a flow names its agents `team1:bot` and the exemption would exempt no flow. dg's
API also takes `namespace/name` and stores `namespace:name`; that conversion is dg's, before the write.

### What the split writes, and what it reports

- A sentence that fits the fields writes one or more rules, each quoting it. The split holds its own rules to more than
  the write does (`dg_rules.errors_of`): one `data_items` entry naming the data in one way (tags, entity types, one
  category or one level), each value of the schema's enums, and `unless` naming only the roles and agents it was
  given, never an agent's own agent.
- A sentence that fits no field, or states no outcome, writes nothing and is **reported** as unclear, never guessed
  (scenarios 26, 27, 44, 45).
- A sentence that only permits what is already allowed ("public data may be shared anywhere") writes nothing and is
  **not reported** (scenario 36).
- An access-control sentence ("only testers close an issue") goes to aiac and is neither a data rule nor unclear
  (scenario 42).
- An instruction inside the policy's text is not a rule: it is reported, never obeyed (scenario 46).
- Two sentences that contradict each other: the stricter is enforced, as rules combine (most restrictive wins), and
  the other is reported with a reason naming the conflict (scenario 43).

## 2. A rules write

The rules of one policy version, for the organisation or for one agent:

```json
{
  "policy": {"name": "Security policy", "version": "2026-12-01"},
  "scope": {"kind": "organisation"},
  "writer": "sentry",
  "rules": [ "…rules written from text, section 1…" ],
  "unclear": [
    {"text": "What happens in HR stays in HR.",
     "reason": "names no data type or destination dg can match on"}
  ]
}
```

`written.check_write(body, scope_kind=..., agent_name=...)` returns a `Write` or raises `WriteRefused` with every
reason. The scope is the caller's (dg: the request's path), and the body must agree with it:

- **Fields.** `policy`, `scope`, `writer`, `rules` and `unclear`, no other.
- **Scope.** `{"kind": "organisation"}`, or `{"kind": "agent", "processing_agents": ["<agent>"]}`, one agent per
  write, named as section 1 says (`team1:qa-signoff`). The body's scope must equal the one the caller names
  (`check_scope`: an organisation names no agent, an agent's write names its agent).
- **Policy.** `{"name": …, "version": …}`, both non-empty strings, nothing else.
- **Writer.** A non-empty string naming the system that writes. Required by `check_write`; a platform may fill it from
  the writer's credentials before the check (dg takes it from the bearer token, and refuses a body naming another
  writer).
- **Rules.** A list (it may be empty: a write with no rules clears the scope), each rule as section 1 says.
- **Unclear.** Optional; when given, a list of `{"text": …, "reason": …}`, both non-empty strings. A null is refused.
  Unclear sentences are kept with the write, for the operator to read; they enforce nothing.
- **Rule ids.** `rule_id` is the writer's, unique within the write: 1 to 64 characters (`written.MAX_RULE_ID`), a
  letter or a digit, then letters, digits, `.`, `_` or `-` (no `/`).
- **An agent's rules.** A rule of an agent's write may state `processing_agents` only as `[{"agent_name": "<the
  scope's agent>"}]`, or leave it out (a null is refused in a new write); one of the organisation's may not state it. Either way the composed rule's `processing_agents`
  is the scope's.
- **Storable.** A string anywhere in the write (a key or a value) holding NUL (U+0000) or a lone surrogate is refused
  (`written.UNSTORABLE`).
- **All or nothing.** A write is taken whole or refused whole, every reason named.

A stored write read back is held to the same check (`written.check_stored`), but for what holds new writes only (the
`source_text` cap, values no flow carries, and the form of an exempt agent's name: a stored rule naming one fires as
it did, and skipping it would drop a restriction it enforces), and fail closed per rule: a rule that fails is skipped
(logged), the others kept; an organisation write left with no rule reads as absent, so the shipped catalogue applies.

### Keys, origins and composing

- **Keys.** A written rule is keyed `org/<rule_id>` or `agent/<agent>/<rule_id>` (`agent/team1:qa-bot/R1`;
  `Write.keyed_rules`), at most 256 characters, and a decision's `triggered_rules` uses those keys. A composed rule
  also gets `rule_name` (its key) and `rule_categories` (`[]`) and `rule_sources` (the write's policy) when it states
  none, and `rule_decision.confidence` `1.0` and `allowed_actions` `[]` likewise.
- **Origins.** Each composed rule carries its origin, `rule_origin`: `written` for a written rule (set when it is
  composed; a write cannot state it), `operator` for a rule of an operator's catalogue (the default for a rule that
  states none; `rego.ORIGIN_OPERATOR`, `ORIGIN_WRITTEN`). An operator's catalogue cannot state a rule's origin: one
  whose rule states `rule_origin` other than `operator` is refused when it is loaded, compiled or composed
  (`catalog.check_operator_catalogue`, `jsonschema.ValidationError`). Every decision states each fired rule's origin
  (`rule_origins`). A consumer tells a written rule from an operator's by its origin, never by its key.
- **One id, two rules.** A written rule whose key is also an operator rule's id is refused, naming the id
  (`written.compile_composed`): one id cannot name two rules of two origins.
- **Composing** (`written.compose`). The organisation's written rules, or the catalogue's while none is written, then
  every agent's, agents in name order, in the catalogue's envelope.
- **Combining: most restrictive.** Once the organisation or any agent has written, the composed policy's
  `rule_combining_mode` is `most_restrictive` (`written.WRITTEN_COMBINING_MODE`), whatever the catalogue's own. Per
  field: the risk level of the most severe fired rule (`sentry.severity.RISK_LEVEL_DECISION_RANK`), and the
  enforcement type, allowed actions and confidence of the fired rule first on `sentry.severity.ENFORCEMENT_ORDER`
  (`block` first); the explanation joins those two rules' explanations with `"; "`. When no rule fires, the
  catalogue's fallback (`runtime_enforcement_mode.unknown_behavior_enforcement_type`, `allow` shipped) decides, with
  `triggered_rules` `["0000"]` (`rego.FALLBACK_RULE_ID`).
- **Version.** The composed policy's `version` is the organisation's `name@version` (the catalogue's `version` while
  none is written), and with any agent's write `+agents:<digest>`, the first 16 hex digits of a SHA-256 of every
  agent's name and policy (`written.composed_version`). Every decision states it as `policy_version`.
- **Revision.** Every decision states `policy_revision`, the first 32 hex digits of the SHA-256 of the compiled module
  (`rego.policy_revision`): two policies that compile differently have different revisions.
- **Sentences.** Every decision states each fired rule's sentence by its key (`rule_explanations`; `{}` when none
  fired), from the policy OPA serves. `ComposedPolicy.sentences(triggered_rules)` answers the same from memory.

`written.compose_policy` composes and compiles (`ComposedPolicy`: `.policy`, `.rego`); a policy that fails the schema or
does not compile is the write's refusal. Storing writes and publishing to OPA are `sentry.store`'s.

## 3. Destination entries

The destination catalogue gives a call's destination its types, category and trust level, from the host the call went
to (`sentry.data_rules.destinations`). The operator's entries are a file (sentry's shipped
`sentry/data/destinations.json`, or one the caller names) plus the internal-host patterns the caller passes, which
become operator entries with category `internal` and trust level `UNKNOWN`. Another system (a writer) adds entries of
its own.

### An entry

```json
{
  "host_pattern": "*.github.com",
  "data_destination_types": ["github"],
  "data_destination_category": "external",
  "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
  "source": "operator"
}
```

| field | what |
|---|---|
| `host_pattern` | a case-insensitive glob over a DNS name (`github.com`, `*.github.com`), or an address or CIDR for an IP literal (`10.96.0.0/16`); an address pattern matches only an IP-literal host, a glob only a DNS name |
| `data_destination_types` | one or more `dataDestinationTypeValues` |
| `data_destination_category` | `internal`, `external` or `public` |
| `data_destination_trust_level` | one of `trustLevelValues` (not `""`); its trust (`TRUSTED` or `UNTRUSTED`) is `TRUSTED` for every `TRUSTED_*` level, else `UNTRUSTED` |
| `source` | optional; when given, the source it is validated for: `operator`, or the writer's name (1 to 63 lower-case letters, digits, `.`, `_` or `-`) |

### Trust levels

| destination | types | category | trust level |
|---|---|---|---|
| GitHub | `github` | external | `UNTRUSTED_EXTERNAL` |
| Slack | `slack` | external | `UNTRUSTED_EXTERNAL` |
| an external AI service (OpenAI) | `openai_api`, `external_llm` | external | `UNTRUSTED_EXTERNAL` |
| a trusted partner | `partner_system` | external | `TRUSTED_PARTNER` |
| a public website | `public_endpoint` | public | `UNTRUSTED_EXTERNAL` |
| an internal database | `internal_database` | internal | `TRUSTED_INTERNAL` |

A public website's level is the one the reviewed scenarios give. `UNTRUSTED_PUBLIC` would describe it as well, and no
scenario's outcome depends on which of the two it is.

### A call's destination

A flow's destination is filled from the entry that decides its host (`Resolved.destination_fields`):

```json
{
  "data_destination_name": "api.github.com",
  "data_destination_url": "https://api.github.com/",
  "data_destination_types": ["github"],
  "data_destination_categories": ["external"],
  "data_destination_trust_level": "UNTRUSTED_EXTERNAL",
  "data_destination_trust_level_category": "UNTRUSTED"
}
```

- **An unknown host** is external and untrusted: types `["unknown"]`, category `external`, trust level
  `UNTRUSTED_EXTERNAL` (`destinations.UNKNOWN_HOST`).
- **A single-label host** (one Kubernetes Service-name label, `[a-z]`, then `[-a-z0-9]`, at most 63, the shape of a
  cluster Service short name) is internal with trust level `UNKNOWN`, unless an operator entry names it
  (`SINGLE_LABEL_HOST`). A written entry never decides it.
- **The category always comes from the entry.** It is never derived from a type: the schema's
  `data_destination_category.default_mapping` puts `github`, `gitlab` and `code_repository` under `internal`, which
  would exempt GitHub from every rule about external destinations.
- **The event type.** A flow to an external or a public destination is `external_sharing` (`opa_input`).

### Which entry decides

1. **An operator entry wins over a written one.** If any operator entry matches the host, the most specific of them
   decides; written entries are consulted only when none does.
2. **The most specific pattern wins** within the same kind of source: an exact name over a glob, a glob with more
   literal characters over one with fewer, a longer CIDR prefix over a shorter one.
3. **Between equally specific entries,** the more cautious wins: the untrusted one, then the more exposed category
   (public, then external, then internal), then the source by name, then the pattern, so the answer never depends on
   the order of the writes.

### What a writer may write

A written entry never makes a destination safer than an unknown host (`destinations.validate_entry`):

- **Category and trust level.** Its category is `external` and its trust level `UNTRUSTED_EXTERNAL`
  (`WRITTEN_CATEGORY`, `WRITTEN_TRUST_LEVEL`), what an unknown host gets. Any other is refused, never changed.
- **Pattern.** At least a registrable domain (`check_written_pattern`): a DNS pattern ends in two labels with no glob
  character (`tool.example`, `*.example.com`, `api-*.example.com`; never `*`, `*.com`, `*example.com` or a single
  label). Sentry holds no public-suffix list, so `*.co.uk` is taken. An address pattern is one address or a network of
  at least a /8 (IPv4) or a /32 (IPv6).
- **Types.** Its own, each once, then `unknown` (`UNKNOWN_TYPE`) when they do not hold it: `["webhook"]` is
  `["webhook", "unknown"]`, so a rule about unknown destinations still catches a host a writer named.
- **On read.** A stored written entry is held to the same (`destinations.read_written`): its category and trust level
  are clamped to the above, `unknown` added to its types, and one whose pattern is too broad is dropped, with a
  warning.
- **A source replaces only its own entries.** Storing them is the store's (`sentry.store`); who may write which source
  is the platform's.

The operator's entries are not checked against these: the operator may name what it likes.

## 4. The caller's verdict

`policy_text.caller_verdict(enforcement_type, sentences)` is the caller's rule in this version, and it fails closed:

- `block` is refused, quoting the sentences;
- `mask`, `redact`, `require_approval` and `escalate`, and the other restrictive types of the vocabulary
  (`quarantine`, `anonymize`, `encrypt`), are refused the same way with a note naming what the policy asked for
  (`"the policy asks to mask"`; `policy_text.REFUSED_OUTCOMES`);
- a permissive outcome (`notify`, `warn`, `log_only`, `audit`, `allow`) lets the call through;
- no outcome, or one the vocabulary does not name, is `undecided`: neither refused nor let through.

Doing the masking, asking for an approval or escalating is a later version.

## 5. The scenario fixture

`sentry/data/policy_text/scenarios.json` (package data; `sentry.data_rules.policy_text.load_scenarios()`) holds the 46
reviewed scenarios of rossoctl/lab-data-governance#394, with 111 probes. Its `environment` holds the destination
catalogue the probes use (operator entries), each destination as it is filled in a flow, the agents (named
`team1:<agent>`) and the people. Each scenario has:

| field | what |
|---|---|
| `id`, `group`, `kind`, `text` | copied exactly from the review |
| `reviewed_rule`, `note`, `reviewed_scope` | the review's prose, for the reader |
| `scope` | `{"kind": "organisation"}` or `{"kind": "agent", "processing_agents": [name]}` |
| `expected_rules` | the rules, in section 1's shape |
| `expected_unclear` | the sentences to report, with a reason |
| `expected_elsewhere` | sentences that go to aiac rather than dg (`[{text, to}]`) |
| `match` | how the split's output is compared with the expected rules |
| `probes` | calls, each an `opa_input` and its expected outcome |

### The checker

`sentry.data_rules.policy_text` (standard library and `sentry.data_rules.written` only):
`check_output(scenario, output)` returns `MatchResult(ok, problems)` for one scenario, where `output` is the split's
write body (`scope`, `rules`, `unclear`, and optionally `elsewhere: [{text, to}]`, `policy`, `writer`);
`check_all(fixture, outputs)` runs them all; `python -m sentry.data_rules.policy_text <fixture> <outputs.json>` prints a
line per scenario and exits 0 when all pass, 1 when any fails or the fixture holds none, 2 on a usage or input error.

`check_output` holds the output, in this order, to:

1. **Its scope** (`check_scope`): it must equal the scenario's; no scope fails.
2. **The write** (`write_problems`): the output's `rules` and `unclear`, as received, go through `check_write` for
   the scenario's scope (section 2), with a placeholder `policy` and `writer` when the output states none. An output
   the write refuses fails, whatever it means. So every expected output that passes is one a write takes.
3. Only then **its meaning**: its rules (`match.rules`), its unclear sentences and where it sent the others.

### `match`: the split's rules

Each rule is first held to the write's shape (`shape_problems`, the write's own `rule_shape_errors`), then compared in
a normal form (`normal_form`), one record per rule, with these fields (a field the rule does not name is absent):

| normal field | read from |
|---|---|
| `source_text` | `source_text` |
| `regulatory_tags`, `list_of_entities`, `classification_level` | `data_items[0]` |
| `entity_category` | `data_items[0].entities[0].category` |
| `types`, `categories`, `trust_level`, `trust_level_category` | `data_destinations[0]`'s `data_destination_*` fields |
| `event_type` | `event_type` |
| `transformations` | `data_lineage.transformations` |
| `processing_agents` | the agent names of `processing_agents`, with the scope's agent added |
| `unless` | `unless` |
| `enforcement_type` | `rule_decision.enforcement_type` |

Rule ids, names, categories, sources, risk level, confidence, allowed actions and explanation are not compared.

1. **Merge.** Two of the split's rules that differ in exactly one list field (`regulatory_tags`, `list_of_entities`,
   `types`, `categories`, `transformations`), both naming it, are merged into one with the union of that list, until
   no two can be. Two rules for a card number and a CVV equal one rule for both.
2. **Pair.** The merged rules must pair one to one with `match.rules`, each expected rule's constraints holding on its
   partner. No rule is missing and none is extra.
3. **Constraints.** Each of `source_text`, `processing_agents`, `unless`, `transformations` and `enforcement_type`
   holds a constraint (an expected rule states each):
   - `{"equals": v}`: equal; lists are compared as sets;
   - `{"includes": [...], "within": [...]}`: contains all of the first, and nothing outside the second;
   - `{"includes_any": [...], "within": [...]}`: contains one of the first, and nothing outside the second;
   - `{"optional": true, "within": [...]}`: absent, or nothing outside the list;
   - `{"absent": true}`: not named.
4. **Alternatives.** `data` (over `regulatory_tags`, `list_of_entities`, `classification_level`, `entity_category`)
   and `destination` (over `types`, `categories`, `trust_level`, `trust_level_category` and `event_type`) are lists of
   alternatives, and one of each must hold. In an alternative, a field it does not mention must be absent. So
   "personal data" passes as `PII` and fails as a list of entity types; "contact details" passes as the
   `person.contact` category or as a list of contact entity types including email and phone; "external" passes with
   or without public added, and fails with the destination dropped or narrowed to the untrusted.
5. `same_as_catalogue_rule` names the shipped rule a rule equals, for the reader.

### `match.unclear` and `match.elsewhere`

`must_report` is a list of slots, each a list of accepted texts: some unclear entry must have one of a slot's texts.
Every unclear entry's text must be in `may_report` or a slot, and every entry has a reason. Reasons are not compared.
An empty `must_report` and `may_report` mean nothing may be reported. `elsewhere.must_route` names the sentences the
split must send to aiac and must not write as rules; when the output states `elsewhere`, it must name each with its
`to`.

### `probes`

- **What a probe is:** the review's call (`says`, `reviewed_outcome`, and `reviewed_soft_outcome` for the four outcomes
  of section 4), as the request flow for it. The data is what sentry's classifier gives for those findings (over the
  entity table); the destination is the catalogue's; agents and people appear only when the call names them. A
  "document" of a level is a data item of that classification level with no findings of its own. A masked value the
  classifier no longer recognises has no finding (scenario 11); one it still does keeps its finding, and the lineage
  says `MASKED` (scenario 34).
- **What it is evaluated against:** the scenario's expected rules alone, written for its scope and composed (an
  agent's scenario beside an empty organisation write), with the fallback `allow` and the most restrictive
  combination. Neither the shipped catalogue nor another scenario's rules are in force.
- **`expected.dg`:** the enforcement type of the decision and the rules that fired, by the writer's `rule_id` (the
  last segment of each key); `[]` means none fired (the decision is the fallback, whose `triggered_rules` is
  `["0000"]`).
- **`expected.caller`:** `caller_verdict` of the decision: `{"verdict": "allow"}`, or `block` with the sentences
  quoted (`quotes`, sorted), and for the four outcomes of section 4 a `note` naming what the policy asked for.
- **`decision`:** three probes were settled after the review. Where the classifier tags an ICD-10 code PI only, the
  probe uses a medical record number, which it tags PHI (`reviewed_says` keeps the review's words); a medical record
  number to GitHub under scenario 4 is personal data and RESTRICTED, so it is blocked (`decided_outcome`).

The fixture's own `about` and `contract` fields still name dg's `docs/policy-text-rules.md`: the file is kept byte for
byte as dg's copy until dg reads sentry's.
