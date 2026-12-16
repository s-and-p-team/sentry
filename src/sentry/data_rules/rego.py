"""JSON policy -> Rego compiler (dg issue #173), moved from dg's
``data_governance.risk.rules.rego``.

Compiles a policy JSON document (``schema/policy.schema.json``-conformant —
the shape ``rules_source.json`` and every fixture under
``tests/data_rules/fixtures/`` already have) into a Rego module OPA can
evaluate at ``POST /v1/data/data_governance/policy_decision``
(dg's ``OPA_DECISION_PATH``), the endpoint
dg's OPA client calls.

Each rule becomes a ``triggered_rules contains "<rule_id>" if { ... }``
block whose body is the rule's structural predicate — a rule is a *sparse*
instance of the same shape as one flow of the OPA runtime input
(``schema/opa_input.schema.json``, sharing ``$defs`` with
``policy.schema.json``). The input holds one flow per leg of the exchange
(#271), so "does this rule match this input" is "does some one flow's
concrete values satisfy the rule's sparse subset of fields," field by
field. A rule field that is absent contributes no clause — it does
not mean "match anything," it means "this rule does not constrain that
axis."

``policy_decision`` is then built from whichever rules fired, per the
policy's own top-level ``rule_combining_mode`` (a required field on
``schema/policy.schema.json`` — the combining mode is a property of the
authored policy, not a deployment-level config parameter), falling back to
``runtime_enforcement_mode.unknown_behavior_enforcement_type`` when nothing
fires. The shape of the returned ``policy_decision`` value is
``schema/opa_output.schema.json`` — the fallback and combined decisions both
emit exactly that key set (no ``rule_id``/``rule_name``), with
``rule_explanations``: each fired rule written from text, by id, to its
sentence (its ``source_text``; ``{}`` when none fired, as in the fallback),
so a caller maps fired rules to sentences from the policy OPA serves, and
``policy_version``: the policy's ``version`` (a composed policy's is
:func:`sentry.data_rules.written.composed_version`). The combining
semantics mirror :func:`sentry.data_rules.combining.combine` — that
module is the Python oracle this Rego is tested against, not a second
implementation callers should pick between.

Under ``most_restrictive``, the combined decision is built **per field**
rather than by picking one winning rule: ``risk_level`` comes from whichever
firing rule ranks most severe on :data:`sentry.severity.RISK_LEVEL_DECISION_RANK` (an
unknown level, the literal ``unknown`` included, as severe as ``critical``); ``enforcement_type``,
``allowed_actions``, and ``confidence`` all come together from whichever
firing rule ranks most severe on :data:`ENFORCEMENT_ORDER` (so those three
stay one rule's consistent judgment); ``explanation`` concatenates the two
winners' explanations with ``"; "``, deduplicated to one when the same rule
wins both axes, a winner with no explanation (missing, null or empty) adding
nothing, as in the Python oracle. A rule that fires but wins neither axis
contributes nothing beyond its id in ``triggered_rules``.

Every string emitted into the generated Rego source goes through
``json.dumps`` (which doubles as a safe Rego string literal — both languages
use the same double-quoted, backslash-escaped syntax), so a quote or
backslash in a policy value cannot break out into injected Rego.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
from typing import Any

import jsonschema

from sentry import vocabulary
from sentry.severity import (
    ENFORCEMENT_ORDER,
    PERMISSIVE_ENFORCEMENT,
    RISK_LEVEL_DECISION_RANK,
    UNKNOWN_ENFORCEMENT_RANK,
    UNKNOWN_RISK_LEVEL_RANK,
    stated_risk_level,
)

__all__ = [
    "EXEMPTION_AGENTS",
    "FALLBACK_RULE_ID",
    "ORIGIN_OPERATOR",
    "ORIGIN_WRITTEN",
    "RULE_ORIGINS",
    "policy_revision",
    "compile_policy",
    "rule_schema_errors",
    "schema_errors",
    "validate_rule",
]

# The rule id the compiled bundle's ``default policy_decision`` reports in
# ``triggered_rules`` to say "no catalog rule fired". A sentinel, not a rule:
# consumers that count fired rules (the engine's stored records) must not
# count it.
FALLBACK_RULE_ID = "0000"

#: Where a rule came from (its ``rule_origin``, which every decision states for each fired
#: rule in ``rule_origins``): an operator's catalogue (the shipped one, a file; the default,
#: for a rule that states none) or a policy's text (a written rule, keyed ``org/<id>`` or
#: ``agent/<agent>/<id>`` by :meth:`sentry.data_rules.written.Write.keyed_rules`, which sets
#: it). A consumer tells a written rule from an operator's by this, never by its id.
ORIGIN_OPERATOR = "operator"
ORIGIN_WRITTEN = "written"
RULE_ORIGINS = (ORIGIN_OPERATOR, ORIGIN_WRITTEN)

# Every decision's ``policy_revision`` is emitted as this placeholder, then replaced by the
# digest of the module that holds it (compile_policy): emitted only as the value of the
# ``"policy_revision"`` key, which no string literal of the policy's can hold unescaped.
_REVISION_PLACEHOLDER = "@@policy_revision@@"

_PACKAGE = "data_governance"

# The rule schema is sentry's package data (:func:`sentry.vocabulary.schema`).
# Self-contained (no cross-file ``$ref`` into ``opa_input.schema.json``), so a
# plain validator of it is enough; no ``referencing.Registry``.


@functools.cache
def _shipped_validator() -> jsonschema.protocols.Validator:
    """The validator of the shipped rule schema, built once: the schema read (a deep copy)
    and checked against its meta-schema once per process, not on every compile."""
    schema = vocabulary.schema()
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def schema_errors(policy: Any) -> list[jsonschema.ValidationError]:
    """Every way *policy* fails the shipped schema, with the cached validator: one error per
    failing keyword (so per invalid field of every rule), each the ``best_match`` of its own
    sub-errors (an ``anyOf`` or ``oneOf`` named by the branch that came closest), in the
    validator's order. Empty when it passes. :func:`_validate` raises the best of them."""
    return [jsonschema.exceptions.best_match([error]) for error in _shipped_validator().iter_errors(policy)]


def _validate(policy: dict[str, Any]) -> None:
    """``jsonschema.validate(policy, schema)`` against the shipped schema, with the cached
    validator: the same check, and the same error raised (``best_match`` of every error)."""
    error = jsonschema.exceptions.best_match(_shipped_validator().iter_errors(policy))
    if error is not None:
        raise error


@functools.cache
def _shipped_rule_validator() -> jsonschema.protocols.Validator:
    """The validator of ``$defs/rule`` of the shipped rule schema, built once: what the
    whole policy's validation holds each of its ``rules`` to (``items: {$ref: #/$defs/rule}``)."""
    schema = vocabulary.schema()
    rule = {**({"$schema": schema["$schema"]} if "$schema" in schema else {}), "$defs": schema["$defs"]}
    rule["$ref"] = "#/$defs/rule"
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(rule)
    return cls(rule)


def rule_schema_errors(rule: Any) -> list[jsonschema.ValidationError]:
    """Every way *rule* fails ``$defs/rule`` of the shipped schema, as :func:`schema_errors`
    names a policy's: one per failing keyword, each its own ``best_match``."""
    return [jsonschema.exceptions.best_match([error]) for error in _shipped_rule_validator().iter_errors(rule)]


def validate_rule(rule: Any) -> None:
    """*rule* against ``$defs/rule`` of the shipped schema, with the cached validator:
    ``jsonschema.ValidationError`` (``best_match`` of every error) when it does not pass,
    as :func:`compile_policy` raises for a policy whose rule does not."""
    error = jsonschema.exceptions.best_match(_shipped_rule_validator().iter_errors(rule))
    if error is not None:
        raise error


_VALID_MODES = ("first_fires", "most_restrictive")

# Compile only predicates the current engine can supply. The schema also
# describes future input capabilities; schema-valid fields alone do not make
# an authored guard usable by build_opa_input().
_SCALAR_RULE_FIELDS = ("event_type",)

_RULE_METADATA_FIELDS = (
    "rule_id",
    "rule_name",
    "rule_categories",
    "rule_sources",
    "rule_decision",
    "source_text",
    "rule_origin",
)

# What dg's flow says of a payload's state when it knows nothing more
# (docs/written-rules.md section 1): raw, so a rule for raw data fires on it.
_DEFAULT_TRANSFORMATIONS = ["RAW"]


def _lit(value: Any) -> str:
    """A value rendered as a Rego literal via ``json.dumps`` — safe for
    strings, numbers, bools, and lists/dicts of the same."""
    return json.dumps(value)


def _sanitised(rule_id: str) -> str:
    """*rule_id* with every character but an ASCII letter or digit as ``_``: what Rego
    takes in a variable name (it refuses ``é``, which ``str.isalnum`` keeps)."""
    return "".join(c if c.isascii() and c.isalnum() else "_" for c in rule_id)


def _rule_var(rule_id: str, suffix: str, index: int) -> str:
    """A Rego-safe local variable name from a rule's id (:func:`_sanitised`: ASCII letters
    and digits only), a fixed per-field-type suffix, and *index* — a rule's
    position within that field's list on this rule (e.g. the second ``data_items[]``
    entry).

    The name needs no uniqueness across the policy: a ``some`` variable is local to its
    rule body, so two rules whose ids sanitise alike (``DG-é01`` and ``DG-ü01``, both
    ``DG__01``) may bind the same name, each in its own body, and each fires on its own
    (checked with ``opa check`` and a real OPA). What is policy-wide, a rule's exception
    function, is named by the rule's index (:func:`_unless_name`).

    Rego requires every use of the same ``some``-bound variable within one
    rule body to resolve to the same value, so two entries of the same field
    type on one rule must get distinct variable names: without *index*, a
    rule with two ``data_items[]`` entries would emit ``some _R_1_item in
    flow.data_items`` twice under the identical name, which Rego reads as
    "one single item satisfies both entries simultaneously" rather than the
    intended "some item satisfies entry 1 and some (possibly different) item
    satisfies entry 2."
    """
    return f"_{_sanitised(rule_id)}_{suffix}_{index}"


def _scalar_clause(field: str, value: Any) -> str:
    return f"flow.{field} == {_lit(value)}"


def _set_subset_clause(input_field: str, required: list[Any]) -> str:
    """``required`` (a rule-side list) must be a subset of ``flow.<field>``
    (an input-side list) — every rule-listed value must appear in the
    input's list, but the input may carry additional values the rule does
    not care about."""
    var = f"_{input_field}_set"
    return f"{var} := {{v | some v in flow.{input_field}}}\n    every v in {_lit(required)} {{ v in {var} }}"


def _check_supported_fields(
    rule_id: str,
    constraints: dict[str, Any],
    supported: set[str],
    *,
    path: str = "",
) -> None:
    """Reject guards absent from the runtime, even with validate=False."""
    for field in constraints:
        if field not in supported:
            field_path = f"{path}.{field}" if path else field
            raise NotImplementedError(
                f"rule {rule_id!r} carries {field_path!r}, which the risk "
                "engine does not supply in its OPA runtime input"
            )


def _list_clause(required: list[Any], have: str, loop_var: str, *, any_of: bool) -> str:
    """A rule-side list against an input-side list: every value (a shipped
    rule, "all of") or at least one (a rule written from text, "any of")."""
    if any_of:
        return f"count([{loop_var} | some {loop_var} in {_lit(required)}; {loop_var} in {have}]) > 0"
    return f"every {loop_var} in {_lit(required)} {{ {loop_var} in {have} }}"


def _object_field_clauses(
    rule_id: str,
    var: str,
    constraints: dict[str, Any],
    *,
    path: str,
    scalar_fields: tuple[str, ...],
    subset_fields: dict[str, str],
    any_of: bool = False,
) -> list[str]:
    """All sparse scalar/list constraints on one bound input object.

    Scalars compare exactly; primitive lists require every authored value, or
    with *any_of* (a rule written from text) one of them.
    Every field must have a runtime source and a translation.
    """
    _check_supported_fields(
        rule_id,
        constraints,
        set(scalar_fields) | set(subset_fields),
        path=path,
    )
    lines = [f"{var}.{field} == {_lit(constraints[field])}" for field in scalar_fields if field in constraints]
    for field, loop_var in subset_fields.items():
        if field in constraints:
            lines.append(
                _list_clause(
                    constraints[field],
                    f"{var}.{field}",
                    loop_var,
                    any_of=any_of,
                )
            )
    return lines


def _data_item_clause(
    rule_id: str,
    item: dict[str, Any],
    index: int,
    *,
    any_of: bool = False,
) -> str:
    """One ``data_items[]`` entry: matched if *some* input data item
    satisfies every field the rule specifies on this entry."""
    var = _rule_var(rule_id, "item", index)
    lines = [f"some {var} in flow.data_items"]
    lines.extend(
        _object_field_clauses(
            rule_id,
            var,
            {field: value for field, value in item.items() if field != "entities"},
            path="data_items[]",
            scalar_fields=("classification_level", "primary_domain"),
            subset_fields={
                "regulatory_tags": "t",
                "list_of_entities": "e",
                "list_of_domains": "d",
                "identity_bundles": "b",
            },
            any_of=any_of,
        )
    )
    for entity_index, entity in enumerate(item.get("entities", [])):
        # Include the parent item index: entities in distinct item predicates
        # must not accidentally share one existential variable.
        entity_var = _rule_var(rule_id, f"item_{index}_entity", entity_index)
        lines.append(f"some {entity_var} in {var}.entities")
        lines.extend(
            _object_field_clauses(
                rule_id,
                entity_var,
                entity,
                path="data_items[].entities[]",
                scalar_fields=(
                    "entity_type",
                    "start",
                    "end",
                    "text",
                    "domain",
                    "category",
                    "data_type",
                    "classification_level",
                ),
                subset_fields={"regulatory_tags": "t"},
                any_of=any_of,
            )
        )
    return "\n    ".join(lines)


def _data_destination_clause(
    rule_id: str,
    destination: dict[str, Any],
    index: int,
    *,
    any_of: bool = False,
) -> str:
    """One ``data_destinations[]`` entry: matched if *some* input
    destination satisfies every field the rule specifies on this entry."""
    var = _rule_var(rule_id, "dest", index)
    lines = [f"some {var} in flow.data_destinations"]
    lines.extend(
        _object_field_clauses(
            rule_id,
            var,
            destination,
            path="data_destinations[]",
            scalar_fields=(
                "data_destination_name",
                "data_destination_url",
                "data_destination_trust_level",
                "data_destination_trust_level_category",
            ),
            subset_fields={"data_destination_categories": "c", "data_destination_types": "y"},
            any_of=any_of,
        )
    )
    return "\n    ".join(lines)


def _data_source_clause(rule_id: str, source: dict[str, Any], index: int) -> str:
    """Mirror of :func:`_data_destination_clause` for ``data_sources[]``."""
    var = _rule_var(rule_id, "src", index)
    lines = [f"some {var} in flow.data_sources"]
    lines.extend(
        _object_field_clauses(
            rule_id,
            var,
            source,
            path="data_sources[]",
            scalar_fields=("data_source_name", "data_source_url"),
            subset_fields={"data_source_categories": "c"},
        )
    )
    return "\n    ".join(lines)


def _processing_agent_clause(rule_id: str, agent: dict[str, Any], index: int) -> str:
    var = _rule_var(rule_id, "agent", index)
    lines = [f"some {var} in flow.processing_agents"]
    lines.extend(
        _object_field_clauses(
            rule_id,
            var,
            agent,
            path="processing_agents[]",
            scalar_fields=("agent_name",),
            subset_fields={},
        )
    )
    return "\n    ".join(lines)


def _people(var: str) -> str:
    """*var* bound to the people a flow names: its ``accessing_users`` when it states
    them (a call made for several people), else its one ``accessing_user``, else none."""
    return f'{var} := object.get(flow, "accessing_users", [u | u := flow.accessing_user])'


def _accessing_user_clause(
    rule_id: str,
    user: dict[str, Any],
    *,
    any_of: bool = False,
    every_person: bool = False,
) -> list[str]:
    """``accessing_user``: who the rule is for, over the people the flow names
    (:func:`_people`). A flow naming nobody never matches. Which of them must match
    depends on what the rule asks for, so that a mixed group fails closed either way:

    - a **restrictive** rule (*every_person* false: its outcome stops or changes the data,
      or is unknown) matches when **some** person has the username and the roles, so a
      contractor beside an employee still fires "the user holds contractor";
    - a **permissive** rule (*every_person* true: :data:`sentry.severity.PERMISSIVE_ENFORCEMENT`)
      matches only when **every** person has them, so an allow for employees cannot fire
      for a contractor beside one, and win under ``first_fires``.

    An exception (:func:`_unless_block`, for roles or agents) is read the stricter way
    too: met when every person holds a role (every agent is listed) for a restrictive
    rule, when any one does for a permissive one."""
    _check_supported_fields(rule_id, user, {"username", "user_roles"}, path="accessing_user")
    # user_roles are each person's realm roles, as the gate validated them
    # (lineage.principal.roles); [] when the call names none.
    each = []
    if "username" in user:
        each.append(f"p.username == {_lit(user['username'])}")
    if "user_roles" in user:
        each.append(
            _list_clause(
                user["user_roles"],
                "p.user_roles",
                "r",
                any_of=any_of,
            )
        )
    if not each:
        return []
    if every_person:
        return [_people("_people"), "count(_people) > 0", f"every p in _people {{ {'; '.join(each)} }}"]
    return [_people("_people"), "some p in _people", *each]


def _permissive(rule: dict[str, Any]) -> bool:
    """Whether *rule* lets the data go as it is (:data:`sentry.severity.PERMISSIVE_ENFORCEMENT`);
    a missing or unknown outcome is not."""
    decision = rule.get("rule_decision")
    return isinstance(decision, dict) and decision.get("enforcement_type") in PERMISSIVE_ENFORCEMENT


def _data_lineage_clause(rule_id: str, lineage: dict[str, Any], *, any_of: bool) -> list[str]:
    """``data_lineage.transformations``: the payload's states. A flow that
    states none is raw (:data:`_DEFAULT_TRANSFORMATIONS`)."""
    _check_supported_fields(rule_id, lineage, {"transformations"}, path="data_lineage")
    if "transformations" not in lineage:
        return []
    have = f'object.get(flow, ["data_lineage", "transformations"], {_lit(_DEFAULT_TRANSFORMATIONS)})'
    return [_list_clause(lineage["transformations"], have, "x", any_of=any_of)]


def _unless_name(index: int) -> str:
    """The helper deciding rule *index*'s exception; by position, so two rule
    ids that sanitise alike can never share one."""
    return f"_unless_{index}"


_UNLESS_FIELDS: frozenset[str] = frozenset({"accessing_user_roles", "processing_agents"})

#: The flow field an exception's ``processing_agents`` is read against when the flow states
#: it (else ``processing_agents``): the agents whose identity the caller verified. A rule's
#: positive ``processing_agents`` (an agent's scope) always reads ``processing_agents``.
EXEMPTION_AGENTS = "verified_processing_agents"


def _has_exception(rule: dict[str, Any]) -> bool:
    """Whether *rule* has an exception: an ``unless`` with a non-empty list of roles or
    agents. The one predicate for both the rule's ``not _unless_N(flow)`` and the function
    :func:`_unless_block` defines, so the rule never calls a function that is not defined.
    An ``unless`` whose lists are all empty is no exception (its unknown parts are still
    refused, by :func:`_rule_predicate_clauses`)."""
    unless = rule.get("unless")
    return bool(unless) and any(unless.get(field) for field in _UNLESS_FIELDS)


def _unless_block(rule_id: str, unless: dict[str, Any], index: int, *, permissive: bool = False) -> str:
    """The exception of one rule as a Rego function, true when *flow* meets it. Whichever
    reading is stricter for what the rule asks for (:func:`_permissive`):

    - ``accessing_user_roles``, for a **restrictive** rule (or one of a missing or unknown
      outcome): **every** person the flow names (:func:`_people`: its
      ``accessing_users``, else its ``accessing_user``) holds one of the roles, so a
      developer beside a tester still gets "block unless tester". A flow naming nobody
      does not meet it: the rule applies;
    - ``accessing_user_roles``, for a **permissive** rule: **any** person holds one of the
      roles, so one contractor cancels "allow unless contractor". A flow naming nobody
      meets it: who is behind the call is not known, and the permission does not apply;
    - ``processing_agents``, for a **restrictive** rule: **every** processing agent the
      flow names is listed; a flow naming no agent does not meet it, so the rule applies;
    - ``processing_agents``, for a **permissive** rule: **any** processing agent is
      listed, so "allow unless the support agent" does not allow when the support agent
      is among them; a flow naming no agent meets it, and the permission does not apply.

    The agents an exception reads are the flow's :data:`EXEMPTION_AGENTS` when it states
    them, else its ``processing_agents``: a caller that names an agent it has not verified
    in ``processing_agents``, to select that agent's restrictive rules, states the verified
    agents alone in :data:`EXEMPTION_AGENTS`, so the unverified one never meets an
    exception (dg's held call to a callee named by its Service host)."""
    _check_supported_fields(rule_id, unless, _UNLESS_FIELDS, path="unless")
    name = _unless_name(index)
    blocks = []
    if unless.get("accessing_user_roles"):
        roles = _lit(unless["accessing_user_roles"])
        holds = f"count([r | some r in p.user_roles; r in {roles}]) > 0"
        if permissive:
            blocks.append(f"{name}(flow) if {{\n    {_people('people')}\n    count(people) == 0\n}}")
            blocks.append(f"{name}(flow) if {{\n    {_people('people')}\n    some p in people\n    {holds}\n}}")
        else:
            blocks.append(
                f"{name}(flow) if {{\n"
                f"    {_people('people')}\n"
                f"    count(people) > 0\n"
                f"    every p in people {{ {holds} }}\n"
                f"}}"
            )
    if unless.get("processing_agents"):
        agents = _lit(unless["processing_agents"])
        named = f'object.get(flow, "{EXEMPTION_AGENTS}", object.get(flow, "processing_agents", []))'
        if permissive:
            blocks.append(f"{name}(flow) if {{\n    count({named}) == 0\n}}")
            blocks.append(f"{name}(flow) if {{\n    some a in {named}\n    a.agent_name in {agents}\n}}")
        else:
            blocks.append(
                f"{name}(flow) if {{\n"
                f"    exempting := {named}\n"
                f"    count(exempting) > 0\n"
                f"    every a in exempting {{ a.agent_name in {agents} }}\n"
                f"}}"
            )
    return "\n\n".join(blocks)


def empty_lists(value: Any, path: str) -> list[str]:
    """The paths of the empty lists in *value*, at any depth, each below *path*."""
    if isinstance(value, dict):
        return [p for key, v in value.items() for p in empty_lists(v, f"{path}.{key}")]
    if isinstance(value, list):
        if not value:
            return [path]
        return [p for i, v in enumerate(value) for p in empty_lists(v, f"{path}[{i}]")]
    return []


# A rule's fields whose empty lists are no condition: its metadata, and its exception
# (an ``unless`` whose lists are all empty is no exception, :func:`_has_exception`).
LISTS_MAY_BE_EMPTY: frozenset[str] = frozenset({*_RULE_METADATA_FIELDS, "unless"})


def empty_condition_lists(rule: dict[str, Any], where: str = "") -> list[str]:
    """The paths of the empty lists in *rule*'s conditions (every field but
    :data:`LISTS_MAY_BE_EMPTY`), each below *where* when it is given (``rules[0].data_items``),
    else from the field (``data_items``). The one statement of which empty lists a rule
    written from text may not carry, read by the compiler (:func:`_refuse_empty_lists`) and
    by the write check (:func:`sentry.data_rules.written.check_write`)."""
    return [
        path
        for field, value in rule.items()
        if field not in LISTS_MAY_BE_EMPTY
        for path in empty_lists(value, f"{where}.{field}" if where else field)
    ]


def _refuse_empty_lists(rule: dict[str, Any]) -> None:
    """``ValueError`` for an empty list in a condition of a rule written from text,
    with or without the schema check. Its lists read "any of", and any of no values is
    never true: the rule would never fire (an empty ``data_items`` or ``entities`` would
    instead be no condition at all). Refused, never compiled: a restrictive rule that
    never fires is an allow, and a permissive one that always does is one too."""
    empty = empty_condition_lists(rule)
    if empty:
        raise ValueError(
            f"rule {rule['rule_id']!r} carries an empty list at {', '.join(empty)}, "
            "which a rule written from text never matches"
        )


def _rule_predicate_clauses(rule: dict[str, Any], index: int = 0) -> list[str]:
    """Every top-level predicate clause for one rule, per the field ->
    predicate mapping in the module docstring. A field absent from *rule*
    contributes no clause.

    A rule written from text (it carries ``source_text``) reads each list as
    "any of" its values; a shipped rule, as "all of". Every shipped list has
    one value, so its Rego is the same either way and is kept as it was."""
    _check_supported_fields(
        rule["rule_id"],
        rule,
        set(_RULE_METADATA_FIELDS)
        | set(_SCALAR_RULE_FIELDS)
        | {
            "requested_actions",
            "accessing_user",
            "data_items",
            "data_destinations",
            "data_sources",
            "processing_agents",
            "data_lineage",
            "unless",
        },
    )
    any_of = "source_text" in rule
    if any_of:
        _refuse_empty_lists(rule)

    clauses: list[str] = []

    for field in _SCALAR_RULE_FIELDS:
        if field in rule:
            clauses.append(_scalar_clause(field, rule[field]))

    if "requested_actions" in rule:
        clauses.append(_set_subset_clause("requested_actions", rule["requested_actions"]))

    if "accessing_user" in rule:
        clauses.extend(
            _accessing_user_clause(
                rule["rule_id"],
                rule["accessing_user"],
                any_of=any_of,
                every_person=_permissive(rule),
            )
        )

    rule_id = rule["rule_id"]

    for n, item in enumerate(rule.get("data_items", [])):
        clauses.append(_data_item_clause(rule_id, item, n, any_of=any_of))

    for n, destination in enumerate(rule.get("data_destinations", [])):
        clauses.append(_data_destination_clause(rule_id, destination, n, any_of=any_of))

    for n, source in enumerate(rule.get("data_sources", [])):
        clauses.append(_data_source_clause(rule_id, source, n))

    if "data_lineage" in rule:
        clauses.extend(_data_lineage_clause(rule_id, rule["data_lineage"], any_of=any_of))

    for n, agent in enumerate(rule.get("processing_agents", [])):
        clauses.append(_processing_agent_clause(rule_id, agent, n))

    if rule.get("unless"):
        _check_supported_fields(rule_id, rule["unless"], _UNLESS_FIELDS, path="unless")
    if _has_exception(rule):
        clauses.append(f"not {_unless_name(index)}(flow)")

    return clauses


def _rule_block(rule: dict[str, Any], index: int = 0) -> str:
    """One ``triggered_rules contains "<id>" if { ... }`` block. Every clause
    reads the same ``flow``, bound once by ``some flow in input.flows`` (which
    walks the flows of both legs, whatever their keys): the rule fires when
    one flow satisfies all of it, never when one flow
    supplies the data and another the destination. A rule with no predicate
    clauses at all (every match field absent) always fires — that is what the
    schema's all-optional match fields mean structurally, though no shipped
    rule is actually shapeless like this."""
    clauses = _rule_predicate_clauses(rule, index)
    rule_id_literal = _lit(rule["rule_id"])
    if not clauses:
        return f"triggered_rules contains {rule_id_literal} if {{\n    true\n}}"
    body = "\n    ".join(["some flow in input.flows", *clauses])
    block = f"triggered_rules contains {rule_id_literal} if {{\n    {body}\n}}"
    if _has_exception(rule):
        block += "\n\n" + _unless_block(rule["rule_id"], rule["unless"], index, permissive=_permissive(rule))
    return block


def _rank_object(order: tuple[str, ...]) -> str:
    """*order* (most-severe-first) rendered as a Rego object literal mapping
    each value to its rank (0 = most severe) — the single source of truth
    for severity is :data:`RISK_LEVEL_ORDER`/``ENFORCEMENT_ORDER``; this
    just gives the generated Rego the same ranks Python already agrees on,
    with no second hand-written ordering to drift from it."""
    pairs = ", ".join(f"{_lit(value)}: {rank}" for rank, value in enumerate(order))
    return f"{{{pairs}}}"


def _rank_literal(ranks: dict[str, float]) -> str:
    """*ranks* (each value to its rank, 0 the most severe) as a Rego object literal, in
    *ranks*' order."""
    pairs = ", ".join(f"{_lit(value)}: {_lit(rank)}" for value, rank in ranks.items())
    return f"{{{pairs}}}"


def _policy_version(policy: dict[str, Any]) -> dict[str, str]:
    """``{"policy_version": <the policy's version>}`` for every decision, the fallback
    included (:func:`sentry.data_rules.written.composed_version` for a composed policy);
    nothing for a policy that states no version as a string."""
    version = policy.get("version")
    return {"policy_version": version} if isinstance(version, str) and version else {}


def _fallback_decision(policy: dict[str, Any], *, mode: str) -> dict[str, Any]:
    unknown_enforcement = policy["runtime_enforcement_mode"]["unknown_behavior_enforcement_type"]
    return {
        "risk_level": "none",
        "enforcement_type": unknown_enforcement,
        "allowed_actions": [],
        "explanation": "No rules fired, falling back to default rule",
        "confidence": 1.0,
        "triggered_rules": [FALLBACK_RULE_ID],
        "rule_combining_mode": mode,
        "rule_explanations": {},
        "rule_origins": {},
        **_policy_version(policy),
        "policy_revision": _REVISION_PLACEHOLDER,
    }


def _stated_decision(decision: Any) -> Any:
    """*decision* (a rule's ``rule_decision``) as the compiled policy states it: with
    :data:`sentry.severity.MISSING_RISK_LEVEL` for a risk level it does not state (missing,
    ``""``, null; :func:`sentry.severity.stated_risk_level`), in both modes. A decision with
    no level was emitted with none under ``first_fires`` (``""`` as it was), which OPA's client
    refuses: a block was undecided. Unchanged when it states one (every shipped rule)."""
    if not isinstance(decision, dict):
        return decision
    level = stated_risk_level(decision.get("risk_level"))
    stated = decision if level == decision.get("risk_level") else {**decision, "risk_level": level}
    # In one key order whatever order it was given in (the shipped catalogue's, then any
    # other key sorted): a rule read back from a store that reorders keys (Postgres's JSONB)
    # compiles to the same text as when it was written, so OPA's policy can be compared with
    # the stored one by its text (sentry.store.republish_if_stale).
    known = [key for key in _DECISION_KEY_ORDER if key in stated]
    return {key: stated[key] for key in known + sorted(k for k in stated if k not in _DECISION_KEY_ORDER)}


_DECISION_KEY_ORDER = ("risk_level", "enforcement_type", "allowed_actions", "explanation", "confidence")


def _combining_block(policy: dict[str, Any]) -> str:
    """The ``default policy_decision`` fallback plus the per-rule-id lookup
    tables and the ``policy_decision`` rule that combines whichever rules
    fired, per the policy's own ``rule_combining_mode``."""
    mode = policy["rule_combining_mode"]
    if mode not in _VALID_MODES:
        raise ValueError(f"rule_combining_mode must be one of {_VALID_MODES}, got {mode!r}")

    fallback = _fallback_decision(policy, mode=mode)
    rules = policy["rules"]
    version = "".join(f'        "policy_version": {_lit(v)},\n' for v in _policy_version(policy).values())
    version += f'        "policy_revision": {_lit(_REVISION_PLACEHOLDER)},\n'

    # rule_id -> rule_decision, so the combining rule can look up each
    # firing rule's decision by id without re-deriving it from the rule
    # list at runtime.
    decisions_by_id = ", ".join(
        f"{_lit(rule['rule_id'])}: {_lit(_stated_decision(rule['rule_decision']))}" for rule in rules
    )
    # rule_id -> its position in catalog order, for first_fires' "earliest
    # in catalog order" tie-break.
    order_by_id = ", ".join(f"{_lit(rule['rule_id'])}: {index}" for index, rule in enumerate(rules))
    # rule_id -> its sentence (source_text), for the rules written from text: every decision
    # answers each fired rule's sentence (rule_explanations), so a caller reads it from OPA,
    # which serves the policy, never from a copy of the policy that another write has made
    # stale (the ids are renumbered on every write).
    explanations_by_id = ", ".join(
        f"{_lit(rule['rule_id'])}: {_lit(rule['source_text'])}"
        for rule in rules
        if isinstance(rule.get("source_text"), str) and rule["source_text"]
    )

    # rule_id -> its origin, for the rules not an operator's (rule_origin, ORIGIN_WRITTEN): every
    # decision answers each fired rule's origin (rule_origins), an operator's by default.
    origins_by_id = ", ".join(
        f"{_lit(rule['rule_id'])}: {_lit(rule['rule_origin'])}"
        for rule in rules
        if rule.get("rule_origin", ORIGIN_OPERATOR) != ORIGIN_OPERATOR
    )
    origin_of = f"object.get(_rule_origins, id, {_lit(ORIGIN_OPERATOR)})"

    lines = [
        f"_rule_decisions := {{{decisions_by_id}}}",
        f"_rule_order := {{{order_by_id}}}",
        f"_rule_explanations := {{{explanations_by_id}}}",
        f"_rule_origins := {{{origins_by_id}}}",
        # The ranks a decision reads (sentry.severity.RISK_LEVEL_DECISION_RANK): the literal
        # "unknown" is as severe as an unrecognised level, never below "none".
        f"_risk_level_rank := {_rank_literal(RISK_LEVEL_DECISION_RANK)}",
        f"_enforcement_rank := {_rank_object(ENFORCEMENT_ORDER)}",
        "",
        f"default policy_decision := {_lit(fallback)}",
        "",
    ]

    if mode == "first_fires":
        lines.append(
            "policy_decision := decision if {\n"
            "    count(triggered_rules) > 0\n"
            "    ordered_ids := sort([[_rule_order[id], id] |\n"
            "        some id in triggered_rules\n"
            "    ])\n"
            "    first_id := ordered_ids[0][1]\n"
            "    decision := object.union(_rule_decisions[first_id], {\n"
            '        "triggered_rules": sort([id | some id in triggered_rules]),\n'
            '        "rule_combining_mode": "first_fires",\n'
            '        "rule_explanations": {id: said | some id in triggered_rules; said := _rule_explanations[id]},\n'
            f'        "rule_origins": {{id: {origin_of} | some id in triggered_rules}},\n'
            f"{version}"
            "    })\n"
            "}\n"
        )
    else:
        lines.append(
            # An unknown or missing risk level is as severe as critical, after it only on a
            # tie (sentry.severity.risk_level_rank): it fails closed, never least severe.
            f"_UNKNOWN_RISK_LEVEL := {_lit(UNKNOWN_RISK_LEVEL_RANK)}\n"
            # An unknown enforcement type is restrictive: it ranks after every restrictive
            # type and before every permissive one (sentry.severity), never after allow.
            f"_UNKNOWN_ENFORCEMENT := {_lit(UNKNOWN_ENFORCEMENT_RANK)}\n"
            "\n"
            # A missing field is read through object.get, as an unknown value: referenced
            # directly in the negation it left the rank undefined, so the rule dropped out of
            # the axis (and one firing alone with no risk level gave no decision: the fallback).
            "_risk_rank(id) := _risk_level_rank[_rule_decisions[id].risk_level]\n"
            "_risk_rank(id) := _UNKNOWN_RISK_LEVEL if {\n"
            '    not _risk_level_rank[object.get(_rule_decisions[id], "risk_level", null)]\n'
            "}\n"
            "\n"
            "_enf_rank(id) := _enforcement_rank[_rule_decisions[id].enforcement_type]\n"
            "_enf_rank(id) := _UNKNOWN_ENFORCEMENT if {\n"
            '    not _enforcement_rank[object.get(_rule_decisions[id], "enforcement_type", null)]\n'
            "}\n"
            "\n"
            "policy_decision := decision if {\n"
            "    count(triggered_rules) > 0\n"
            "    ids := sort([id | some id in triggered_rules])\n"
            "\n"
            "    risk_winner := sort([[_risk_rank(id), id] | some id in ids])[0][1]\n"
            "    enf_winner := sort([[_enf_rank(id), id] | some id in ids])[0][1]\n"
            "\n"
            "    same := [risk_winner | risk_winner == enf_winner]\n"
            "    chosen := array.concat(same, [id | some id in [risk_winner, enf_winner]; risk_winner != enf_winner])\n"
            '    explanation := concat("; ", [said |\n'
            "        some id in chosen\n"
            '        said := object.get(_rule_decisions[id], "explanation", "")\n'
            "        is_string(said)\n"
            '        said != ""\n'
            "    ])\n"
            "\n"
            "    decision := {\n"
            '        "risk_level": object.get(_rule_decisions[risk_winner], "risk_level", null),\n'
            '        "enforcement_type": object.get(_rule_decisions[enf_winner], "enforcement_type", null),\n'
            '        "allowed_actions": object.get(_rule_decisions[enf_winner], "allowed_actions", []),\n'
            '        "explanation": explanation,\n'
            '        "confidence": object.get(_rule_decisions[enf_winner], "confidence", null),\n'
            '        "triggered_rules": ids,\n'
            '        "rule_combining_mode": "most_restrictive",\n'
            '        "rule_explanations": {id: said | some id in ids; said := _rule_explanations[id]},\n'
            f'        "rule_origins": {{id: {origin_of} | some id in ids}},\n'
            f"{version}"
            "    }\n"
            "}\n"
        )

    return "\n".join(lines)


def compile_policy(
    policy: dict[str, Any],
    *,
    validate: bool = True,
) -> str:
    """Compile *policy* (a ``schema/policy.schema.json``-conformant dict)
    into a Rego module.

    *validate*, when true (the default), validates *policy* against the
    vendored ``schema/policy.schema.json`` before compiling and raises
    ``jsonschema.ValidationError`` on the first violation. Callers that have
    already validated the same policy object (e.g. immediately after
    loading it, when the schema check just ran) may pass ``validate=False``
    to skip re-checking it.

    The combining mode compiled in is read from *policy*'s own top-level
    ``rule_combining_mode`` — a required field on the schema, mirroring
    ``runtime_enforcement_mode``. There is no config-module fallback and no
    implicit default: a policy missing the field raises ``KeyError`` here
    (and, under ``validate=True``, is already rejected earlier by the schema
    check).

    Compile scalar and list predicates backed by the current runtime input,
    including nested entities. Rule names, categories, sources and decisions
    are metadata. Raises ``NotImplementedError`` for unavailable predicates
    (including schema-valid future fields) at any depth even when validation
    is skipped, and ``ValueError`` for an unrecognized combining mode or an
    empty list in the conditions of a rule written from text (it would never fire).
    """
    if validate:
        _validate(policy)

    rule_blocks = "\n\n".join(_rule_block(rule, index) for index, rule in enumerate(policy["rules"]))
    combining = _combining_block(policy)

    parts = [f"package {_PACKAGE}", ""]
    if rule_blocks:
        parts.append(rule_blocks)
        parts.append("")
    else:
        # No rule: triggered_rules is still a (empty) set, or every
        # reference to it below is unsafe and OPA refuses the module — the
        # policy of an organisation whose sentences made no rule.
        parts.append("triggered_rules contains id if {\n    some id in set()\n}")
        parts.append("")
    parts.append(combining)
    return _with_revision("\n".join(parts).rstrip() + "\n")


# A revision as a compiled module states it, only where the compiler inserts it as revision
# metadata: the last member of the fallback (``default policy_decision := {...}``, rendered by
# ``_lit`` on one line) and the ``"policy_revision"`` line of each combined decision's
# version block, eight spaces in. Nothing else is rewritten, so a policy's own content (a rule
# whose id is ``policy_revision`` in the explanation map, its sentence digest-shaped or the
# placeholder itself) is hashed as written: ``_lit`` escapes quotes and newlines, so no string
# literal of the policy's can start a line or close the fallback's line.
_REVISION_VALUE = rf"(?:[0-9a-f]{{32}}|{re.escape(_REVISION_PLACEHOLDER)})"
_STATED_REVISION = re.compile(
    rf'^(?P<head>default policy_decision := \{{.*)"policy_revision": "{_REVISION_VALUE}"(?P<tail>\}})$'
    rf'|^(?P<indent>        )"policy_revision": "{_REVISION_VALUE}"(?P<comma>,)$',
    re.MULTILINE,
)


def _restate_revision(rego: str, revision_literal: str) -> str:
    """*rego* with the revision at each place the compiler states one set to *revision_literal*
    (a Rego string literal)."""

    def _one(match: re.Match[str]) -> str:
        if match.group("head") is not None:
            return f'{match.group("head")}"policy_revision": {revision_literal}{match.group("tail")}'
        return f'{match.group("indent")}"policy_revision": {revision_literal}{match.group("comma")}'

    return _STATED_REVISION.sub(_one, rego)


def policy_revision(rego: str) -> str:
    """The revision a compiled module states in every decision (``policy_revision``): the first
    32 hex digits of the SHA-256 of the module as compiled, its own revision left as the
    placeholder. Two policies that compile to different Rego have different revisions, even
    when they state the same ``version`` (a writer that replaced its rules and kept its
    policy's name and version), so a caller comparing two answers can tell whether one policy
    gave both.

    *rego* may be the module as :func:`compile_policy` returns it, its revision already
    stated: the stated revision is put back as the placeholder before hashing, so
    ``policy_revision(compile_policy(...))`` is the revision OPA's answers report."""
    unstated = _restate_revision(rego, _lit(_REVISION_PLACEHOLDER))
    return hashlib.sha256(unstated.encode()).hexdigest()[:32]


def _with_revision(rego: str) -> str:
    """*rego* with each decision's placeholder revision replaced by :func:`policy_revision`."""
    return _restate_revision(rego, _lit(policy_revision(rego)))
