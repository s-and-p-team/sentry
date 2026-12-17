"""Rules written from a policy's text: checked and composed (dg issue #394).

Moved from dg's ``data_governance.risk.rules.written``: its pure half. The contract is
sentry's ``docs/written-rules.md``, sections 1 and 2. A write carries the rules of one policy version for
one scope, the organisation or one agent; it replaces that scope's rules, all or none:

1. every rule is checked against the subset of dg's rule format a rule from text may
   use (:func:`check_write`), then the whole policy against the rule schema when it is
   compiled (:func:`compile_composed`);
2. the policy is composed (:func:`compose`): the organisation's rules (the shipped
   catalogue while none has been written) and every agent's, each keyed
   ``org/<rule_id>`` or ``agent/<agent>/<rule_id>``;
3. it is compiled with dg's own compiler (:func:`compile_composed`).

:class:`ComposedPolicy` holds the three steps' result, the writes it was composed from,
the policy and its Rego, and answers :meth:`ComposedPolicy.sentences` from memory, so
the verdict path reads no store. Storing a write and publishing the compiled policy to
OPA are not here: they are :mod:`sentry.store`'s.
"""

from __future__ import annotations

import copy
import dataclasses
import functools
import hashlib
import json
import logging
import re
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Any

import jsonschema

from sentry.data_rules import catalog
from sentry.data_rules.opa import _MAX_IDENTIFIER
from sentry.data_rules.rego import (
    ORIGIN_OPERATOR,
    ORIGIN_WRITTEN,
    compile_policy,
    empty_condition_lists,
    rule_schema_errors,
    schema_errors,
    validate_rule,
)
from sentry.severity import RISK_LEVEL_ORDER
from sentry.util.text import SURROGATE_OR_NUL, is_text

log = logging.getLogger(__name__)

__all__ = [
    "ORGANISATION",
    "AGENT",
    "ORIGIN_OPERATOR",
    "ORIGIN_WRITTEN",
    "ENFORCEMENT_TYPES",
    "DEFAULT_RISK_LEVEL",
    "WRITTEN_COMBINING_MODE",
    "MAX_AGENT_NAME",
    "AGENT_NAME_FORM",
    "agent_name_ok",
    "MAX_RULE_ID",
    "MAX_SOURCE_TEXT",
    "RULE_FIELDS",
    "ITEM_FIELDS",
    "DEST_FIELDS",
    "Write",
    "WriteRefused",
    "NAMES_THE_DATA",
    "NAMES_A_CONDITION",
    "PLACEHOLDER",
    "NO_DESTINATION_CATEGORY",
    "placeholder_errors",
    "exempt_agent_errors",
    "UNSTORABLE",
    "unstorable",
    "check_scope",
    "check_write",
    "rule_shape_errors",
    "has_a_condition",
    "names_the_data",
    "read_stored",
    "check_stored",
    "StoredRead",
    "compiles_alone",
    "compose",
    "composed_version",
    "compile_composed",
    "ComposedPolicy",
    "compose_policy",
    "replace_scope",
    "stored_write",
    "write_refusals",
]

ORGANISATION = "organisation"
AGENT = "agent"

# What a rule from text may ask for; the four after block are refused by the caller
# in the first version, which names them (contract section 4).
ENFORCEMENT_TYPES = ("block", "mask", "redact", "require_approval", "escalate")
# A written rule's risk level when it states none (missing, null or ""): the split's
# template's (sentry.policy_split.dg_rules.RISK_LEVEL). A level it states is one of the
# schema's riskLevelValues (RISK_LEVEL_ORDER: every one but "").
DEFAULT_RISK_LEVEL = "high"

#: How a policy with written rules (the organisation's or an agent's) combines the rules
#: that fire: the most restrictive outcome wins, whatever the catalogue's own
#: ``rule_combining_mode`` (:func:`compose`).
WRITTEN_COMBINING_MODE = "most_restrictive"

# A rule's key, ``org/<rule_id>`` or ``agent/<agent>/<rule_id>``, comes back from OPA as a
# triggered rule, which the OPA client takes only up to _MAX_IDENTIFIER (256) characters
# (the record's indexes hold no more). The caps make every key fit: a rule id of at most
# 64 characters, and an agent name of at most 256 - len("agent/") - len("/") - 64 = 185.
MAX_RULE_ID = 64
MAX_AGENT_NAME = _MAX_IDENTIFIER - len("agent/") - len("/") - MAX_RULE_ID
# A new written rule's sentence (its source_text) is at most this many characters. A
# verdict quotes the sentences of the rules that fired, and the gate reads at most 64 KiB of
# it: the cap bounds each quotation (at most 8000 bytes of UTF-8), so dg can budget the
# verdict's whole size; dg caps the total. A sentence is one sentence, not a document. A
# stored row is not held to it (check_write's ``stored``): a rule accepted before the cap
# keeps being enforced, never skipped on read.
MAX_SOURCE_TEXT = 2000
_RULE_ID = re.compile(rf"[A-Za-z0-9][A-Za-z0-9._-]{{0,{MAX_RULE_ID - 1}}}")
# An agent name is a bare name (letters, digits, '.', '_', '-'), or a namespaced one,
# ``<namespace>:<name>``: a Kubernetes namespace (a lowercase DNS label, 1 to 63
# characters), one ':', and a name. Neither part can hold a ':', so a name splits at it
# one way only, and a bare name stored before the namespaced form (which never held a
# ':') can never equal a namespaced one. At most MAX_AGENT_NAME characters either way.
_NAMESPACE = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
_AGENT_NAME = re.compile(rf"(?:{_NAMESPACE}:)?[A-Za-z0-9][A-Za-z0-9._-]*")


def agent_name_ok(name: object) -> bool:
    """Whether *name* is an agent name: bare or ``<namespace>:<name>``, within
    :data:`MAX_AGENT_NAME` characters."""
    return isinstance(name, str) and len(name) <= MAX_AGENT_NAME and _AGENT_NAME.fullmatch(name) is not None


#: What :func:`agent_name_ok` takes, in words, for a write's reasons.
AGENT_NAME_FORM = (
    f"1 to {MAX_AGENT_NAME} letters, digits, '.', '_' or '-', optionally after a Kubernetes namespace and one ':'"
    " (<namespace>:<name>)"
)


# The subset of dg's rule format a rule written from text may use.
RULE_FIELDS = frozenset(
    {
        "rule_id",
        "rule_name",
        "rule_categories",
        "rule_sources",
        "source_text",
        "event_type",
        "data_items",
        "data_lineage",
        "data_destinations",
        "processing_agents",
        "unless",
        "rule_decision",
    }
)
ITEM_FIELDS = frozenset({"regulatory_tags", "list_of_entities", "entities", "classification_level"})
DEST_FIELDS = frozenset(
    {
        "data_destination_types",
        "data_destination_categories",
        "data_destination_trust_level",
        "data_destination_trust_level_category",
    }
)


class WriteRefused(ValueError):
    """A write dg does not take, with every reason."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclasses.dataclass(frozen=True)
class Write:
    scope_kind: str
    agent_name: str  # "" for the organisation
    policy: dict[str, str]
    writer: str
    rules: list[dict[str, Any]]  # as written
    unclear: list[dict[str, str]]

    @property
    def scope(self) -> dict[str, Any]:
        if self.scope_kind == ORGANISATION:
            return {"kind": ORGANISATION}
        return {"kind": AGENT, "processing_agents": [self.agent_name]}

    @property
    def prefix(self) -> str:
        return "org/" if self.scope_kind == ORGANISATION else f"agent/{self.agent_name}/"

    def keyed_rules(self) -> list[dict[str, Any]]:
        """The rules as dg compiles them: keyed by scope, the explanation the
        sentence, an agent's scope its ``processing_agents``, and their origin
        :data:`ORIGIN_WRITTEN` (``rule_origin``, which every decision states for each fired
        rule: a consumer tells a written rule by it, never by its key; a write cannot state
        it, :data:`RULE_FIELDS`)."""
        out = []
        for rule in self.rules:
            keyed = copy.deepcopy(rule)
            keyed["rule_id"] = self.prefix + rule["rule_id"]
            keyed["rule_origin"] = ORIGIN_WRITTEN
            keyed.setdefault("rule_name", keyed["rule_id"])
            keyed.setdefault("rule_categories", [])
            keyed.setdefault(
                "rule_sources", [{"document_name": self.policy["name"], "version": self.policy["version"]}]
            )
            keyed["rule_decision"]["explanation"] = rule["source_text"]
            keyed["rule_decision"].setdefault("confidence", 1.0)
            # check_write states it (DEFAULT_RISK_LEVEL when the rule did not).
            keyed["rule_decision"].setdefault("risk_level", DEFAULT_RISK_LEVEL)
            keyed["rule_decision"].setdefault("allowed_actions", [])
            if self.scope_kind == AGENT:
                keyed["processing_agents"] = [{"agent_name": self.agent_name}]
            out.append(keyed)
        return out

    def answer(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "scope": self.scope,
            "writer": self.writer,
            "rules": [self.prefix + r["rule_id"] for r in self.rules],
            "unclear": self.unclear,
        }

    def stored_form(self) -> dict[str, Any]:
        return {**self.answer(), "rules": self.rules}


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


#: Why the split refuses a rule that does not name its data (:func:`names_the_data`).
NAMES_THE_DATA = "a data rule names the data, in one entry"

#: Why :func:`check_write` refuses a rule with no condition (:func:`has_a_condition`).
NAMES_A_CONDITION = "a data rule names at least one condition: a data item, a destination, an event type or a lineage"


def names_the_data(rule: Any) -> bool:
    """Whether *rule* names the data it covers: its ``data_items`` is one entry, a non-empty
    object. The split's own rule (:func:`sentry.policy_split.errors_of`, refused with
    :data:`NAMES_THE_DATA`), stricter than the write path's (:func:`has_a_condition`): the
    split writes a rule for each kind of data a sentence names, so a rule of its own that
    names none is a sentence it misread. A write from another writer, or one stored before
    the split held to it (a destination-only rule, say), is held to :func:`has_a_condition`
    only."""
    items = rule.get("data_items") if isinstance(rule, dict) else None
    return isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) and bool(items[0])


def _a_nonempty_entry(value: Any) -> bool:
    return isinstance(value, list) and any(isinstance(entry, dict) and bool(entry) for entry in value)


def has_a_condition(rule: Any) -> bool:
    """Whether *rule* names at least one condition: a non-empty ``data_items`` entry, a
    non-empty ``data_destinations`` entry, an ``event_type`` or a ``data_lineage``. What
    :func:`check_write` holds a written rule to, refused with :data:`NAMES_A_CONDITION`: a
    rule with none compiled to ``if { true }`` and fired on every call. The split holds its
    own rules to the stricter :func:`names_the_data`."""
    if not isinstance(rule, dict):
        return False
    lineage = rule.get("data_lineage")
    return (
        _a_nonempty_entry(rule.get("data_items"))
        or _a_nonempty_entry(rule.get("data_destinations"))
        or rule.get("event_type") not in (None, "")
        or (isinstance(lineage, dict) and bool(lineage))
    )


def rule_shape_errors(rule: Any, where: str = "rule", *, empty_lists: bool = True) -> list[str]:
    """Why *rule* is not shaped as a rule written from text, each reason below *where*:
    the fields it may use, at most one ``data_items`` entry (an object, with only
    :data:`ITEM_FIELDS`, and ``entities`` absent or one entry naming only a category), at
    most one ``data_destinations`` entry (an object, with only :data:`DEST_FIELDS`), a
    ``data_lineage`` naming ``transformations`` only, and no empty list in a condition (not
    checked with *empty_lists* false).

    The part of :func:`check_write`'s check of each rule that is about its shape, not its
    id, sentence, scope or decision: the one statement of it, which the policy-text checker
    (:func:`sentry.data_rules.policy_text.shape_problems`) reuses, so the two cannot drift."""
    if not isinstance(rule, dict):
        return [f"{where}: a rule is an object"]
    errors = []
    extra = set(rule) - RULE_FIELDS
    if extra:
        errors.append(f"{where}: a rule written from text does not use {', '.join(sorted(extra))}")
    items = rule.get("data_items", [])
    if not isinstance(items, list) or len(items) > 1:
        errors.append(f"{where}: data_items has at most one entry")
    else:
        for item in items:
            if not isinstance(item, dict):
                errors.append(f"{where}.data_items[0]: an entry is an object")
                continue
            extra = set(item) - ITEM_FIELDS
            if extra:
                errors.append(f"{where}.data_items[0]: does not use {', '.join(sorted(extra))}")
            entities = item.get("entities")
            if entities is not None and (
                not isinstance(entities, list)
                or len(entities) != 1
                or not isinstance(entities[0], dict)
                or set(entities[0]) != {"category"}
            ):
                errors.append(f"{where}.data_items[0].entities: one entry naming only a category")
    dests = rule.get("data_destinations", [])
    if not isinstance(dests, list) or len(dests) > 1:
        errors.append(f"{where}: data_destinations has at most one entry")
    else:
        for dest in dests:
            if not isinstance(dest, dict):
                errors.append(f"{where}.data_destinations[0]: an entry is an object")
            elif set(dest) - DEST_FIELDS:
                errors.append(
                    f"{where}.data_destinations[0]: does not use {', '.join(sorted(set(dest) - DEST_FIELDS))}"
                )
    lineage = rule.get("data_lineage")
    if lineage is not None and (not isinstance(lineage, dict) or set(lineage) != {"transformations"}):
        errors.append(f"{where}.data_lineage: names transformations only")
    if empty_lists:
        errors.extend(
            f"{path}: an empty list, which a rule written from text never matches"
            for path in empty_condition_lists(rule, where)
        )
    return errors


#: The empty value every enum of the rule schema but a few holds (``regulatoryTagsValues``,
#: ``trustLevelValues``, ``eventTypeValues``, ...): the schema's "none", which a decision's
#: ``risk_level`` uses (none is :data:`DEFAULT_RISK_LEVEL`). No flow's data, lineage or
#: destination carries it, so a condition naming it never matches: refused in a new write's
#: conditions (:func:`placeholder_errors`). The schema keeps it (it is dg's, shared byte for
#: byte, and an operator's catalogue is held to it as it is).
PLACEHOLDER = ""

#: The destination categories of ``dataCategoryValues`` no destination has: sentry's
#: destination catalogue gives every host ``internal``, ``external`` or ``public``
#: (:mod:`sentry.data_rules.destinations`; an unknown host is ``external``, of type
#: ``unknown``), and a flow's own workload is ``internal``. ``local`` and ``unknown`` are the
#: catalogue envelope's, which maps data source and destination types to them
#: (``default_mapping``); in a written rule's ``data_destination_categories`` they never
#: match, so a new write naming them is refused (:func:`placeholder_errors`).
NO_DESTINATION_CATEGORY = ("local", "unknown")

# The fields of a rule that are its conditions, and hold only enum values in a rule from text.
_CONDITION_FIELDS = ("data_items", "data_destinations", "data_lineage", "event_type")


def placeholder_errors(rule: Any, where: str = "rule") -> list[str]:
    """Why *rule*'s conditions name a value no flow carries, each reason below *where*: the
    schema's empty value :data:`PLACEHOLDER` anywhere in ``data_items``, ``data_destinations``,
    ``data_lineage`` or ``event_type``, and a destination category of
    :data:`NO_DESTINATION_CATEGORY`. The schema takes each; a rule naming one alone never fires,
    a restriction silently lost, and one beside other values is a value the writer did not
    mean. Not about the rule's shape (:func:`rule_shape_errors`): a value of a field the shape
    refuses is still read, so both are named."""
    if not isinstance(rule, dict):
        return []
    errors = []

    def walk(value: Any, path: str) -> None:
        if value == PLACEHOLDER:
            errors.append(
                f"{path}: {PLACEHOLDER!r} is the schema's empty value, which no flow carries: "
                "a rule written from text never matches it"
            )
        elif isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{path}.{_clip(key, 64)}")
        elif isinstance(value, list):
            for i, child in enumerate(value):
                walk(child, f"{path}[{i}]")

    for field in _CONDITION_FIELDS:
        if field in rule:
            walk(rule[field], f"{where}.{field}")
    dests = rule.get("data_destinations")
    for i, dest in enumerate(dests if isinstance(dests, list) else []):
        categories = dest.get("data_destination_categories") if isinstance(dest, dict) else None
        for j, category in enumerate(categories if isinstance(categories, list) else []):
            if isinstance(category, str) and category in NO_DESTINATION_CATEGORY:
                errors.append(
                    f"{where}.data_destinations[{i}].data_destination_categories[{j}]: {category!r} is no "
                    "destination's category (a destination is internal, external or public), so a rule "
                    "written from text never matches it; a destination no entry names is "
                    'data_destination_types ["unknown"]'
                )
    return errors


def exempt_agent_errors(rule: Any, where: str = "rule") -> list[str]:
    """Why *rule*'s ``unless.processing_agents`` names something that is not an agent name
    (:func:`agent_name_ok`, as a scope's agent and a rule's ``processing_agents`` are), each
    reason below *where*, naming the value: ``team1/bot`` (dg's displayed form) or any other
    malformed name exempts no flow, since a flow names its agents ``team1:bot``. An
    ``unless`` or a list of the wrong type is the schema's to refuse."""
    unless = rule.get("unless") if isinstance(rule, dict) else None
    agents = unless.get("processing_agents") if isinstance(unless, dict) else None
    if not isinstance(agents, list):
        return []
    return [
        f"{where}.unless.processing_agents[{j}]: {_clip(name, 200)!r} is not an agent name ({AGENT_NAME_FORM}), "
        "so it exempts no flow: a flow names its agents so (team1:bot)"
        for j, name in enumerate(agents)
        if not agent_name_ok(name)
    ]


def _check_rule(rule: Any, i: int, write_scope: tuple[str, str], *, stored: bool = False) -> list[str]:
    where = f"rules[{i}]"
    if not isinstance(rule, dict):
        return [f"{where}: a rule is an object"]
    errors = []
    if not isinstance(rule.get("rule_id"), str) or not _RULE_ID.fullmatch(rule["rule_id"]):
        errors.append(f"{where}: rule_id is 1 to {MAX_RULE_ID} letters, digits, '.', '_' or '-'")
    if not _nonempty_str(rule.get("source_text")):
        errors.append(f"{where}: source_text, the sentence verbatim, is required")
    elif not stored and len(rule["source_text"]) > MAX_SOURCE_TEXT:
        errors.append(
            f"{where}: source_text is {len(rule['source_text'])} characters; a sentence is at most "
            f"{MAX_SOURCE_TEXT} (a verdict quotes it)"
        )
    if not has_a_condition(rule):
        errors.append(f"{where}: {NAMES_A_CONDITION}")
    errors.extend(rule_shape_errors(rule, where))
    if not stored:
        # New writes only: a stored rule naming one fires as it did (a placeholder beside a
        # real value is dead, a bad exemption exempts no one), so skipping it on read would
        # drop a restriction it enforces.
        errors.extend(placeholder_errors(rule, where))
        errors.extend(exempt_agent_errors(rule, where))
    agents = rule.get("processing_agents")
    if agents is None and "processing_agents" in rule and not stored:
        # An explicit null is no statement of the scope's agent (docs/written-rules.md, "An
        # agent's rules"): a new write leaves the field out instead (dg#433 review, 12). A stored
        # rule keeps being read as before: the composed rule's agents are the scope's either way.
        errors.append(f"{where}: processing_agents is set by an agent's scope, and names that agent only, not null")
    elif agents is not None:
        kind, name = write_scope
        if kind != AGENT or agents != [{"agent_name": name}]:
            errors.append(f"{where}: processing_agents is set by an agent's scope, and names that agent only")
    decision = rule.get("rule_decision")
    if not isinstance(decision, dict) or decision.get("enforcement_type") not in ENFORCEMENT_TYPES:
        errors.append(f"{where}: rule_decision.enforcement_type is one of {', '.join(ENFORCEMENT_TYPES)}")
    if isinstance(decision, dict) and decision.get("risk_level") not in (None, "", *RISK_LEVEL_ORDER):
        errors.append(
            f"{where}: rule_decision.risk_level is one of {', '.join(RISK_LEVEL_ORDER)}, or none "
            f"({DEFAULT_RISK_LEVEL}), not {_clip(decision['risk_level'], 64)!r}"
        )
    return errors


def _with_risk_level(rules: list[Any]) -> list[Any]:
    """A copy of checked *rules*, each decision with its risk level: :data:`DEFAULT_RISK_LEVEL`
    when it states none (missing, null or ``""``). ``""`` was kept, compiled and emitted, and
    OPA's client refuses a decision with an empty level: a block was undecided."""
    out = copy.deepcopy(rules)
    for rule in out:
        if rule["rule_decision"].get("risk_level") in (None, ""):
            rule["rule_decision"]["risk_level"] = DEFAULT_RISK_LEVEL
    return out


#: Why :func:`check_write` refuses a string that holds NUL (U+0000) or a lone surrogate
#: (U+D800 to U+DFFF): Postgres stores neither, in a TEXT column (the policy's name and
#: version, the writer) nor in a JSONB one (the rules and the unclear sentences), and
#: UTF-8 has no form for a surrogate. Refused by the check, so both stores refuse the same
#: writes with a :class:`WriteRefused`, never a database error.
UNSTORABLE = "holds a character the store cannot keep (NUL, U+0000, or a lone surrogate, U+D800 to U+DFFF)"


def unstorable(value: Any, path: str) -> list[str]:
    """The paths below *path* of every string in *value* (a key or a value, at any depth)
    that holds a character the store cannot keep (:data:`UNSTORABLE`)."""
    if isinstance(value, str):
        return [] if is_text(value) else [path]
    if isinstance(value, dict):
        out = []
        for key, child in value.items():
            if isinstance(key, str) and not is_text(key):
                out.append(f"{path} (a key)")
            # The path names the key with the characters it cannot keep as "?", so the
            # reason itself is always storable and printable.
            segment = SURROGATE_OR_NUL.sub("?", str(key)[:64])
            out.extend(unstorable(child, f"{path}.{segment}"))
        return out
    if isinstance(value, list):
        return [p for i, child in enumerate(value) for p in unstorable(child, f"{path}[{i}]")]
    return []


def check_scope(scope_kind: Any, agent_name: Any = "") -> None:
    """:class:`WriteRefused` unless *scope_kind* is :data:`ORGANISATION` with no agent name,
    or :data:`AGENT` with one: what the Postgres table's CHECKs hold a stored write to
    (``scope_kind IN ('organisation', 'agent')``, ``(scope_kind = 'organisation') =
    (agent_name = '')``), and the memory store holds its writes to the same."""
    if scope_kind not in (ORGANISATION, AGENT):
        raise WriteRefused([f"scope_kind {scope_kind!r} is {ORGANISATION!r} or {AGENT!r}"])
    if scope_kind == ORGANISATION and agent_name != "":
        raise WriteRefused([f"the organisation's write names no agent, not {agent_name!r}"])
    if scope_kind == AGENT and (not isinstance(agent_name, str) or agent_name == ""):
        raise WriteRefused([f"an agent's write names its agent, not {agent_name!r}"])


def check_write(body: Any, *, scope_kind: str, agent_name: str = "", stored: bool = False) -> Write:
    """*body* as a :class:`Write` for the scope its path names, or
    :class:`WriteRefused` with every reason. Does not compile. The scope is
    :func:`check_scope`'s: the organisation, or one agent. A rule's risk level is one of
    the schema's (refused otherwise), or, when it states none (missing, null or ``""``),
    :data:`DEFAULT_RISK_LEVEL`, which the write keeps. A string anywhere in the write (the
    policy's name and version, the writer, the rules, the unclear sentences) that holds NUL
    or a lone surrogate is refused (:data:`UNSTORABLE`): Postgres stores neither.

    A rule's ``source_text`` is at most :data:`MAX_SOURCE_TEXT` characters in a new write, its
    conditions name no value no flow carries (:func:`placeholder_errors`), and each of its
    ``unless.processing_agents`` is an agent name (:func:`exempt_agent_errors`). *stored* is
    true when a store re-checks a row it already holds (:func:`check_stored`): those three are
    not applied, so a rule accepted before them keeps being read and enforced."""
    errors = []
    if scope_kind == AGENT and not agent_name_ok(agent_name):
        errors.append(f"agent name {_clip(agent_name, 200)!r} is not a name: {AGENT_NAME_FORM}")
    try:
        check_scope(scope_kind, agent_name)
    except WriteRefused as refused:
        raise WriteRefused([*errors, *refused.errors]) from None
    if not isinstance(body, dict):
        raise WriteRefused([*errors, "a write is an object"])
    extra = set(body) - {"policy", "scope", "writer", "rules", "unclear"}
    if extra:
        errors.append(f"unknown field(s): {', '.join(sorted(extra))}")
    policy = body.get("policy")
    if not (
        isinstance(policy, dict)
        and set(policy) == {"name", "version"}
        and all(_nonempty_str(v) for v in policy.values())
    ):
        errors.append('policy is {"name": …, "version": …}')
    expected = (
        {"kind": ORGANISATION} if scope_kind == ORGANISATION else {"kind": AGENT, "processing_agents": [agent_name]}
    )
    if body.get("scope") != expected:
        errors.append(f"scope must be {json.dumps(expected)}, as the path says")
    if not _nonempty_str(body.get("writer")):
        errors.append("writer names the system that writes")
    rules = body.get("rules")
    if not isinstance(rules, list):
        errors.append("rules is a list")
        rules = []
    unclear = body.get("unclear", [])
    if not isinstance(unclear, list) or not all(
        isinstance(u, dict) and set(u) == {"text", "reason"} and all(_nonempty_str(v) for v in u.values())
        for u in unclear
    ):
        errors.append('unclear is a list of {"text": …, "reason": …}')
    for i, rule in enumerate(rules):
        shape = _check_rule(rule, i, (scope_kind, agent_name), stored=stored)
        errors.extend(shape)
        # Every rule is held to the rule schema here too, its shape check's failures or not:
        # a shape error never hides a schema error, in another rule (dg#419 re-review, P3) or
        # in the same one (a missing source_text and an unknown regulatory tag: dg#420
        # review 3, 10). A field the shape check already refused is left out of the schema's
        # check (_schema_checkable), so it is named once.
        errors.extend(_rule_schema_reasons(rule, i, scope_kind, agent_name, checked=bool(shape), stored=stored))
    for field in ("policy", "writer", "rules", "unclear"):
        errors.extend(f"{path}: {UNSTORABLE}" for path in unstorable(body.get(field), field))
    ids = Counter(r["rule_id"] for r in rules if isinstance(r, dict) and isinstance(r.get("rule_id"), str))
    dupes = sorted(i for i, n in ids.items() if n > 1)
    if dupes:
        errors.append(f"rule_id given twice: {', '.join(dupes)}")
    if errors:
        raise WriteRefused(errors)
    # The Write owns all it holds: the rules are copied (_with_risk_level), the policy and
    # each unclear sentence are new dicts of strings, so a store keeps it with no copy.
    return Write(
        scope_kind,
        agent_name,
        dict(policy),
        body["writer"],
        _with_risk_level(rules),
        [dict(u) for u in unclear],
    )


def _rule_schema_reasons(
    rule: Any, i: int, scope_kind: str, agent_name: str, *, checked: bool = False, stored: bool = False
) -> list[str]:
    """Every way one rule fails ``$defs/rule``, keyed as compose keys it
    (:meth:`Write.keyed_rules`), each as ``rules/<i>/<field>: <message>``. *checked*: the rule
    failed its shape check, so only what that check took is held to the schema
    (:func:`_schema_checkable`; *stored* as :func:`check_write`'s); nothing for a rule that is
    not an object."""
    positions: list[int] | None = None
    if checked:
        positions_out: list[list[int]] = []
        rule = _schema_checkable(rule, stored=stored, positions=positions_out)
        if rule is None:
            return []
        positions = positions_out[0] if positions_out else None
    placeholder = Write(scope_kind, agent_name, {"name": "-", "version": "-"}, "-", _with_risk_level([rule]), [])
    reasons = []
    for error in rule_schema_errors(placeholder.keyed_rules()[0]):
        path = "/".join(str(p) for p in _submitted_path(list(error.absolute_path), positions))
        reasons.append(f"rules/{i}{'/' + path if path else ''}: {error.message}")
    return reasons


def _submitted_path(path: list[Any], positions: list[int] | None) -> list[Any]:
    """*path*, a schema error's in the rule :func:`_schema_checkable` made, with the index of
    a ``data_items`` entity put back to the entity's index as submitted (*positions*, the
    submitted index of each entity kept), so an entity left out never moves it."""
    if positions is not None and len(path) >= 4 and path[:3] == ["data_items", 0, "entities"]:
        k = path[3]
        if isinstance(k, int) and 0 <= k < len(positions):
            return [*path[:3], positions[k], *path[4:]]
    return path


def _schema_checkable(
    rule: Any, *, stored: bool = False, positions: list[list[int]] | None = None
) -> dict[str, Any] | None:
    """What of *rule*, which failed its shape check (:func:`_check_rule`), the rule schema can
    still check: its fields of :data:`RULE_FIELDS`, each one the shape check refused left out
    (a condition field its shape refuses, the agents a scope sets) or put in a form the schema
    takes (a rule id, a sentence, an enforcement type or a risk level the shape check refused),
    so each problem is named once, by the check that found it. ``None`` for a rule that is not
    an object. *stored* is :func:`check_write`'s: a stored rule's exempt agents are not held to
    :func:`exempt_agent_errors`, so the schema checks them all. When the ``data_items`` entry's
    entities are cut to their categories, the submitted index of each one kept is appended,
    as one list, to *positions*."""
    if not isinstance(rule, dict):
        return None
    out = {k: copy.deepcopy(v) for k, v in rule.items() if k in RULE_FIELDS and k != "processing_agents"}
    if not isinstance(out.get("rule_id"), str) or not _RULE_ID.fullmatch(out["rule_id"]):
        out["rule_id"] = "x"
    if not _nonempty_str(out.get("source_text")):
        out["source_text"] = "-"
    decision = out.get("rule_decision")
    decision = dict(decision) if isinstance(decision, dict) else {}
    if decision.get("enforcement_type") not in ENFORCEMENT_TYPES:
        decision["enforcement_type"] = "block"
    if decision.get("risk_level") not in (None, "", *RISK_LEVEL_ORDER):
        del decision["risk_level"]
    out["rule_decision"] = decision
    unless = out.get("unless")
    if not stored and isinstance(unless, dict) and isinstance(unless.get("processing_agents"), list):
        # The exempt agents the write check refused (exempt_agent_errors) are left out, so an
        # empty or non-string name is named once, by that check.
        good = [a for a in unless["processing_agents"] if agent_name_ok(a)]
        if len(good) != len(unless["processing_agents"]):
            unless = {k: v for k, v in unless.items() if k != "processing_agents"}
            if good:
                unless["processing_agents"] = good
            if unless:
                out["unless"] = unless
            else:
                del out["unless"]
    for field in ("data_items", "data_destinations", "data_lineage"):
        if field in out and rule_shape_errors({field: out[field]}, empty_lists=False):
            # The fields of a condition the shape check recognizes are kept, so an unknown
            # member never hides an invalid value beside it (dg#420 review 4, 10); a
            # condition with nothing recognizable left is left out.
            kept_positions: list[list[int]] = []
            kept = _recognized(field, out[field], kept_positions)
            if kept is None or rule_shape_errors({field: _one_entity(field, kept)}, empty_lists=False):
                del out[field]
            else:
                out[field] = kept
                if positions is not None:
                    positions += kept_positions
    return out


def _one_entity(field: str, kept: Any) -> Any:
    """*kept* (:func:`_recognized`'s) as the shape check is asked about it: a ``data_items``
    entry's entities, each one naming only a category, cut to the first, since the schema
    checks every entity's category while the shape check already named their count."""
    if field != "data_items" or not isinstance(kept, list) or len(kept) != 1:
        return kept
    entities = kept[0].get("entities") if isinstance(kept[0], dict) else None
    if not isinstance(entities, list) or len(entities) < 2:
        return kept
    return [{**kept[0], "entities": entities[:1]}]


def _recognized(field: str, value: Any, positions: list[list[int]] | None = None) -> Any:
    """What of a condition *field*'s *value* the shape check (:func:`rule_shape_errors`)
    recognizes: a one-entry ``data_items`` or ``data_destinations`` with only its known
    members (an item's malformed ``entities`` cut to each entity's ``category``, or left
    out when none names one), a ``data_lineage`` with only its
    ``transformations``; ``None`` when nothing recognizable is left. When an item's entities
    are cut, the submitted index of each one kept is appended, as one list, to *positions*."""
    if field == "data_lineage":
        if isinstance(value, dict) and "transformations" in value:
            return {"transformations": value["transformations"]}
        return None
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        return None
    known = ITEM_FIELDS if field == "data_items" else DEST_FIELDS
    entry = {k: v for k, v in value[0].items() if k in known}
    if field == "data_items" and "entities" in entry and rule_shape_errors({field: [entry]}, empty_lists=False):
        # Each entity's category is kept beside an unknown member of the entity (dg#420
        # review 5, 14) and beside a second entity (dg#433 review, 13), so an invalid category
        # is named too; entities with none naming a category are left out.
        entities = entry["entities"]
        kept = (
            [i for i, e in enumerate(entities) if isinstance(e, dict) and "category" in e]
            if isinstance(entities, list)
            else []
        )
        if kept:
            entry["entities"] = [{"category": entities[i]["category"]} for i in kept]
            if positions is not None:
                positions.append(kept)
        else:
            del entry["entities"]
    return [entry] if entry else None


@dataclasses.dataclass(frozen=True)
class StoredRead:
    """What :func:`check_stored` made of one stored write: the :class:`Write` it enforces
    (``None`` when the write itself is refused), and the ids of the rules it skipped."""

    write: Write | None
    skipped: tuple[Any, ...] = ()
    #: Whether every refusal the read met is the row's own, the same on every read of the
    #: same row in the same envelope (:func:`_settled`): ``False`` when one may have been
    #: transient (a ``MemoryError``, an ``OSError``, a ``RecursionError``, ...), so the read
    #: may differ next time.
    settled: bool = True

    @property
    def complete(self) -> bool:
        """Whether the whole write passed: a write, and no rule skipped."""
        return self.write is not None and not self.skipped

    @property
    def keepable(self) -> bool:
        """Whether a store may keep this read by the row's and the envelope's hash, and not
        check (nor log) the row again: a write (whole, or with rules skipped), every skip
        :attr:`settled`. A refusal of the whole write is never kept, and neither is a read
        with a skip that may have been transient: keeping it would leave that rule out of
        enforcement until the row changed."""
        return self.write is not None and self.settled


#: What a row's own refusal raises, the same on every read of the same row in the same
#: envelope: the write check's and the compiler's (WriteRefused, ValueError,
#: NotImplementedError), and what a malformed row's shape raises on its way through them.
_ROW_REFUSALS = (WriteRefused, ValueError, TypeError, KeyError, IndexError, AttributeError, NotImplementedError)


def _settled(exc: BaseException) -> bool:
    """Whether *exc* is a row's own refusal (:data:`_ROW_REFUSALS`), not one that may be
    transient (a ``MemoryError``, an ``OSError``, a ``RecursionError``)."""
    return isinstance(exc, _ROW_REFUSALS) or isinstance(exc, jsonschema.ValidationError)


def read_stored(
    scope_kind: Any,
    agent_name: Any,
    policy: Any,
    writer: Any,
    rules: Any,
    unclear: Any,
    *,
    source: catalog.Source = None,
    catalogue: dict[str, Any] | None = None,
) -> Write | None:
    """The :class:`Write` :func:`check_stored` keeps of one stored write: its valid rules,
    or ``None`` when the write itself is refused."""
    return check_stored(
        scope_kind, agent_name, policy, writer, rules, unclear, source=source, catalogue=catalogue
    ).write


def check_stored(
    scope_kind: Any,
    agent_name: Any,
    policy: Any,
    writer: Any,
    rules: Any,
    unclear: Any,
    *,
    source: catalog.Source = None,
    catalogue: dict[str, Any] | None = None,
) -> StoredRead:
    """One stored write as a store reads it, held to :func:`check_write` (and so to
    :func:`check_scope`) as if it were written today (but for the ``source_text`` cap,
    :data:`MAX_SOURCE_TEXT`, which holds new writes only: ``stored=True``), and compiled on
    its own against the rule schema (:func:`compiles_alone`, in the envelope of the
    catalogue at *source*, the store's ``rules_source``: what :func:`compose` composes
    with), fail closed on each rule:

    - a write that passes whole is kept whole;
    - else each rule is checked alone, in the write (:func:`check_write`, then ``$defs/rule``
      with the cached rule validator), and the rules kept compiled once, together; only
      when that compile fails is each compiled alone, as before, to find which: a rule that fails
      (stored before the check, or by another writer of the table) is skipped, the others
      are kept and enforced (a rule id given twice is kept the first time). The skip is
      logged at error, naming the scope and the rule ids only. A write whose every rule
      fails is, for the organisation, ``None``: absent, so the shipped catalogue applies,
      as before the organisation wrote (fail closed: no rules at all would enforce less);
      for an agent, a :class:`Write` with no rules (the organisation's still apply). Both
      are logged at error;
    - a write that fails without its rules (its policy, writer, scope or unclear sentences,
      or rules that are not a list) is ``None``, absent (for the organisation, the shipped
      catalogue applies), logged at error.

    The read is :attr:`StoredRead.settled` when every refusal it met is the row's own
    (:data:`_ROW_REFUSALS`), the same on the next read of the same row in the same
    envelope; a store keeps only such a read (:attr:`StoredRead.keepable`), so it logs
    the skip once per distinct row and envelope, and checks again a read whose skip may
    have been transient.

    A rule skipped is never enforced, and never blocks another scope's replace:
    :func:`check_write` holds a rule to the subset of fields from text, not to the whole
    schema (an ``unless`` or a list entry of the wrong type passes it), and such a rule
    would fail the whole policy's compile.

    *catalogue* is the catalogue already loaded from *source*, when the caller has it (a
    store that keys its cache on the envelope checks against the very one it keyed on).
    The catalogue is read before the row is checked, outside the refusal: a catalogue that
    cannot be read now (:class:`~sentry.data_rules.catalog.CatalogUnavailable`, an
    ``OSError``, a file caught mid-rewrite) is raised, never taken as the row's refusal, so
    a transient failure fails the read loudly rather than dropping the row's rules."""
    if catalogue is None:
        catalogue = catalog.load_rules_source(source)
    if scope_kind == ORGANISATION:
        scope: Any = {"kind": ORGANISATION}
    else:
        scope = {"kind": scope_kind, "processing_agents": [agent_name]}
    body = {"policy": policy, "scope": scope, "writer": writer, "rules": rules, "unclear": unclear}
    # Anything a malformed row raises on its way through the check or the compiler, not
    # only WriteRefused, refuses that row or rule: fail closed on it, never on every scope.
    try:
        whole = check_write(body, scope_kind=scope_kind, agent_name=agent_name, stored=True)
        _compile_alone(whole, catalogue)
        return StoredRead(whole)
    except Exception:  # noqa: BLE001 - some rule, or the write itself, is refused: see which
        pass
    ids = tuple(r.get("rule_id") for r in rules if isinstance(r, dict)) if isinstance(rules, list) else ()
    where = (_clip(scope_kind), _clip(agent_name))
    try:
        if not isinstance(rules, list):
            raise WriteRefused(["rules is a list"])
        bare = check_write({**body, "rules": []}, scope_kind=scope_kind, agent_name=agent_name, stored=True)
    except Exception:  # noqa: BLE001
        log.error(
            "written rules: stored write of scope %r agent %r (rule ids %s) fails the write check; ignored",
            *where,
            _ids(ids),
        )
        return StoredRead(None, ids)

    # Each rule's write check, made once (the Write of it alone, or what the check raised):
    # the fallback below holds the same rules to the same check, and reuses it.
    checked: dict[int, Write | Exception] = {}

    def check(index: int, rule: Any) -> Write:
        if index not in checked:
            try:
                checked[index] = check_write(
                    {**body, "rules": [rule]}, scope_kind=scope_kind, agent_name=agent_name, stored=True
                )
            except Exception as exc:  # noqa: BLE001 - raised again, as the check raised it
                checked[index] = exc
        result = checked[index]
        if isinstance(result, Exception):
            raise result
        return result

    def each(alone: Any) -> tuple[list[dict[str, Any]], list[Any], bool]:
        """The rules kept, the ids skipped, and whether every skip is settled, with each
        rule held to the write check and then to *alone*."""
        kept: list[dict[str, Any]] = []
        skipped: list[Any] = []
        settled = True
        for index, rule in enumerate(rules):
            rule_id = rule.get("rule_id") if isinstance(rule, dict) else None
            try:
                if any(k["rule_id"] == rule_id for k in kept):
                    raise WriteRefused([f"rule_id given twice: {rule_id}"])
                one = check(index, rule)
                alone(one)
            except Exception as exc:  # noqa: BLE001
                skipped.append(rule_id)
                settled = settled and _settled(exc)
                continue
            kept.append(one.rules[0])
        return kept, skipped, settled

    # Each rule is validated alone against $defs/rule (the cached rule validator: no envelope
    # copied, no whole policy validated per rule), and the kept rules compiled once,
    # together. Should that compile fail (a rule the schema takes that does not compile,
    # say), each rule is compiled alone in the envelope, as before, to find which: the rules
    # kept, the ids skipped and the read's settledness are the same either way.
    kept, skipped, settled = each(_validate_rule)
    write = dataclasses.replace(bare, rules=kept)
    if kept:
        try:
            _compile_alone(write, catalogue)
        except Exception:  # noqa: BLE001 - some rule does not compile: compile each alone
            kept, skipped, settled = each(lambda one: _compile_alone(one, catalogue))
            write = dataclasses.replace(bare, rules=kept)
            if kept:
                try:
                    _compile_alone(write, catalogue)
                except Exception as exc:  # noqa: BLE001 - each compiled alone, not together: none is kept
                    skipped, kept = list(ids), []
                    write = bare
                    settled = settled and _settled(exc)
    if kept:
        log.error(
            "written rules: stored write of scope %r agent %r: rule ids %s fail the write check; "
            "skipped, rule ids %s kept",
            *where,
            _ids(skipped),
            _ids(r["rule_id"] for r in kept),
        )
    elif scope_kind == ORGANISATION:
        # Fail closed: an organisation write with no rule left counts as absent, so the
        # shipped catalogue applies, as before the organisation wrote. No rules at all would
        # enforce less than that.
        log.error(
            "written rules: stored write of scope %r agent %r: every rule (rule ids %s) fails the write check; "
            "ignored, the shipped catalogue applies",
            *where,
            _ids(skipped),
        )
        return StoredRead(None, tuple(skipped), settled)
    else:
        log.error(
            "written rules: stored write of scope %r agent %r: every rule (rule ids %s) fails the write check; "
            "the agent has no rules of its own",
            *where,
            _ids(skipped),
        )
    return StoredRead(write, tuple(skipped), settled)


def _ids(ids: Iterable[Any]) -> str:
    """Rule ids for a log line, each clipped (:func:`_clip`), or ``none``."""
    return ", ".join(repr(_clip(i)) for i in ids) or "none"


def compiles_alone(write: Write, *, source: catalog.Source = None) -> None:
    """:class:`WriteRefused` unless *write*'s rules, keyed as compose keys them and alone in
    the envelope of the catalogue at *source* (the shipped one by default; a store passes its
    ``rules_source``, so the row is compiled in the envelope :func:`compose` uses), pass the
    rule schema and compile."""
    _compile_alone(write, catalog.load_rules_source(source))


def _validate_rule(write: Write) -> None:
    """:class:`WriteRefused` unless *write*'s one rule, keyed as compose keys it, passes
    ``$defs/rule`` of the rule schema (:func:`~sentry.data_rules.rego.validate_rule`): what
    the whole policy's validation holds each of its rules to."""
    try:
        validate_rule(write.keyed_rules()[0])
    except jsonschema.ValidationError as exc:
        path = "/".join(str(p) for p in exc.absolute_path)
        raise WriteRefused([f"rules/0{'/' + path if path else ''}: {exc.message}"]) from exc


def _compile_alone(write: Write, catalogue: dict[str, Any]) -> None:
    """:func:`compiles_alone` in the envelope of *catalogue*, already loaded."""
    policy = {key: None if key == "rules" else copy.deepcopy(value) for key, value in catalogue.items()}
    policy["rules"] = write.keyed_rules()
    compile_composed(policy)


def _clip(value: Any, limit: int = MAX_AGENT_NAME) -> Any:
    """*value* for a log line: a string cut to *limit* characters, anything else as it is
    when it is a scalar, else its type's name."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "..."
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return type(value).__name__


def composed_version(org_version: str, agents: list[Write]) -> str:
    """The version of the policy composed from the organisation's version (its
    ``name@version``, or the catalogue's ``version`` while none is written) and every
    agent's write: *org_version* alone with no agent's, else
    ``<org_version>+agents:<digest>``, the digest the first 16 hex digits of the SHA-256 of
    each agent's ``[agent, name, version]`` in name order (compact JSON). Deterministic and
    bounded whatever the agents: one agent's new version changes it, the same writes give
    the same one on every replica. The compiled policy states it in every decision
    (``policy_version``)."""
    if not agents:
        return org_version
    stated = [[a.agent_name, a.policy["name"], a.policy["version"]] for a in sorted(agents, key=lambda w: w.agent_name)]
    digest = hashlib.sha256(json.dumps(stated, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    return f"{org_version}+agents:{digest[:16]}"


def compose(org: Write | None, agents: list[Write], *, source: catalog.Source = None) -> dict[str, Any]:
    """The whole policy dg enforces: the organisation's rules (the catalogue's until
    one is written) and every agent's, agents in name order. Its ``version`` is
    :func:`composed_version`'s: the organisation's ``name@version`` (the catalogue's
    ``version`` until one is written), and a digest of every agent's.

    The envelope, and the organisation's rules while none is written, come from the
    catalogue at *source* (:func:`catalog.load_rules_source`; the shipped one by
    default). Its ``rule_combining_mode`` is the catalogue's only while nothing is written:
    once the organisation or any agent has written, it is :data:`WRITTEN_COMBINING_MODE`
    (``most_restrictive``), whatever the catalogue says. Under ``first_fires`` an earlier
    rule's mask would win over a later agent's block; the written-policy contract has the
    most restrictive outcome win.

    The catalogue is an operator's: one that states a rule's origin other than ``operator``
    is refused (:func:`catalog.check_operator_catalogue`, ``jsonschema.ValidationError``),
    whatever *source* is, so a written rule's origin is only ever the one
    :meth:`Write.keyed_rules` sets."""
    catalogue = catalog.load_rules_source(source)
    catalog.check_operator_catalogue(catalogue)
    # The envelope is copied; the catalogue's rules only when they are the organisation's,
    # never when a written organisation replaces them.
    # (The rules' place is kept, so the policy's keys are in the catalogue's order.)
    policy = {key: None if key == "rules" else copy.deepcopy(value) for key, value in catalogue.items()}
    rules = org.keyed_rules() if org is not None else copy.deepcopy(catalogue["rules"])
    for agent in sorted(agents, key=lambda w: w.agent_name):
        rules.extend(agent.keyed_rules())  # one list, grown: never rebuilt per agent
    policy["rules"] = rules
    if org is not None or agents:
        policy["rule_combining_mode"] = WRITTEN_COMBINING_MODE
    org_version = f"{org.policy['name']}@{org.policy['version']}" if org is not None else policy["version"]
    policy["version"] = composed_version(org_version, agents)
    return policy


def compile_composed(policy: dict[str, Any], *, collisions: bool = True) -> str:
    """Compile with dg's compiler, after the schema check; a failure is the write's
    refusal. A policy that fails the schema is refused with every error, each by its path
    (``rules/<i>/<field>: <message>``; :func:`~sentry.data_rules.rego.schema_errors`), not
    only the first: every invalid rule of a write is named in one refusal.

    A written rule whose key is also another rule's id (an operator's catalogue naming a rule
    ``agent/<agent>/<id>``, say, while that agent writes ``<id>``) is refused too
    (:func:`_collisions`): one id would name two rules of two origins, and a decision could not
    say which fired. Fail closed and explicit: the write is refused, naming the id; a stored
    policy that collides with a catalogue changed since is not composed (its store's read
    raises the refusal), so OPA keeps the policy it serves. With *collisions* false that check is
    skipped: :func:`write_refusals` of a write whose agent is not known, whose keys are not its own."""
    errors = schema_errors(policy) + (_collisions(policy) if collisions else [])
    if errors:
        raise WriteRefused([e if isinstance(e, str) else _schema_reason(e) for e in errors])
    try:
        return compile_policy(policy, validate=False)
    except (NotImplementedError, ValueError) as exc:
        raise WriteRefused([str(exc)]) from exc


def _collisions(policy: Any) -> list[str]:
    """Why *policy* names one id for a written rule and another rule: each such id once, in
    order. Operator rules sharing an id among themselves are the catalogue's own (compiled as
    before)."""
    rules = policy.get("rules") if isinstance(policy, dict) else None
    if not isinstance(rules, list):
        return []
    seen: dict[str, list[Any]] = {}
    for rule in rules:
        if isinstance(rule, dict) and isinstance(rule.get("rule_id"), str):
            seen.setdefault(rule["rule_id"], []).append(rule.get("rule_origin", ORIGIN_OPERATOR))
    return [
        f"rule id {_clip(rule_id, 300)!r} names a written rule and an operator's rule: rename the operator's rule "
        "in the catalogue, or write the rule under another id"
        for rule_id, origins in seen.items()
        if len(origins) > 1 and ORIGIN_WRITTEN in origins
    ]


def _schema_reason(error: jsonschema.ValidationError) -> str:
    """A schema error as a write's reason: its path in the policy, and its message."""
    path = "/".join(str(p) for p in error.absolute_path)
    return f"{path or 'policy'}: {error.message}"


def stored_write(org: Write | None, agents: Iterable[Write], scope_kind: str, agent_name: str = "") -> Write | None:
    """The write of one scope among *org* and *agents*: the organisation's, or the agent's
    by name; ``None`` when none is written. The one lookup both stores' and
    :meth:`ComposedPolicy.stored` read. The scope is :func:`check_scope`'s, as a write's
    is: any other (an unknown kind, an agent with no name) is :class:`WriteRefused`,
    never read as an agent's."""
    check_scope(scope_kind, agent_name)
    if scope_kind == ORGANISATION:
        return org
    return next((a for a in agents if a.agent_name == agent_name), None)


def replace_scope(org: Write | None, agents: list[Write], new: Write) -> tuple[Write | None, list[Write]]:
    """*org* and *agents* with *new* in place of its scope's write."""
    if new.scope_kind == ORGANISATION:
        return new, list(agents)
    return org, [a for a in agents if a.agent_name != new.agent_name] + [new]


@dataclasses.dataclass(frozen=True)
class ComposedPolicy:
    """The policy composed from the organisation's write and every agent's, compiled.

    What OPA serves is :attr:`rego`; :meth:`sentences` maps the rules OPA says fired to
    their sentences without reading a store."""

    organisation: Write | None
    agents: tuple[Write, ...]  # in name order
    policy: dict[str, Any]
    rego: str

    @functools.cached_property
    def _sentence_of(self) -> dict[str, str]:
        # Each rule's key and sentence, read as written: no rule is copied (keyed_rules
        # copies each to key it, and keys it as prefix + rule_id with the sentence).
        writes = ([self.organisation] if self.organisation else []) + list(self.agents)
        return {w.prefix + r["rule_id"]: r["source_text"] for w in writes for r in w.rules}

    def sentences(self, triggered_rule_ids: list[str]) -> list[str]:
        """The sentences of the written rules among *triggered_rule_ids*, in their order,
        each once; shipped rules have none (dg's ``written.sentences``)."""
        text = self._sentence_of
        return list(dict.fromkeys(text[k] for k in triggered_rule_ids if k in text))

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        """The write of one scope, or ``None`` when none is written (:func:`stored_write`)."""
        return stored_write(self.organisation, self.agents, scope_kind, agent_name)


def compose_policy(org: Write | None, agents: list[Write], *, source: catalog.Source = None) -> ComposedPolicy:
    """:func:`compose`, then :func:`compile_composed`; :class:`WriteRefused` when the
    policy does not compile."""
    policy = compose(org, agents, source=source)
    rego = compile_composed(policy)
    return ComposedPolicy(org, tuple(sorted(agents, key=lambda w: w.agent_name)), policy, rego)


def _well_formed_write(body: Any, scope_kind: str, agent_name: str) -> Write | None:
    """The :class:`Write` of *body*'s rules that pass the write check on their own (shape, schema,
    storable, an id given once), in a scope :func:`check_write` takes; ``None`` when there is no
    such rule or scope. The policy is *body*'s when it is one, else a placeholder: only the rules
    are composed (:func:`write_refusals`)."""
    try:
        check_scope(scope_kind, agent_name)
    except WriteRefused:
        return None
    if scope_kind == AGENT and not agent_name_ok(agent_name):
        return None
    rules = body.get("rules") if isinstance(body, dict) else None
    if not isinstance(rules, list):
        return None
    ids = Counter(r["rule_id"] for r in rules if isinstance(r, dict) and isinstance(r.get("rule_id"), str))
    good = [
        rule
        for i, rule in enumerate(rules)
        if isinstance(rule, dict)
        # Only a string id (dg#433 review 3): an array-valued one is unhashable, and the write check names it.
        and isinstance(rule.get("rule_id"), str)
        and ids.get(rule["rule_id"]) == 1
        and not _check_rule(rule, i, (scope_kind, agent_name))
        and not _rule_schema_reasons(rule, i, scope_kind, agent_name)
        and not unstorable(rule, "rule")
    ]
    if not good:
        return None
    policy = body.get("policy")
    if not (
        isinstance(policy, dict)
        and set(policy) == {"name", "version"}
        and all(_nonempty_str(v) and is_text(v) for v in policy.values())
    ):
        policy = {"name": "-", "version": "-"}
    return Write(scope_kind, agent_name, dict(policy), "-", _with_risk_level(good), [])


def write_refusals(
    body: Any,
    *,
    scope_kind: str,
    agent_name: str = "",
    stored: Callable[[], tuple[Write | None, list[Write]]],
    source: catalog.Source = None,
    scope_known: bool = True,
) -> list[str]:
    """Every reason a store refuses *body* as its scope's write, nothing composed into what is
    stored and nothing kept: :func:`check_write`'s, and then the compile stage's
    (:func:`compose_policy`: a rule id that names a written rule and an operator's,
    :func:`_collisions`, or another reason the composed policy does not compile) for the rules
    that pass the write check, composed in place of the scope's write with the writes
    *stored* returns (the organisation's, every agent's) and the catalogue at *source*. So one
    refusal names a rule's shape error and another rule's clash with the catalogue (dg overnight
    r3, 2), not the second only once the first is fixed.

    *scope_known* false: the caller checks *body* under a stand-in agent, its own one not being
    known (dg's refused path, dg#433 review 3). The compile stage then runs only the checks that do
    not depend on the scope: the rules alone, with the catalogue, and no clash of their keys with
    another rule's id (a key made from a stand-in names no rule the request named); the stored
    writes are not read.

    The compile stage is best effort: when the stored writes or the catalogue cannot be read
    (or composing fails other than by a :class:`WriteRefused`), only the write check's reasons
    are returned, logged by type. Empty when the write would be taken."""
    try:
        check_write(body, scope_kind=scope_kind, agent_name=agent_name)
        errors: list[str] = []
    except WriteRefused as refused:
        errors = list(refused.errors)
    new = _well_formed_write(body, scope_kind, agent_name)
    if new is None:
        return errors
    try:
        if scope_known:
            compose_policy(*replace_scope(*stored(), new), source=source)
        else:
            compile_composed(compose(None, [new], source=source), collisions=False)
    except WriteRefused as refused:
        errors += [e for e in refused.errors if e not in errors]
    except Exception as exc:
        log.warning(
            "written rules: a refused write's rules could not be composed (%s): its compile-stage "
            "reasons are not named",
            type(exc).__name__,
        )
    return errors
