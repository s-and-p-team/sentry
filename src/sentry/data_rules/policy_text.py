"""Checking a policy split's output against the reviewed scenarios (dg issue #394), moved
from dg's ``data_governance.risk.rules.policy_text``.

The scenarios are ``tests/fixtures/policy_text/scenarios.json``;
how a split's output is compared with them is dg's docs/policy-text-rules.md,
section 5. This module is that comparison, and the caller's rule for dg's
decision (section 4), so the split's own tests can run the same checks dg's
do. Standard library only: it can be vendored as one file.

Interface::

    result = check_output(scenario, output)
    result.ok        # bool
    result.problems  # list[str], empty when ok

*scenario* is one entry of the fixture's ``scenarios``; *output* is what the
split produced for its text, shaped as dg's rules write
(``{"scope": {...}, "rules": [...], "unclear": [{"text", "reason"}], ...}``). Its
``scope`` must be the scenario's (an agent's scenario submitted as the organisation's
fails), and each rule is held to the shape the write takes (at most one data item, one
destination and one entity category, each an object: every entry is read, not only the
first). It may also carry ``"elsewhere": [{"text", "to"}]`` for sentences it sent
to another component
(an access-control sentence to aiac). :func:`check_all` runs a whole fixture;
``python -m sentry.data_rules.policy_text <fixture> <outputs>``
prints a line per scenario, where *outputs* maps each scenario id to its
output.

:func:`caller_verdict` is the caller's rule in the first version: refuse a
block and the four outcomes dg does not carry out yet, naming the outcome.
"""

from __future__ import annotations

import dataclasses
import itertools
import json
import sys
from pathlib import Path
from typing import Any

from sentry.severity import PERMISSIVE_ENFORCEMENT

__all__ = [
    "MatchResult",
    "normal_form",
    "merge",
    "shape_problems",
    "check_rules",
    "check_scope",
    "scope_problems",
    "check_unclear",
    "check_elsewhere",
    "check_output",
    "check_all",
    "load_fixture",
    "caller_verdict",
    "SOFT_OUTCOMES",
    "REFUSED_OUTCOMES",
]

# What the caller refuses in the first version besides a block, and how it
# names each (docs/policy-text-rules.md section 4).
SOFT_OUTCOMES = {
    "mask": "the policy asks to mask",
    "redact": "the policy asks to redact",
    "require_approval": "the policy asks to require approval",
    "escalate": "the policy asks to escalate",
}

# Every restrictive outcome but a block (sentry.severity.RESTRICTIVE_ENFORCEMENT), each
# with its note: the four soft outcomes of the contract, and the other restrictive types
# of dg's vocabulary, which no rule from text asks for but a catalogue may.
REFUSED_OUTCOMES = {
    **SOFT_OUTCOMES,
    "quarantine": "the policy asks to quarantine",
    "anonymize": "the policy asks to anonymize",
    "encrypt": "the policy asks to encrypt",
}

_DATA_FIELDS = ("regulatory_tags", "list_of_entities", "classification_level", "entity_category")
_DEST_FIELDS = ("types", "categories", "trust_level", "trust_level_category", "event_type")
_LIST_FIELDS = ("regulatory_tags", "list_of_entities", "types", "categories", "transformations")
_RULE_FIELDS = ("source_text", "processing_agents", "unless", "transformations", "enforcement_type")
_ABSENT = {"absent": True}


@dataclasses.dataclass(frozen=True)
class MatchResult:
    ok: bool
    problems: list[str]


def _first(value: Any) -> dict[str, Any]:
    return value[0] if isinstance(value, list) and value and isinstance(value[0], dict) else {}


def _at_most_one_object(rule: dict[str, Any], field: str, where: str) -> list[str]:
    """Why *rule*'s ``data_items`` or ``data_destinations`` is not what the write takes
    (``written.check_write``): absent, or a list of at most one entry, each an object."""
    if field not in rule:
        return []
    value = rule[field]
    if not isinstance(value, list):
        return [f"{where}.{field} is not a list"]
    problems = [
        f"{where}.{field}[{i}] is not an object" for i, entry in enumerate(value) if not isinstance(entry, dict)
    ]
    if len(value) > 1:
        problems.append(f"{where}.{field} has {len(value)} entries; a rule written from text has at most one")
    return problems


def _one_category(entities: Any, where: str) -> list[str]:
    """Why a data item's ``entities`` is not what the write takes: absent (or null), or
    exactly one entry naming its category and nothing else."""
    if entities is None:
        return []
    if isinstance(entities, list) and len(entities) == 1 and isinstance(entities[0], dict):
        if set(entities[0]) == {"category"}:
            return []
    return [f"{where} is one entry naming only a category, not {json.dumps(entities, default=repr)[:200]}"]


def shape_problems(rule: Any, where: str = "rule") -> list[str]:
    """Why *rule* is not shaped as the write takes a rule from text (``written.check_write``),
    every entry read: an object, whose ``data_items`` and ``data_destinations`` are each
    absent or a list of at most one object, and whose every data item's ``entities`` is
    absent or exactly one entry naming only a ``category`` (``[]`` fails, as the write
    refuses it). The comparison (:func:`normal_form`) reads the first entry; an entry past
    it, or one the write refuses, would otherwise go unchecked."""
    if not isinstance(rule, dict):
        return [f"{where} is not an object"]
    problems = _at_most_one_object(rule, "data_items", where)
    problems += _at_most_one_object(rule, "data_destinations", where)
    items = rule.get("data_items")
    for i, item in enumerate(items if isinstance(items, list) else []):
        if isinstance(item, dict):
            problems += _one_category(item.get("entities"), f"{where}.data_items[{i}].entities")
    return problems


def normal_form(rule: dict[str, Any], scope: dict[str, Any] | None = None) -> dict[str, Any]:
    """One rule as the record the comparison reads (contract section 5);
    a field the rule does not name is ``None``."""
    item = _first(rule.get("data_items"))
    dest = _first(rule.get("data_destinations"))
    agents = {a.get("agent_name") for a in rule.get("processing_agents") or [] if isinstance(a, dict)}
    agents |= set((scope or {}).get("processing_agents") or [])
    return {
        "source_text": rule.get("source_text"),
        "regulatory_tags": item.get("regulatory_tags"),
        "list_of_entities": item.get("list_of_entities"),
        "classification_level": item.get("classification_level"),
        "entity_category": _first(item.get("entities")).get("category"),
        "types": dest.get("data_destination_types"),
        "categories": dest.get("data_destination_categories"),
        "trust_level": dest.get("data_destination_trust_level"),
        "trust_level_category": dest.get("data_destination_trust_level_category"),
        "event_type": rule.get("event_type"),
        "transformations": (rule.get("data_lineage") or {}).get("transformations"),
        "processing_agents": sorted(a for a in agents if a) or None,
        "unless": rule.get("unless") or None,
        "enforcement_type": (rule.get("rule_decision") or {}).get("enforcement_type"),
    }


def merge(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge two records that differ in exactly one list field into one with
    the union of that list, until no two can be: a rule per alternative and
    one rule naming them all mean the same."""
    records = [dict(r) for r in records]
    changed = True
    while changed:
        changed = False
        for i, j in itertools.combinations(range(len(records)), 2):
            a, b = records[i], records[j]
            diff = [k for k in a if a[k] != b[k]]
            if len(diff) == 1 and diff[0] in _LIST_FIELDS and a[diff[0]] and b[diff[0]]:
                a[diff[0]] = sorted(set(a[diff[0]]) | set(b[diff[0]]))
                del records[j]
                changed = True
                break
    return records


def _holds(constraint: dict[str, Any], value: Any) -> bool:
    if constraint.get("absent"):
        return value is None
    if constraint.get("optional") and value is None:
        return True
    if "equals" in constraint:
        want = constraint["equals"]
        if isinstance(want, list) and isinstance(value, list):
            return sorted(map(json.dumps, want)) == sorted(map(json.dumps, value))
        return value == want
    if value is None:
        return False
    values = set(value if isinstance(value, list) else [value])
    if "includes" in constraint and not set(constraint["includes"]) <= values:
        return False
    if "includes_any" in constraint and not set(constraint["includes_any"]) & values:
        return False
    return "within" not in constraint or values <= set(constraint["within"])


def _alternative_holds(alternatives: list[dict[str, Any]], record: dict[str, Any], fields: tuple[str, ...]) -> bool:
    return any(all(_holds(alt.get(f, _ABSENT), record[f]) for f in fields) for alt in alternatives)


def _rule_holds(expected: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Why *record* is not the expected rule; empty when it is."""
    why = [f"{f} is {record[f]!r}" for f in _RULE_FIELDS if not _holds(expected[f], record[f])]
    if not _alternative_holds(expected["data"], record, _DATA_FIELDS):
        why.append("the data is " + json.dumps({f: record[f] for f in _DATA_FIELDS if record[f] is not None}))
    if not _alternative_holds(expected["destination"], record, _DEST_FIELDS):
        why.append("the destination is " + json.dumps({f: record[f] for f in _DEST_FIELDS if record[f] is not None}))
    return why


def check_rules(scenario: dict[str, Any], rules: list[dict[str, Any]]) -> list[str]:
    """The split's rules against ``match.rules``: each held to the write's shape
    (:func:`shape_problems`), then merged, then paired one to one with the expected rules.
    The scenario's scope supplies an agent's rules their ``processing_agents``: an output
    submitted for another scope fails :func:`check_scope`."""
    if not isinstance(rules, list):
        return ["rules is not a list"]
    shape = [p for i, r in enumerate(rules) for p in shape_problems(r, f"rules[{i}]")]
    if shape:
        return shape
    records = merge([normal_form(r, scenario.get("scope")) for r in rules])
    expected = scenario["match"]["rules"]
    if len(records) != len(expected):
        return [f"{len(records)} rule(s) after merging, {len(expected)} expected"]
    for perm in itertools.permutations(records):
        if all(not _rule_holds(m, r) for m, r in zip(expected.values(), perm)):
            return []
    problems = []
    for rid, m in expected.items():
        reasons = [_rule_holds(m, r) for r in records]
        if all(reasons):
            closest = min(reasons, key=len)
            problems.append(f"no rule is expected rule {rid}: closest has {'; '.join(closest)}")
    return problems or ["the rules match one by one but not as a set"]


def check_unclear(scenario: dict[str, Any], unclear: list[dict[str, Any]]) -> list[str]:
    spec = scenario["match"]["unclear"]
    problems = []
    texts = []
    for entry in unclear:
        if not isinstance(entry, dict) or not str(entry.get("reason") or "").strip():
            problems.append(f"an unclear entry has no reason: {entry!r}")
        texts.append(entry.get("text") if isinstance(entry, dict) else None)
    for slot in spec["must_report"]:
        if not set(slot) & set(texts):
            problems.append(f"not reported: {slot[0]!r}")
    allowed = set(spec["may_report"]) | {t for slot in spec["must_report"] for t in slot}
    problems += [f"reported but not unclear: {t!r}" for t in texts if t not in allowed]
    return problems


def check_elsewhere(scenario: dict[str, Any], output: dict[str, Any]) -> list[str]:
    """A sentence another component takes must not be a dg rule nor unclear
    to dg; when the output says where it sent sentences, it must name it."""
    must = (scenario["match"].get("elsewhere") or {}).get("must_route") or []
    problems = []
    sent = output.get("elsewhere")
    for item in must:
        if any(r.get("source_text") == item["text"] for r in output.get("rules") or []):
            problems.append(f"written to dg, but it goes to {item['to']}: {item['text']!r}")
        if sent is not None and not any(s.get("text") == item["text"] and s.get("to") == item["to"] for s in sent):
            problems.append(f"not sent to {item['to']}: {item['text']!r}")
    return problems


def scope_problems(expected: Any, submitted: Any) -> list[str]:
    """The *submitted* scope against the *expected* one: the same, as the write's path holds
    it (an agent's sentence written for the organisation, or for another agent, fails; so
    does no scope at all). Empty when they are the same."""
    if submitted != expected:
        return [f"scope is {json.dumps(submitted)}, expected {json.dumps(expected)}"]
    return []


def check_scope(scenario: dict[str, Any], output: dict[str, Any]) -> list[str]:
    """The output's ``scope`` against the scenario's (:func:`scope_problems`)."""
    return scope_problems(scenario.get("scope"), output.get("scope"))


def check_output(scenario: dict[str, Any], output: dict[str, Any]) -> MatchResult:
    """*output* against *scenario*: its scope (:func:`check_scope`; an output with no
    ``scope`` fails), its rules (:func:`check_rules`), its unclear sentences and where it
    sent the others."""
    if not isinstance(output, dict):
        return MatchResult(False, ["an output is an object"])
    problems = [
        *check_scope(scenario, output),
        *check_rules(scenario, output.get("rules") or []),
        *check_unclear(scenario, output.get("unclear") or []),
        *check_elsewhere(scenario, output),
    ]
    return MatchResult(not problems, problems)


def check_all(fixture: dict[str, Any], outputs: dict[Any, dict[str, Any]]) -> dict[int, MatchResult]:
    """Every scenario of *fixture* against ``outputs[id]`` (keys may be ints
    or their strings); a missing output fails."""
    results = {}
    for scenario in fixture["scenarios"]:
        sid = scenario["id"]
        output = outputs.get(sid, outputs.get(str(sid)))
        results[sid] = MatchResult(False, ["no output"]) if output is None else check_output(scenario, output)
    return results


def load_fixture(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def caller_verdict(enforcement_type: str | None, sentences: list[str]) -> dict[str, Any]:
    """What the caller does with dg's decision in the first version. It fails closed:

    - a block is refused, quoting the sentences;
    - every other restrictive outcome (:data:`REFUSED_OUTCOMES`: the four soft outcomes,
      and quarantine, anonymize and encrypt) is refused the same way, naming the outcome;
    - a permissive outcome (:data:`sentry.severity.PERMISSIVE_ENFORCEMENT`: allow,
      notify, warn, log_only, audit) lets the call through;
    - no outcome, or one dg's vocabulary does not name, is ``{"verdict": "undecided",
      "reason"}``: neither refused as a block nor let through."""
    if enforcement_type == "block":
        return {"verdict": "block", "quotes": sorted(set(sentences))}
    if enforcement_type in REFUSED_OUTCOMES:
        return {"verdict": "block", "note": REFUSED_OUTCOMES[enforcement_type], "quotes": sorted(set(sentences))}
    if enforcement_type in PERMISSIVE_ENFORCEMENT:
        return {"verdict": "allow"}
    if enforcement_type is None:
        return {"verdict": "undecided", "reason": "the decision names no enforcement type"}
    return {"verdict": "undecided", "reason": f"the enforcement type {enforcement_type!r} is not known"}


def _main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m sentry.data_rules.policy_text <fixture.json> <outputs.json>", file=sys.stderr)
        return 2
    results = check_all(load_fixture(argv[0]), json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    for sid, result in results.items():
        print(f"{sid:>3} {'pass' if result.ok else 'FAIL'}" + ("" if result.ok else ": " + "; ".join(result.problems)))
    failed = sum(not r.ok for r in results.values())
    print(f"{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
