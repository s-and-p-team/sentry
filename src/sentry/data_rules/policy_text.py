"""Checking a policy split's output against the reviewed scenarios (dg issue #394), moved
from dg's ``data_governance.risk.rules.policy_text``.

The scenarios are sentry's package data, ``sentry/data/policy_text/scenarios.json``
(:func:`load_scenarios`); how a split's output is compared with them is sentry's
``docs/written-rules.md``, section 5. This module is that comparison, and the caller's
rule for dg's decision (section 4), so the split's own tests and dg's run the same
checks. A rule's shape is the write's own check (:func:`sentry.data_rules.written.rule_shape_errors`),
reused, not restated.

Interface::

    result = check_output(scenario, output)
    result.ok        # bool
    result.problems  # list[str], empty when ok

*scenario* is one entry of the fixture's ``scenarios``; *output* is what the
split produced for its text, shaped as dg's rules write
(``{"scope": {...}, "rules": [...], "unclear": [{"text", "reason"}], ...}``). Its
``scope`` must be the scenario's (an agent's scenario submitted as the organisation's
fails), and the output is held to dg's write check first (:func:`write_problems`:
every rule has a ``rule_id``, unique, and passes the write's shape and schema checks): an
output the write refuses fails, whatever it means. So every scenario whose expected output
passes is one dg's write endpoint takes. It may also carry ``"elsewhere": [{"text", "to"}]`` for sentences it sent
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
from importlib import resources
from pathlib import Path
from typing import Any

from sentry.data_rules import written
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
    "write_problems",
    "check_output",
    "check_all",
    "load_fixture",
    "load_scenarios",
    "SCENARIOS",
    "caller_verdict",
    "SOFT_OUTCOMES",
    "REFUSED_OUTCOMES",
    "main",
]

# What the caller refuses in the first version besides a block, and how it
# names each (docs/written-rules.md section 4).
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


def shape_problems(rule: Any, where: str = "rule") -> list[str]:
    """Why *rule* is not shaped as the write takes a rule from text: the write's own check of
    a rule's shape (:func:`sentry.data_rules.written.rule_shape_errors`: the fields a rule
    from text may use, at most one data item and one destination, each an object with only
    the fields the write takes, an item's ``entities`` absent or one entry naming only a
    category, a ``data_lineage`` naming transformations only, no empty list in a condition),
    every entry read. Not its id, sentence, scope or decision: the comparison holds those to
    the scenario. The comparison (:func:`normal_form`) reads the first entry; an entry past
    it, or one the write refuses, would otherwise go unchecked."""
    return written.rule_shape_errors(rule, where)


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
    if not isinstance(unclear, list):
        return ["unclear is not a list"]
    problems = []
    texts = []
    for entry in unclear:
        if not isinstance(entry, dict) or not str(entry.get("reason") or "").strip():
            problems.append(f"an unclear entry has no reason: {entry!r}")
        text = entry.get("text") if isinstance(entry, dict) else None
        texts.append(text if isinstance(text, str) else None)
    for slot in spec["must_report"]:
        if not set(slot) & set(texts):
            problems.append(f"not reported: {slot[0]!r}")
    allowed = set(spec["may_report"]) | {t for slot in spec["must_report"] for t in slot}
    problems += [f"reported but not unclear: {t!r}" for t in texts if t not in allowed]
    return problems


def check_elsewhere(scenario: dict[str, Any], output: dict[str, Any]) -> list[str]:
    """A sentence another component takes must not be a dg rule nor unclear
    to dg; when the output says where it sent sentences, it must name it. An entry that is
    not an object is skipped here (:func:`check_rules` reports a rule that is not one)."""
    must = (scenario["match"].get("elsewhere") or {}).get("must_route") or []
    problems = []
    rules = output.get("rules")
    rules = [r for r in rules if isinstance(r, dict)] if isinstance(rules, list) else []
    sent = output.get("elsewhere")
    if sent is not None and not isinstance(sent, list):
        return ["elsewhere is not a list"]
    sent = None if sent is None else [e for e in sent if isinstance(e, dict)]
    for item in must:
        if any(r.get("source_text") == item["text"] for r in rules):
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


def write_problems(scenario: dict[str, Any], output: dict[str, Any]) -> list[str]:
    """Why dg's write would refuse *output* for *scenario*'s scope: the write's own check
    (:func:`sentry.data_rules.written.check_write`: each rule's required ``rule_id``, unique in
    the write, its sentence, shape, decision and the rule schema, and the unclear sentences),
    run on the output's ``rules`` and ``unclear`` as a write of the scenario's scope. The
    output's ``policy`` and ``writer`` are checked when it states them; otherwise a
    placeholder stands for each (the split's caller supplies them). Empty when the write
    takes it. The scope itself is :func:`check_scope`'s."""
    scope = scenario.get("scope") or {}
    if scope.get("kind") == written.AGENT:
        agents = scope.get("processing_agents") or [""]
        kind, name = written.AGENT, agents[0] if isinstance(agents, list) and agents else ""
    else:
        kind, name = written.ORGANISATION, ""
    expected = {"kind": kind} if kind == written.ORGANISATION else {"kind": kind, "processing_agents": [name]}
    body = {
        "policy": output.get("policy", {"name": "policy", "version": "checked"}),
        "scope": expected,
        "writer": output.get("writer", "policy-text checker"),
    }
    # The rules and the unclear sentences go to the write as received, never defaulted: a
    # null (or missing) ``rules`` and a null ``unclear`` are refused by the write as by dg's
    # endpoint (dg#420 review 4, 9). Only ``unclear`` may be omitted, as the write allows.
    for field in ("rules", "unclear"):
        if field in output:
            body[field] = output[field]
    try:
        written.check_write(body, scope_kind=kind, agent_name=name)
    except written.WriteRefused as refused:
        return [f"the write refuses it: {reason}" for reason in refused.errors]
    return []


def check_output(scenario: dict[str, Any], output: dict[str, Any]) -> MatchResult:
    """*output* against *scenario*: its scope (:func:`check_scope`; an output with no
    ``scope`` fails), then whether dg's write takes it (:func:`write_problems`: a rule with no
    ``rule_id``, an id given twice, a shape or schema error, ``rules`` missing or not a list,
    ``unclear`` present but not a list), and only then, when it does,
    its rules' meaning (:func:`check_rules`), its unclear sentences and where it sent the
    others. An output the write refuses fails, whatever it means: dg could not enforce it."""
    if not isinstance(output, dict):
        return MatchResult(False, ["an output is an object"])
    refused = write_problems(scenario, output)
    if refused:
        problems = [*check_scope(scenario, output), *refused]
        return MatchResult(False, problems)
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


#: The reviewed scenarios' file, under ``sentry/data/``: ``importlib.resources.files("sentry.data")
#: / SCENARIOS`` opens it from a checkout or an installed wheel.
SCENARIOS = "policy_text/scenarios.json"


def load_scenarios() -> dict[str, Any]:
    """The reviewed scenarios sentry ships (:data:`SCENARIOS`), parsed: the fixture whose format
    ``docs/written-rules.md`` section 5 gives (``about``, ``contract``, ``environment``,
    ``scenarios``). A fresh copy on every call, so a caller may change what it gets."""
    return json.loads((resources.files("sentry.data") / SCENARIOS).read_text(encoding="utf-8"))


def load_fixture(path: str | Path | None = None) -> dict[str, Any]:
    """The scenario fixture at *path*, parsed; with no *path*, the one sentry ships
    (:func:`load_scenarios`)."""
    if path is None:
        return load_scenarios()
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


def main(argv: list[str]) -> int:
    """``python -m sentry.data_rules.policy_text <fixture.json> <outputs.json>``: a line per
    scenario, and the exit status: 0 when every scenario passed, 1 when any failed or the
    fixture holds none, 2 for a usage error or an input that cannot be read (a missing file,
    JSON that does not parse, a fixture with no ``scenarios``), so a CI job never reads a
    run that evaluated nothing as a pass."""
    if len(argv) != 2:
        print("usage: python -m sentry.data_rules.policy_text <fixture.json> <outputs.json>", file=sys.stderr)
        return 2
    try:
        fixture = load_fixture(argv[0])
        outputs = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        if not isinstance(fixture, dict) or not isinstance(fixture.get("scenarios"), list):
            raise ValueError(f"{argv[0]} holds no list of scenarios")
        if not isinstance(outputs, dict):
            raise ValueError(f"{argv[1]} is not an object of outputs by scenario id")
        results = check_all(fixture, outputs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"policy_text: {exc}", file=sys.stderr)
        return 2
    for sid, result in results.items():
        print(f"{sid:>3} {'pass' if result.ok else 'FAIL'}" + ("" if result.ok else ": " + "; ".join(result.problems)))
    failed = sum(not r.ok for r in results.values())
    print(f"{len(results) - failed} passed, {failed} failed")
    if not results:
        print("policy_text: the fixture holds no scenario", file=sys.stderr)
        return 1
    return 1 if failed else 0


_main = main  # the name it had


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
