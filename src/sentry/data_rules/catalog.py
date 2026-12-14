"""The rule catalogue, read-only: the raw envelope and its flattened serving views.

Moved from dg's ``data_governance.risk.rules.catalog`` (dg issue #107). The catalogue
is the policy component's file, not sentry's to author: this module never writes it,
it only reads it.

Which file is read is the caller's choice, passed in, never read from the
environment:

Every function takes it as ``source``:

- ``source=None`` (the default) is the shipped catalogue, sentry's package data
  (:func:`sentry.vocabulary.shipped_rules`);
- ``source=<path>`` is a file, for example dg's ``RISK_RULES_SOURCE`` (on a cluster,
  the ``rules_source.json`` key of the ``opa-policy`` ConfigMap), so the served
  catalogue is the one OPA's policy was compiled from.

A file is memoized per identity (path, inode, mtime, size): a ConfigMap mount is
updated in place by the kubelet, and the next read after such an update re-parses
the file, so the served catalogue follows the deployed one without a restart.
:func:`reload` drops the memo outright. A missing file raises
:class:`CatalogUnavailable`, never a fallback to the shipped copy.

The file is in the real policy-engine shape (a nested ``rule_decision`` per rule,
``rule_categories``), a valid instance of the rule schema
(:func:`sentry.vocabulary.schema`). :func:`list_rules` and :func:`get_rule` flatten
each rule to dg's §6.5 serving shape on read (:func:`_flatten_rule`), and
:func:`list_rules` filters and sorts by keyword; ``risk_level`` and ``enforcement``
sort by the severity orders of :mod:`sentry.severity`.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from sentry import vocabulary
from sentry.severity import ENFORCEMENT_ORDER, RISK_LEVEL_ORDER, rank_map

__all__ = [
    "CatalogUnavailable",
    "RESERVED_RULE_ID_PREFIXES",
    "ReservedRuleId",
    "check_operator_rule_ids",
    "Source",
    "load_rules_source",
    "bundle_version",
    "list_rules",
    "get_rule",
    "category_counts",
    "reload",
    "SORT_KEYS",
]

Source = str | os.PathLike[str] | Mapping[str, Any] | None

# Fields ``list_rules`` accepts for ``sort_by``: the stable, meaningfully orderable
# ones (not ``categories``, a list, nor ``confidence``, outside the serving shape).
SORT_KEYS: frozenset[str] = frozenset({"risk_level", "enforcement", "rule_id", "rule_name", "event_type"})

# Sortable fields with a severity ranking rather than a lexicographic one. Unranked
# or missing values sort last, ascending or descending.
_RANKED_FIELDS: dict[str, tuple[str, ...]] = {
    "risk_level": RISK_LEVEL_ORDER,
    "enforcement": ENFORCEMENT_ORDER,
}


class CatalogUnavailable(FileNotFoundError):
    """No file at the given path. Raised rather than falling back to the shipped
    copy: serving a catalogue OPA does not enforce is the drift a path exists to
    remove (on dg's cluster, the window before the ``opa-policy`` ConfigMap exists)."""


#: The rule-id prefixes a composed policy keys written rules by (``org/<id>``,
#: ``agent/<agent>/<id>``: :meth:`sentry.data_rules.written.Write.prefix`). An operator's
#: catalogue may not use them, so a rule's id alone tells a written rule from an operator's
#: (dg's verdict answers a written rule's outcome as a block, an operator rule's as it is).
RESERVED_RULE_ID_PREFIXES: tuple[str, ...] = ("org/", "agent/")


class ReservedRuleId(ValueError):
    """An operator's catalogue names a rule with a prefix written rules are keyed by
    (:data:`RESERVED_RULE_ID_PREFIXES`)."""


def check_operator_rule_ids(envelope: Any, where: str = "the rule catalogue") -> None:
    """:class:`ReservedRuleId` when a rule of the operator's catalogue *envelope* has an id
    starting with ``org/`` or ``agent/``; anything else in it is the schema's to check."""
    rules = envelope.get("rules") if isinstance(envelope, Mapping) else None
    reserved = [
        rule["rule_id"]
        for rule in (rules if isinstance(rules, list) else [])
        if isinstance(rule, Mapping)
        and isinstance(rule.get("rule_id"), str)
        and rule["rule_id"].startswith(RESERVED_RULE_ID_PREFIXES)
    ]
    if reserved:
        names = ", ".join(repr(r[:80]) for r in reserved[:5])
        raise ReservedRuleId(
            f"{where} names rule(s) {names}: the prefixes {' and '.join(RESERVED_RULE_ID_PREFIXES)} are reserved "
            "for rules written from a policy's text; rename them"
        )


# The shipped catalogue, parsed once; and per path, (path, inode, mtime_ns, size)
# of the file a memo was parsed from, with the parsed envelope.
_shipped: dict[str, Any] | None = None
_memo: dict[str, tuple[tuple[str, int, int, int], dict[str, Any]]] = {}


def load_rules_source(source: Source = None) -> dict[str, Any]:
    """The raw catalogue: the whole envelope (``policy_id``, ``version``, ``status``,
    ``rules``, ...), not only its rule list.

    With no *source*, the shipped catalogue. With a path, that file, memoized on its
    identity (an operator's catalogue whose rule ids use a written rule's prefix is
    :class:`ReservedRuleId`, :func:`check_operator_rule_ids`): a ``stat`` per call is the
    whole cost of noticing that the file behind the path was replaced. The same object is
    returned while the file is unchanged;
    a caller that changes it deep-copies it first. With an envelope already loaded
    (a mapping, such as a composed policy), that envelope itself, unchanged.
    """
    global _shipped
    if isinstance(source, Mapping):
        return dict(source)
    if source is None:
        if _shipped is None:
            shipped = vocabulary.shipped_rules()
            check_operator_rule_ids(shipped, "the shipped rule catalogue")
            _shipped = shipped
        return _shipped
    path = Path(source)
    try:
        st = path.stat()
    except FileNotFoundError:
        raise CatalogUnavailable(f"rule catalog not found at {path}") from None
    key = (os.fspath(path), st.st_ino, st.st_mtime_ns, st.st_size)
    cached = _memo.get(key[0])
    if cached is None or cached[0] != key:
        with path.open(encoding="utf-8") as f:
            loaded = json.load(f)
        # Refused before it is kept: a file fixed in place is read again.
        check_operator_rule_ids(loaded, f"the rule catalogue at {path}")
        cached = (key, loaded)
        _memo[key[0]] = cached
    return cached[1]


def reload() -> None:
    """Drop every memo, so the next call re-reads unconditionally, whatever a file's
    stat says (a file rewritten within the mtime resolution, or a test)."""
    global _shipped
    _shipped = None
    _memo.clear()


def bundle_version(*, source: Source = None) -> str:
    """The catalogue's ``version`` field."""
    return load_rules_source(source).get("version", "")


def _flatten_rule(raw_rule: dict[str, Any]) -> dict[str, Any]:
    """One nested on-disk rule entry in the flat §6.5 serving shape."""
    decision = raw_rule.get("rule_decision") or {}
    return {
        "rule_id": raw_rule.get("rule_id"),
        "rule_name": raw_rule.get("rule_name"),
        "categories": list(raw_rule.get("rule_categories") or []),
        "risk_level": decision.get("risk_level"),
        "enforcement": decision.get("enforcement_type"),
        "explanation": decision.get("explanation"),
        "event_type": raw_rule.get("event_type"),
        "data_items": list(raw_rule.get("data_items") or []),
        "data_destinations": list(raw_rule.get("data_destinations") or []),
        "allowed_actions": list(decision.get("allowed_actions") or []),
        "rule_sources": list(raw_rule.get("rule_sources") or []),
    }


def _criterion(criterion: str | Iterable[str] | None) -> str | frozenset[str] | None:
    """One filter criterion as :func:`_accepts` reads it: ``None`` and a bare string as
    they are, any other iterable read once into a set (so a one-shot iterator is read
    whole, once, and every rule is matched against all of it)."""
    if criterion is None or isinstance(criterion, str):
        return criterion
    return frozenset(criterion)


def _accepts(value: Any, criterion: str | frozenset[str] | None) -> bool:
    """Whether *value* satisfies one optional filter criterion, made by :func:`_criterion`.

    ``None`` accepts everything; a bare string matches exactly; a set matches when
    *value* is among its members, so an empty collection accepts nothing (a caller
    narrowing to zero accepted values gets no rules, not all). Matching is exact and
    case-sensitive: the values are opaque strings.

    A value that is not hashable (a list or a dict in the catalogue) matches no criterion
    but ``None``: it is never a member of the set, and never a ``TypeError``.
    """
    if criterion is None:
        return True
    if isinstance(criterion, str):
        return value == criterion
    return _hashable(value) and value in criterion


def _hashable(value: Any) -> bool:
    """Whether *value* can be hashed, so looked up in a set or a rank map."""
    try:
        hash(value)
    except TypeError:
        return False
    return True


def _plain_key(value: Any) -> tuple[int, Any] | None:
    """The ordering key of a plain field's value, total over every value: a string by
    itself (rank 0), then a number (rank 1, an ``int``, a ``float`` or a ``bool``) by its
    value; ``None`` for anything else (missing, not hashable, a NaN, which compares with
    nothing, or another type), so two keys always compare and a catalogue of mixed types
    never raises a ``TypeError``."""
    if isinstance(value, str):
        return (0, value)
    if isinstance(value, (int, float)) and value == value:  # value != value: a NaN
        return (1, value)
    return None


def _sort_key(field: str) -> Callable[[dict[str, Any]], Any]:
    """The ordering key for one sortable field: its severity rank for the ranked fields,
    :func:`_plain_key` otherwise; ``None`` for a missing or unranked value, which
    :func:`list_rules` keeps after every present one. A value that is not hashable (a
    list or a dict in the catalogue) is unranked, never a ``TypeError``."""
    if field in _RANKED_FIELDS:
        ranks = rank_map(_RANKED_FIELDS[field])  # the order's ranks, built once

        def ranked(rule: dict[str, Any]) -> Any:
            value = rule.get(field)
            return ranks.get(value) if _hashable(value) else None

        return ranked

    def plain(rule: dict[str, Any]) -> Any:
        return _plain_key(rule.get(field))

    return plain


def list_rules(
    *,
    source: Source = None,
    risk_level: str | Iterable[str] | None = None,
    enforcement: str | Iterable[str] | None = None,
    category: str | Iterable[str] | None = None,
    event_type: str | Iterable[str] | None = None,
    sort_by: str | None = None,
    descending: bool = False,
) -> list[dict[str, Any]]:
    """Rules flattened to the §6.5 serving shape, optionally filtered and sorted.

    With no criteria, every rule in file order. Filters are conjunctive; each takes
    one value or a collection of accepted values (see :func:`_accepts`); ``category``
    matches a rule whose ``categories`` contains it. ``sort_by`` is one of
    :data:`SORT_KEYS` (an unknown key raises ``ValueError``); ``risk_level`` and
    ``enforcement`` sort most severe first, the rest lexicographically (strings, then
    numbers by value: :func:`_plain_key`); ``descending`` reverses the present values. A
    missing or unranked value sorts after every present one in both directions; so does a
    value that is not hashable, which matches no filter either, and one that compares with
    nothing (a NaN, a value neither a string nor a number). The sort is stable.
    """
    if sort_by is not None and sort_by not in SORT_KEYS:
        raise ValueError(f"sort_by must be one of {sorted(SORT_KEYS)}, got {sort_by!r}")

    risk_level, enforcement = _criterion(risk_level), _criterion(enforcement)
    category, event_type = _criterion(category), _criterion(event_type)
    rules = [_flatten_rule(r) for r in load_rules_source(source).get("rules") or []]
    rules = [
        rule
        for rule in rules
        if _accepts(rule["risk_level"], risk_level)
        and _accepts(rule["enforcement"], enforcement)
        and _accepts(rule["event_type"], event_type)
        and (category is None or any(_accepts(c, category) for c in rule["categories"]))
    ]
    if sort_by is not None:
        # The present values sorted (reversed when descending), then the missing or
        # unranked ones in file order: last in both directions.
        key = _sort_key(sort_by)
        present = [rule for rule in rules if key(rule) is not None]
        present.sort(key=key, reverse=descending)
        rules = present + [rule for rule in rules if key(rule) is None]
    return rules


def get_rule(rule_id: str, *, source: Source = None) -> dict[str, Any] | None:
    """One flattened rule by ``rule_id`` (exact, case-sensitive), or ``None``."""
    for rule in list_rules(source=source):
        if rule["rule_id"] == rule_id:
            return rule
    return None


def category_counts(*, source: Source = None) -> dict[str, int]:
    """The number of rules per category (a category listed twice on one rule counts
    once), sorted by category name. A category that is not hashable (a list or a dict in
    the catalogue) is not counted, as :func:`list_rules` matches no filter on it."""
    counts: dict[str, int] = {}
    for rule in list_rules(source=source):
        for category in {c for c in rule["categories"] if _hashable(c)}:
            counts[category] = counts.get(category, 0) + 1
    return dict(sorted(counts.items()))
