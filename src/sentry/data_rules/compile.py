"""Compile a rule catalogue into the Rego bundle OPA serves (dg issue #173).

Moved from dg's ``data_governance.risk.rules.compile``. dg recompiles on demand
(``deploy/create-opa-configmap.sh``) and PUTs the result at OPA's
``/v1/policies/data_governance``; :func:`compile_bundle` is that compile, and
:func:`reload` makes the next call read the catalogue again.
"""

from __future__ import annotations

import functools
import json
import os
from pathlib import Path

from sentry.data_rules import catalog
from sentry.data_rules.rego import compile_policy

__all__ = ["compile_bundle", "reload"]


@functools.lru_cache(maxsize=1)
def _shipped_bundle() -> str:
    """The shipped catalogue compiled to Rego, memoized for the process lifetime."""
    return compile_policy(catalog.load_rules_source())


def compile_bundle(path: str | os.PathLike[str] | None = None) -> str:
    """Compile a rule catalogue to the Rego module OPA serves.

    With no *path*, the shipped catalogue (:func:`catalog.load_rules_source`),
    memoized for the process lifetime; :func:`reload` drops it.

    With a *path*, the JSON document there is loaded, validated against the rule
    schema and compiled, never memoized, so two calls with different files never
    share a result. This is the one sanctioned way to put a catalogue other than the
    shipped one in front of OPA: the same compiler and the same schema check. Raises
    ``FileNotFoundError`` for a missing file, :class:`~sentry.data_rules.catalog.ReservedRuleId`
    for a rule id written rules are keyed by (``org/``, ``agent/``),
    ``jsonschema.ValidationError`` for a document that does not conform, and
    ``NotImplementedError`` for a rule predicate the runtime cannot supply, before any bundle is returned.
    """
    if path is None:
        return _shipped_bundle()
    with Path(path).open(encoding="utf-8") as f:
        policy = json.load(f)
    catalog.check_operator_rule_ids(policy, f"the rule catalogue at {path}")
    return compile_policy(policy, validate=True)


def reload() -> None:
    """Clear this module's compiled bundle and :mod:`catalog`'s memo, so the next
    :func:`compile_bundle` reads and compiles afresh (clearing only one would let the
    other serve stale data)."""
    _shipped_bundle.cache_clear()
    catalog.reload()
