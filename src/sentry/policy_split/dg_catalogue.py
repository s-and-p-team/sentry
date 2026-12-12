"""dg's rule catalogue, as the split needs it: sentry's shipped one in-process, or dg's from its API.

sentry ships the catalogue dg enforces (``rules_source.json``, ``sentry.vocabulary.shipped_rules()``);
``shipped_catalogue`` gives it in the split's shape, with no HTTP call, and is the split's default.

A caller that wants the catalogue a running dg enforces reads it from dg's API with
``fetch_dg_catalogue``: dg serves it at ``GET /risk/rules``: ``{"items": [{rule_id, rule_name,
explanation, event_type, ...}], "next_cursor", "catalog_version"}``, a page at a time, of dg's
default size: no ``limit`` is sent, since dg refuses one above the maximum it is configured with.

Fail closed: when dg cannot be reached or does not answer with its catalogue, ``fetch_dg_catalogue``
raises ``DgCatalogueUnavailable`` and returns no catalogue, so the split does not run and no data
rule is guessed. The caller logs it and keeps the rules it holds.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

import httpx

from sentry.util.bearer import PlainHttpToken, bearer_header
from sentry.vocabulary import shipped_rules

RULES_PATH = "/risk/rules"
# No ``limit`` is sent: dg answers 400 to one above its RISK_API_RISK_RULES_MAX_LIMIT, which a
# deployment may set lower, so the page is dg's default (50) and the cursor is followed.
# A bound on the pages followed, so a dg that keeps answering a cursor cannot hold the caller:
# 5,000 rules at dg's default page.
MAX_PAGES = 100


class DgCatalogueUnavailable(RuntimeError):
    """dg's catalogue could not be read: dg unreachable, an error status, or an answer that is not
    its catalogue. The split must not run without it."""


def _fields(rule: Mapping[str, Any]) -> dict:
    """What the split's LLM needs of a catalogue rule: its name, what it guards (its decision's
    explanation), its event type, and the fields it matches on (its data, its destinations and its
    enforcement), so that a sentence meaning it can write it whole; and what a written rule is
    compared with to tell that it is this rule."""
    return {
        "name": rule.get("rule_name") or "",
        "explanation": rule.get("explanation") or "",
        "event_type": rule.get("event_type") or "",
        "data_items": list(rule.get("data_items") or []),
        "data_destinations": list(rule.get("data_destinations") or []),
        "enforcement": rule.get("enforcement") or "",
    }


def catalogue_of(rules: Iterable[Mapping[str, Any]]) -> dict[str, dict]:
    """The split's catalogue from rules in dg's on-disk format (``rules_source.json``'s ``rules``,
    with the decision nested under ``rule_decision``), by id, in their order: the same fields
    ``fetch_dg_catalogue`` reads from dg's flattened serving shape."""
    out: dict[str, dict] = {}
    for rule in rules:
        decision = rule.get("rule_decision") or {}
        out[rule["rule_id"]] = _fields(
            {**rule, "explanation": decision.get("explanation"), "enforcement": decision.get("enforcement_type")}
        )
    return out


def shipped_catalogue() -> dict[str, dict]:
    """sentry's shipped catalogue (``sentry.vocabulary.shipped_rules()``) in the split's shape, read
    in-process: the split's default."""
    return catalogue_of(shipped_rules()["rules"])


def fetch_dg_catalogue(base_url: str, token: str | None = None, timeout: float = 10.0) -> dict[str, dict]:
    """Each rule of dg's catalogue, by id (``DG-001`` ...), with its ``name``, ``explanation``,
    ``event_type``, ``data_items``, ``data_destinations`` and ``enforcement``, in dg's order (by id),
    read from dg's API at ``base_url`` (e.g. ``http://data-governance-ui.data-governance:8080``).
    dg's API asks for no credentials; a ``token``, when given, is sent as a bearer token for a dg
    behind an authenticating proxy, only over ``https://`` (or ``http://`` to this machine:
    :func:`sentry.util.bearer.bearer_header`); to another ``http://`` dg it is refused, unsent.

    Raises ``DgCatalogueUnavailable`` when dg cannot be reached, answers an error, or answers
    something that is not its catalogue; never returns a partial catalogue."""
    url = base_url.rstrip("/") + RULES_PATH
    try:
        headers = {"Accept": "application/json", **bearer_header(url, token)}
    except PlainHttpToken as err:
        raise DgCatalogueUnavailable(f"dg's catalogue at {url} is not read: {err}") from err
    catalogue: dict[str, dict] = {}
    cursor: str | None = None
    try:
        with httpx.Client(timeout=timeout, headers=headers) as client:
            for _ in range(MAX_PAGES):
                params = {} if cursor is None else {"cursor": cursor}
                response = client.get(url, params=params)
                if response.status_code != 200:
                    raise DgCatalogueUnavailable(f"dg answered {response.status_code} at {url}: {response.text[:200]}")
                page = response.json()
                items = page.get("items") if isinstance(page, dict) else None
                if not isinstance(items, list):
                    raise DgCatalogueUnavailable(f"dg's answer at {url} is not its rule catalogue")
                for rule in items:
                    if not isinstance(rule, dict) or not isinstance(rule.get("rule_id"), str):
                        raise DgCatalogueUnavailable(f"dg's catalogue at {url} holds a rule with no id")
                    catalogue[rule["rule_id"]] = _fields(rule)
                cursor = page.get("next_cursor")
                if not cursor:
                    return catalogue
    except httpx.HTTPError as err:
        raise DgCatalogueUnavailable(f"dg is unreachable at {url}: {type(err).__name__}: {err}") from err
    except ValueError as err:  # a body that is not JSON
        raise DgCatalogueUnavailable(f"dg's answer at {url} is not JSON") from err
    raise DgCatalogueUnavailable(f"dg's catalogue at {url} did not end within {MAX_PAGES} pages")
