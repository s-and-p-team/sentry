"""OPA's input from one interaction's evidence, and the pure functions around it. Moved
from dg's ``data_governance/risk/engine/utils.py`` (dg issue #101, PRD-SENTRY-001 v8
§6.2).

Everything here is a plain function over plain dataclasses: no database, no HTTP, no
environment. The caller gathers the evidence (:class:`LegEvidence`,
:class:`AnchorFacts`, a leg's :class:`~sentry.classification.Verdict`, the labels carried
between hops, :class:`sentry.data_rules.labels.Inherited`) and the destination catalogue
(:class:`sentry.data_rules.destinations.Catalogue`), and hands them to
:func:`build_opa_input`; dg's ``evidence.py`` and ``compute.py`` are such callers.

Severity ranking reuses :data:`sentry.severity.RISK_LEVEL_ORDER`/``ENFORCEMENT_ORDER``,
most severe first, and fails closed, never raising: an enforcement type the order does
not rank is restrictive (:data:`sentry.severity.UNKNOWN_ENFORCEMENT_RANK`, after
``escalate`` and before ``notify``), in :func:`severity_max`, :func:`stricter` and
:func:`strictest` alike, as in the compiled Rego and its oracle; an unknown risk level is
as severe as ``critical`` (:func:`severity_max`). Where a value is a decision's
(:func:`stricter`, :func:`strictest`), ``None`` is an unknown type; in a roll-up
(:func:`severity_max`) it is no value, and never wins.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Callable, Iterable, Sequence
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Final

from sentry.classification.verdict import Verdict
from sentry.data_rules import destinations, labels
from sentry.data_rules.rego import EXEMPTION_AGENTS
from sentry.people import People, persons, principal
from sentry.severity import (
    ENFORCEMENT_ORDER,
    RISK_LEVEL_ORDER,
    UNKNOWN_RISK_LEVEL_RANK,  # noqa: F401 - still importable here, where it was defined
    enforcement_rank,
    rank_map,
    risk_level_rank,
)

__all__ = [
    "RISK_LEVEL_ORDER",
    "ENFORCEMENT_ORDER",
    "AnchorFacts",
    "LegEvidence",
    "PolicyDecision",
    "PENDING",
    "NO_PAYLOAD",
    "severity_max",
    "stricter",
    "strictest",
    "NoTierDecided",
    "legs_evidenced",
    "quantize_confidence",
    "matches_internal_whitelist",
    "fingerprint",
    "build_opa_input",
    "classification_summary",
]

# Sentinels for the two non-classified states a leg's classification slot can
# be in. Distinct from an absent dict key (leg doesn't exist at all) and from
# a real Verdict (leg is classified) — see classification_summary.
PENDING: Final = object()
NO_PAYLOAD: Final = object()

_LEG_ORDER: Final[tuple[str, ...]] = ("request", "response")


@dataclasses.dataclass(frozen=True)
class AnchorFacts:
    """The wire facts of one interaction's anchor (request) span, as the
    sidecar producer emitted them (docs/sidecar-wire-contract.md) — raw
    attribute values, no interpretation. Every field is optional: a fact the
    span does not carry stays ``None`` and is omitted downstream (honest
    absence). An interaction whose anchor is not a sidecar span (or that has
    no anchor at all) is represented by ``None`` in place of this object.

    ``peer_host`` names the destination host: outbound it is the service
    being called; inbound it is the address this workload was reached on.
    ``self_id`` is the sidecar's own workload identity — for an inbound
    exchange, the destination workload. ``principal_sub`` is the validated
    inbound caller identity, when a JWT was validated.
    """

    direction: str | None = None  # lineage.direction: inbound | outbound
    peer_host: str | None = None  # lineage.peer.host (may carry :port)
    self_id: str | None = None  # lineage.self.id
    url_scheme: str | None = None  # url.scheme (emitted only when observed)
    url_path: str | None = None  # url.path
    principal_sub: str | None = None  # lineage.principal.sub
    # lineage.principal.roles: the validated caller's realm roles, sorted
    principal_roles: tuple[str, ...] | None = None


def _facts_dict(anchor: AnchorFacts) -> dict[str, str]:
    """The anchor's non-None facts as a plain dict — the canonical form both
    the fingerprint and this module's own emptiness checks share."""
    return {key: value for key, value in dataclasses.asdict(anchor).items() if value is not None}


@dataclasses.dataclass(frozen=True)
class LegEvidence:
    """The minimal identity of one interaction leg needed by aggregation:
    which leg it is and whether it has a payload to classify."""

    leg_type: str
    payload_hash: str | None = None


@dataclasses.dataclass(frozen=True)
class PolicyDecision:
    """One OPA policy decision for an interaction (mirrors
    ``interaction_policy_decisions``' OPA-sourced columns)."""

    risk_level: str | None
    enforcement_type: str | None
    allowed_actions: list[str]
    explanation: str | None
    triggered_rules: list[str]
    confidence: float | None
    policy_version: str | None


def _enforcement_severity(value: Any) -> float:
    """How :func:`severity_max` ranks a value on :data:`ENFORCEMENT_ORDER`:
    :func:`sentry.severity.enforcement_rank` (an unknown type is restrictive), ``None``
    after everything."""
    return len(ENFORCEMENT_ORDER) + 1 if value is None else enforcement_rank(value)


def _risk_level_severity(value: Any) -> float:
    """How :func:`severity_max` ranks a value on :data:`RISK_LEVEL_ORDER`:
    :func:`sentry.severity.risk_level_rank` (an unknown level is as severe as ``critical``),
    ``None`` after everything."""
    return len(RISK_LEVEL_ORDER) + 1 if value is None else risk_level_rank(value)


def _severity_rank(order: tuple[Any, ...]) -> Callable[[Any], float]:
    """How :func:`severity_max` ranks a value on *order*, failing closed: the one ranking
    helper. The order is compared by value, so a list or another tuple of the same values is
    the same order: on :data:`ENFORCEMENT_ORDER` and :data:`RISK_LEVEL_ORDER`, one module
    function each (no map built per call); on an order of the caller's own, its
    :func:`sentry.severity.rank_map` (which tolerates an element that is not hashable: it
    ranks nothing), an unranked value, or one that is not a string, after every ranked one
    (no meaning to fail closed to). ``None`` is no value, after everything, on any order."""
    if order == ENFORCEMENT_ORDER:
        return _enforcement_severity
    if order == RISK_LEVEL_ORDER:
        return _risk_level_severity
    known, unranked = rank_map(order), len(order)

    def rank(value: Any) -> float:
        if value is None:
            return unranked + 1
        return known.get(value, unranked) if isinstance(value, str) else unranked

    return rank


def severity_max(a: Any, b: Any, *, order: Sequence[str]) -> Any:
    """The more severe of two values per *order* (most-severe-first), failing closed
    (:func:`_severity_rank`): an unknown enforcement type is restrictive, beating every
    permissive type; an unknown risk level beats every level but ``critical``; ``None``
    is no value and never wins. *order* is compared by value (a list of the same values is
    the same order); an element of it that is not hashable ranks nothing, never a
    ``TypeError``. Never raises. When both rank the same, returns *a*."""
    rank = _severity_rank(order if type(order) is tuple else tuple(order))
    return a if rank(a) <= rank(b) else b


def stricter(a: str | None, b: str | None) -> bool:
    """Whether enforcement *a* is strictly stricter than *b* on :data:`ENFORCEMENT_ORDER`
    (an unknown type or ``None`` is restrictive: :func:`~sentry.severity.enforcement_rank`)."""
    return enforcement_rank(a) < enforcement_rank(b)


class NoTierDecided(ValueError):
    """:func:`strictest` was given no decision: no tier was asked, so nothing was decided.
    A :class:`ValueError`, as the ``min()`` of an empty sequence raised before."""


def strictest(decisions: list[PolicyDecision]) -> tuple[PolicyDecision, int]:
    """The decision one evidence snapshot gets when the policy is asked tier by tier
    (``decisions[k]`` is tier *k*'s: classification, in-conversation labels,
    cross-conversation labels), and the tier that decided it. The one place the
    strictest decision so far is kept: a later tier never relaxes an earlier one.

    The strictest on :data:`ENFORCEMENT_ORDER` wins; among equally strict decisions
    the highest tier's, so the record carries the full evidence's decision and rules
    whenever no lower tier was stricter. An enforcement type the order does not rank,
    or none, is restrictive (:func:`~sentry.severity.enforcement_rank`): no tier's permissive decision
    (allow, warn, ...) replaces it, a tier's block, redact or escalate does. A block is
    decided at the first tier that blocks; any other decision at the highest tier asked.

    No decision (no tier asked) raises :class:`NoTierDecided`, never a decision made up for
    it: a made-up block would be recorded, and cached, as the policy's decision of a
    snapshot the policy was never asked about, with no rule fired, and a made-up allow would
    let the data go. Raising fails closed on dg's compute path: the leg is not decided, it
    is deferred and asked again, as any failure to decide is, and nothing is recorded."""
    if not decisions:
        raise NoTierDecided("strictest of no decision: no tier was asked")
    best = min(range(len(decisions)), key=lambda k: (enforcement_rank(decisions[k].enforcement_type), -k))
    if decisions[best].enforcement_type == "block":
        return decisions[best], next(k for k, d in enumerate(decisions) if d.enforcement_type == "block")
    return decisions[best], len(decisions) - 1


def legs_evidenced(legs: list[LegEvidence]) -> list[str]:
    """Which leg types are present, in request-then-response order,
    regardless of the input order. No completeness inference — a leg that
    doesn't exist is simply absent from the result."""
    present = {leg.leg_type for leg in legs}
    return [leg_type for leg_type in _LEG_ORDER if leg_type in present]


def _verdict_summary(verdict: Verdict) -> dict[str, Any]:
    return {
        "sensitivity_level": verdict.sensitivity_level,
        "regulatory_tags": verdict.regulatory_tags,
        "contains_identity_bundle": verdict.contains_identity_bundle,
        "is_personalized": verdict.is_personalized,
        "primary_domain": verdict.primary_domain,
        "finding_count": len(verdict.findings),
        "model_version": verdict.model_version,
    }


def classification_summary(
    classifications: dict[str, Verdict | object],
    inherited: labels.Inherited | None = None,
) -> dict[str, dict[str, Any]]:
    """The ``classification_summary`` JSONB shape, per leg.

    *classifications* maps leg type -> one of:
      - a :class:`Verdict` (leg has a classified payload) -> full verdict fields.
      - :data:`PENDING` (leg has a payload, no classification row yet) ->
        ``{"classification_pending": True}``, no verdict fields.
      - :data:`NO_PAYLOAD` (leg exists but has no payload) -> ``{"payload": None}``.

    A leg absent from *classifications* is absent from the result entirely —
    never defaulted to "none" (explicit issue requirement).

    *inherited* (``RISK_INHERITED_LABELS=on``) adds an ``inherited`` entry to a
    leg that forwarded labels reached, and a ``crossed`` entry
    (:func:`labels.crossed_summary`) to one crossed labels reached; without any, the
    summary is unchanged.
    """
    summary: dict[str, dict[str, Any]] = {}
    for leg_type, value in classifications.items():
        if value is PENDING:
            summary[leg_type] = {"classification_pending": True}
        elif value is NO_PAYLOAD:
            summary[leg_type] = {"payload": None}
        else:
            summary[leg_type] = _verdict_summary(value)
        reached = inherited.forwarded(leg_type) if inherited is not None else []
        if reached:
            summary[leg_type]["inherited"] = labels.summary(reached)
        crossed = labels.crossed_summary(inherited.crossed(leg_type)) if inherited is not None else None
        if crossed is not None:
            summary[leg_type]["crossed"] = crossed
    return summary


def quantize_confidence(value: float | None) -> Decimal | None:
    """Quantize a raw ``[0, 1]`` confidence to exactly 3 decimal places
    (``NUMERIC(4,3)``), rounding half up. ``None`` passes through unchanged
    (OPA omitted a confidence). Raises ``ValueError`` outside ``[0, 1]`` so
    the DB's ``NUMERIC(4,3)`` range check never rejects mid-transaction.
    """
    if value is None:
        return None
    if not 0 <= value <= 1:
        raise ValueError(f"confidence must be within [0, 1], got {value!r}")
    return Decimal(str(value)).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)


# leg_type -> the closest opa_input.schema.json actionTypeValues member. A
# leg's temporal half is directed (a request is sent, a response is
# received), so this maps one-to-one rather than needing a lookup table keyed
# on anything richer.
_LEG_TYPE_TO_ACTION: Final[dict[str, str]] = {"request": "send", "response": "receive"}

# Finding.identifier_type -> opa_input.schema.json's dataTypeValues. DAS's
# classifier (logic.py's _base_classification) emits a third value, "NON_ID",
# for a tag the model detected but the entity-metadata CSV doesn't recognize —
# the schema's dataTypeValues enum has no member for that (only
# PID/OPID/DATA), so it is deliberately left unmapped: omitting data_type is
# honest here, sending an invalid enum value is not.
_IDENTIFIER_TYPE_TO_DATA_TYPE: Final[dict[str, str]] = {
    "PID": "PID",
    "OPID": "OPID",
    "DATA": "DATA",
}


def _hostname_matches(hostname: str, patterns: list[str]) -> bool:
    """Whether *hostname* matches a whitelist pattern, by the catalogue's own matcher
    (:class:`sentry.data_rules.destinations.HostPattern`): an address pattern
    (``127.0.0.1``, ``::1``, ``10.96.0.0/16``) matches IP-literal hosts by membership;
    any other pattern is a glob and matches DNS names only. An empty (unparseable) host
    matches nothing."""
    address = destinations.host_address(hostname)
    return any(destinations.host_pattern(p).specificity(hostname, address) is not None for p in patterns)


def matches_internal_whitelist(url: str, *, patterns: list[str]) -> bool:
    """Whether *url*'s hostname matches any whitelist *pattern*: a wildcard
    hostname glob (e.g. ``"*.corp.internal"``, case-insensitive) or an
    address / CIDR entry (``"10.96.0.0/16"``).

    MVP-only: plain ``fnmatch`` glob matching against a DNS hostname, or
    address/CIDR membership for an IP-literal host (see
    :func:`_hostname_matches`); no awareness of scheme/port/path, and no
    normalization beyond lowercasing and dropping a trailing dot. An empty *patterns* list never matches
    anything — the caller's default-external behaviour, not a special case
    here. This will be replaced by more holistic destination classification
    in a future version: the destination catalogue is that classification,
    and :func:`build_opa_input` reads only the catalogue.
    """
    return _hostname_matches(destinations.hostname(url), patterns)


_CATEGORY_TO_TRUST_LEVEL: Final[dict[str, str]] = {
    "external": "UNTRUSTED_EXTERNAL",
    "public": "UNTRUSTED_PUBLIC",
}


def _trust_level_for_category(category: str) -> str:
    """The trust level implied by *category* when none was explicitly
    provided: ``"external"`` -> ``UNTRUSTED_EXTERNAL``, ``"public"`` ->
    ``UNTRUSTED_PUBLIC``, anything else -> ``UNKNOWN``."""
    return _CATEGORY_TO_TRUST_LEVEL.get(category, "UNKNOWN")


def _finding_to_entity(finding: dict[str, Any]) -> dict[str, Any]:
    entity = {
        "entity_type": finding.get("entity_type"),
        "start": finding.get("start"),
        "end": finding.get("end"),
        "text": finding.get("text"),
        "domain": finding.get("domain"),
        "category": finding.get("category"),
        "regulatory_tags": finding.get("regulatory_tags", []),
        "data_type": _IDENTIFIER_TYPE_TO_DATA_TYPE.get(finding.get("identifier_type")),
        "classification_level": finding.get("sensitivity_level"),
    }
    return {key: value for key, value in entity.items() if value is not None}


def _verdict_to_data_item(verdict: Verdict) -> dict[str, Any]:
    item: dict[str, Any] = {
        "entities": [_finding_to_entity(f) for f in verdict.findings],
        "list_of_entities": [f.get("entity_type") for f in verdict.findings],
        "classification_level": verdict.sensitivity_level,
        "regulatory_tags": verdict.regulatory_tags,
    }
    if verdict.primary_domain is not None:
        item["primary_domain"] = verdict.primary_domain
        item["list_of_domains"] = [verdict.primary_domain]
    if verdict.contains_identity_bundle:
        item["identity_bundles"] = ["identity_bundle"]
    return item


@dataclasses.dataclass(frozen=True)
class _Endpoint:
    """One end of an exchange, as far as the anchor facts name it."""

    name: str
    category: str
    url: str | None = None
    # From the destination catalogue; None for the sidecar's own workload,
    # which no host names (its trust level is UNKNOWN, as before).
    resolved: destinations.Resolved | None = None


def _endpoint(name: str, host: str, catalogue: destinations.Catalogue, url: str | None) -> _Endpoint:
    resolved = catalogue.resolve(host)
    return _Endpoint(name, resolved.category, url, resolved)


def _endpoints(anchor: AnchorFacts, catalogue: destinations.Catalogue) -> tuple[_Endpoint | None, _Endpoint | None]:
    """The exchange's ``(caller, callee)``, from the anchor facts. An end the
    facts do not name is ``None`` and is omitted downstream (honest absence).

    Outbound, the caller is the sidecar's own workload and the callee is the
    peer host it called, resolved through the destination catalogue. An outbound
    call whose peer host is missing or empty (or not a ``host[:port]``) went
    somewhere no entry names: its callee is the unknown destination, named ``""``
    (or as given), external and ``UNTRUSTED_EXTERNAL``
    (:data:`~sentry.data_rules.destinations.UNKNOWN_HOST`), so its request flow is
    ``external_sharing``. Without it, a call with no host had no destination and no
    event type, which no rule matches: the fallback, an allow. Inbound, the
    callee is the sidecar's own workload and the caller is not named: inbound
    ``peer.host`` is the address the workload was REACHED on, not where the
    call came from.

    The sidecar'd workload itself is in-cluster by construction — a
    structural fact, not a whitelist question. (The whitelist would misread
    it: the reached-on address is often a raw ClusterIP, which no hostname
    pattern can recognise — observed live as DG-001 false-positives on
    ordinary in-cluster a2a calls.) A full URL is composed only when the
    producer emitted a scheme (the contract's own no-guessing rule).
    """
    url = None
    if anchor.url_scheme and anchor.peer_host:
        url = f"{anchor.url_scheme}://{anchor.peer_host}{anchor.url_path or ''}"

    if anchor.direction == "outbound":
        caller = _Endpoint(anchor.self_id, "internal") if anchor.self_id else None
        # resolve("") is UNKNOWN_HOST: an empty name matches no entry, and is no service name.
        peer = anchor.peer_host or ""
        return caller, _endpoint(peer, peer, catalogue, url)

    name = anchor.self_id or anchor.peer_host
    if name is None:
        return None, None
    if anchor.direction == "inbound":
        return None, _Endpoint(name, "internal", url)
    return None, _endpoint(name, anchor.peer_host or name, catalogue, url)


def _data_source(endpoint: _Endpoint) -> dict[str, Any]:
    source: dict[str, Any] = {
        "data_source_name": endpoint.name,
        "data_source_categories": [endpoint.category],
    }
    if endpoint.url is not None:
        source["data_source_url"] = endpoint.url
    return source


def _data_destination(endpoint: _Endpoint) -> dict[str, Any]:
    """A flow's ``data_destinations`` entry: its types, category and trust
    level from the destination catalogue (docs/written-rules.md section 3), never
    a category derived from a type. The sidecar's own workload, which no
    host names, keeps the old derivation (:func:`_trust_level_for_category`:
    ``internal`` -> ``UNKNOWN``) and names no type."""
    destination: dict[str, Any] = {"data_destination_name": endpoint.name}
    if endpoint.url is not None:
        destination["data_destination_url"] = endpoint.url
    if endpoint.resolved is not None:
        destination.update(endpoint.resolved.destination_fields())
        return destination
    level = _trust_level_for_category(endpoint.category)
    destination.update(
        {
            "data_destination_categories": [endpoint.category],
            "data_destination_trust_level": level,
            "data_destination_trust_level_category": destinations.trust_level_category(level),
        }
    )
    return destination


def _event_type(source: _Endpoint | None, destination: _Endpoint | None) -> str | None:
    """What kind of event a flow is, from where its data goes and comes from.
    ``None`` (omitted) when the destination is not known."""
    if destination is None:
        return None
    if destination.category in ("external", "public"):
        return "external_sharing"
    if source is not None and source.category == "external":
        return "data_import"
    return "internal_sharing"


def _user(username: str, roles: Iterable[str]) -> dict[str, Any]:
    return {"username": username, "user_roles": list(roles)}


def _people_fields(anchor: AnchorFacts | None, people: People | None) -> dict[str, Any]:
    """Who the flow is for: ``accessing_user`` and, for several people, ``accessing_users``.

    *people* given (``None``: not given), every person: one is the ``accessing_user``; two
    or more are each in ``accessing_users``, and ``accessing_user`` is the principal they
    make together (:func:`sentry.people.principal`: the usernames joined, the roles all
    hold), as the audit span names them. Nobody states neither. Without *people*, the
    anchor's principal is the one ``accessing_user`` (dg's pipeline: one span, one
    principal), as before."""
    if people is not None:
        everyone = persons(people)
        together = principal(everyone)
        if together is None:
            return {}
        if len(everyone) == 1:
            return {"accessing_user": _user(everyone[0].username, everyone[0].roles)}
        return {
            "accessing_user": _user(together.sub, together.roles),
            "accessing_users": [_user(p.username, p.roles) for p in everyone],
        }
    if anchor is not None and anchor.principal_sub is not None:
        return {"accessing_user": _user(anchor.principal_sub, anchor.principal_roles or ())}
    return {}


def build_opa_input(
    *,
    legs: list[LegEvidence],
    span_ids: list[str],
    classifications: dict[str, Verdict | object],
    caller_entity_id: str | None,
    callee_entity_id: str | None,
    catalogue: destinations.Catalogue,
    anchor: AnchorFacts | None = None,
    inherited: labels.Inherited | None = None,
    processing_agent_names: tuple[str, ...] | None = None,
    people: People | None = None,
    exemption_agent_names: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Build the OPA runtime evaluation input for one interaction, conforming
    to ``opa_input.schema.json`` (which shares ``policy.schema.json``'s
    ``$defs`` so the two stay in sync).

    The input is ``{"flows": {"request": {...}, "response": {...}}}``: one
    flow per leg, keyed by leg, because the two legs of an exchange carry data
    in opposite directions (#271). The request flow carries the request's
    data from the caller to the callee; the response flow carries the
    response's data from the callee back to the caller. Each
    flow states its own ``data_items``, ``data_sources``,
    ``data_destinations``, ``event_type`` and ``requested_actions``
    (``send`` / ``receive``), so a rule that reads "this data, to that
    destination" is matched against data that actually travelled there.
    A leg that is not evidenced has no flow. The key lets a policy address a
    leg by name (``input.flows.response``) when it needs to relate the two.

    *anchor* carries the interaction's request-span wire facts (issue #163);
    :func:`_endpoints` reads the exchange's caller and callee from it.
    ``event_type`` comes from :func:`_event_type`, and ``accessing_user`` is
    the validated inbound principal, with its realm roles
    (``lineage.principal.roles``; ``[]`` when the span names none, which
    reads as "no roles known"). ``accessing_user`` and
    ``processing_agents`` describe the interaction, so every flow carries
    them.

    *people* (optional; :func:`sentry.decide.decide`'s caller names each person
    behind a call), when given, says who the flow is for in place of the anchor's
    principal: one person is the ``accessing_user``; several are each in
    ``accessing_users`` (``{username, user_roles}``, sorted by username then roles), with
    ``accessing_user`` the principal they make together (the usernames joined, the
    roles every one holds); nobody (empty) states neither. A rule reads
    ``accessing_users`` when the flow states it, else ``[accessing_user]``
    (:mod:`sentry.data_rules.rego`), so an exception for roles is met only when every
    person holds one of them. A single-person flow is exactly what dg's pipeline sends.

    ``processing_agents`` names each agent by its name, the ``lineage.self.id``
    its pod reports, which is what a rule's ``processing_agents`` and
    ``unless.processing_agents`` name (docs/written-rules.md section 1):
    *processing_agent_names*, the agents among the caller and the callee,
    when the caller gives them (dg's ``evidence`` does), else the two entity
    ids as given.

    *exemption_agent_names* (optional), when given, are the agents a rule's
    ``unless.processing_agents`` is read against, stated in each flow as
    ``verified_processing_agents`` (:data:`sentry.data_rules.rego.EXEMPTION_AGENTS`), while
    ``processing_agents`` still selects the rules an agent is in scope of. A caller that puts
    an agent it has not verified in *processing_agent_names*, to apply that agent's
    restrictive rules, passes the verified agents here, so the unverified agent's exceptions
    never apply. ``None`` (the default) states no such field: exceptions read
    ``processing_agents``, as before.

    A destination's types, category and trust level come from *catalogue*
    (:class:`sentry.data_rules.destinations.Catalogue`,
    docs/written-rules.md section 3), which the caller builds: the operator's entries
    and its internal-host patterns
    (:func:`~sentry.data_rules.destinations.default_catalogue`), plus any
    writer's from its store. This function reads no store and no environment.
    Rego never sees a URL's meaning, only the resolved fields. No flow states
    ``data_lineage``: dg knows of no transformation of a payload it saw on the
    wire, and the compiled policy reads a flow that states none as ``RAW``.

    Every other field this module has no source data for (``data_lineage``,
    ``scope``, the five intent strings — and each of the
    above when its facts are absent) is omitted entirely — the schema
    requires nothing, and
    an omitted field reads honestly as "unknown" where a defaulted-null or
    empty value would read as a confident (but wrong) declaration to a policy
    author. ``span_ids`` has no corresponding field in the schema; it
    identifies the OTEL evidence behind this payload but carries no
    rule-relevant content of its own.

    *inherited* (optional; dg's ``RISK_INHERITED_LABELS=on``) appends to a flow's
    ``data_items`` one more item: the labels that REACHED that leg's payload
    through label lineage (:func:`labels.data_item`), so a rule on
    ``regulatory_tags`` / ``classification_level`` fires on an inherited label
    exactly as on a detected one. ``None`` (off) leaves the input unchanged. With
    the cross-conversation switch on, the labels that rest on a crossing are a
    further item of their own, after it, and the flow's ``crossed`` field
    (:func:`labels.crossed_summary`) says how surely: the levels, whether ambiguous.
    A rule on the labels fires on a crossed label as on any other.
    """
    caller, callee = _endpoints(anchor, catalogue) if anchor is not None else (None, None)

    interaction: dict[str, Any] = {}
    processing_agents = [
        {"agent_name": name}
        for name in (
            processing_agent_names if processing_agent_names is not None else (caller_entity_id, callee_entity_id)
        )
        if name is not None
    ]
    if processing_agents:
        interaction["processing_agents"] = processing_agents
    if exemption_agent_names is not None:
        interaction[EXEMPTION_AGENTS] = [{"agent_name": name} for name in exemption_agent_names if name is not None]
    interaction.update(_people_fields(anchor, people))

    present = {*legs_evidenced(legs), *classifications}
    flows: dict[str, Any] = {}
    for leg_type in _LEG_ORDER:
        if leg_type not in present:
            continue
        source, destination = (caller, callee) if leg_type == "request" else (callee, caller)
        verdict = classifications.get(leg_type)
        flow: dict[str, Any] = {
            "data_items": ([_verdict_to_data_item(verdict)] if isinstance(verdict, Verdict) else []),
            "requested_actions": [_LEG_TYPE_TO_ACTION[leg_type]],
        }
        if inherited is not None:
            reached = inherited.crossed(leg_type)
            flow["data_items"] += [
                item
                for item in (labels.data_item(inherited.forwarded(leg_type)), labels.data_item(reached))
                if item is not None
            ]
            crossed = labels.crossed_summary(reached)
            if crossed is not None:
                flow["crossed"] = crossed
        if source is not None:
            flow["data_sources"] = [_data_source(source)]
        if destination is not None:
            flow["data_destinations"] = [_data_destination(destination)]
        event_type = _event_type(source, destination)
        if event_type is not None:
            flow["event_type"] = event_type
        flows[leg_type] = {**flow, **interaction}
    return {"flows": flows}


def _normalize_for_fingerprint(
    legs: list[LegEvidence],
    classifications: dict[str, Verdict | object],
    anchor: AnchorFacts | None = None,
    inherited: labels.Inherited | None = None,
) -> dict[str, Any]:
    # Retain record metadata as well as the rule input added by fingerprint().
    # Aggregate summaries alone cannot distinguish finding types or details.
    normalized: dict[str, Any] = {
        "legs_evidenced": legs_evidenced(legs),
        "payload_hashes": {leg.leg_type: leg.payload_hash for leg in legs},
        "classification_summary": classification_summary(classifications, inherited),
    }
    # Raw anchor facts complement the derived input: a changed observed fact
    # still invalidates the decision even when today's input mapping collapses
    # it to the same category. An empty anchor remains equivalent to no anchor.
    if anchor is not None:
        facts = _facts_dict(anchor)
        if facts:
            normalized["anchor_facts"] = facts
    return normalized


def fingerprint(
    legs: list[LegEvidence],
    classifications: dict[str, Verdict | object],
    anchor: AnchorFacts | None = None,
    inherited: labels.Inherited | None = None,
    *,
    catalogue: destinations.Catalogue,
    caller_entity_id: str | None = None,
    callee_entity_id: str | None = None,
    processing_agent_names: tuple[str, ...] | None = None,
    people: People | None = None,
    exemption_agent_names: tuple[str, ...] | None = None,
) -> str:
    """A SHA-256 digest of the canonical evidence that feeds one
    interaction risk computation: payload identity, classification metadata,
    raw anchor facts, and the complete runtime input passed to OPA. Reuse the
    input builder so finding details and inherited entities cannot drift from
    what the policy actually evaluates. Hash the serialized input so cached
    fingerprints do not retain detected or inherited matched text verbatim.

    Catalogue changes (an internal-host pattern, a written entry) that alter
    derived endpoint categories, trust levels or event types invalidate the
    digest even when raw anchor facts are unchanged. Changes producing the same
    input do not invalidate it.

    Used to detect whether evidence actually changed since the last OPA call
    (FR-DAS-014 idempotency): compare this against the fingerprint stored
    alongside the latest policy decision, not raw field-by-field comparison
    (DB round-trips return ``Decimal``/``list``/``dict`` types that mismatch
    freshly-computed Python values). In dg, migration 0029 hashes previously stored
    JSON bytes: full-input keys remain reusable; older summary-only keys
    refresh once on the next computation. Policy contents are not fingerprinted;
    policy-only changes with unchanged input still need a separate trigger.
    """
    normalized = _normalize_for_fingerprint(legs, classifications, anchor, inherited)
    normalized["opa_input"] = build_opa_input(
        legs=legs,
        span_ids=[],
        classifications=classifications,
        caller_entity_id=caller_entity_id,
        callee_entity_id=callee_entity_id,
        anchor=anchor,
        inherited=inherited,
        catalogue=catalogue,
        processing_agent_names=processing_agent_names,
        people=people,
        exemption_agent_names=exemption_agent_names,
    )
    if caller_entity_id is not None or callee_entity_id is not None:
        normalized["processing_agents"] = {
            "caller_entity_id": caller_entity_id,
            "callee_entity_id": callee_entity_id,
        }
    canonical = json.dumps(normalized, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
