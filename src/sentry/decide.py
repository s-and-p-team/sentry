"""The direct call: one call that decides a tool call's data, with no span pipeline.

:func:`decide` takes what an integration knows of one outbound MCP tool call (its
arguments, the host it goes to, the agent making it and the people it is made for) and
decides it against the data rules in force, as dg's pipeline would for the same call
seen on the wire:

1. **Classify** the arguments (:func:`sentry.classification.classify`, through the
   *detector* given): the request's verdict and findings.
2. **Build the request flow** (:func:`sentry.data_rules.opa_input.build_opa_input`)
   from the anchor facts dg reads off the request span of such a call: outbound, the
   peer *host* (its types, category and trust level from *catalogue*), the *agent* as
   the caller and the one processing agent, ``https`` and ``/mcp``, and every one of the
   *people* (:func:`sentry.people.persons`): one is the flow's ``accessing_user``, several
   are its ``accessing_users``, so an exception for roles is met only when every person
   holds one of them for a restrictive rule, and when any person does for a permissive
   one. Only the request leg is evidenced: the call has not been made.
3. **Ask OPA** (:meth:`sentry.data_rules.opa.OpaClient.evaluate`) for the decision of
   the compiled policy the caller has published to that OPA (:mod:`sentry.store.publish`).
4. **Map the fired rules to their sentences** from OPA's answer alone
   (``rule_explanations``: the policy OPA serves states each written rule's sentence), so
   another replica's write, which renumbers the rule ids, never makes them stale. A fired
   rule the answer gives none for has none, as a shipped rule has none.
5. **Return** a :class:`Decision`: the outcome, OPA's enforcement type and risk level,
   the fired rules, their sentences, the data's labels, what the data carries in plain
   words (:mod:`sentry.carries`), and the caller's verdict
   (:func:`sentry.data_rules.policy_text.caller_verdict`: a block, and every other
   restrictive outcome, refused with a note; a permissive one allowed).

**Fails closed.** OPA unreachable, too slow or answering nonsense, no detector
(``detector=None``: :data:`NO_CLASSIFIER`; pass
:class:`~sentry.classification.NullDetector` to classify with none), a detector that
fails, a live catalogue that cannot be read, or a decision with no enforcement type or
one dg's vocabulary does not name, is the outcome :data:`UNDECIDED`, with a reason,
never :data:`ALLOW`. So is every other failure of reading the people (of the wrong
shape), classifying, building or sending OPA's input, and mapping the fired rules to
their sentences, a programming error too (logged with its exception's type), and
arguments whose classifiable text is past *max_classifiable_text*
(:data:`MAX_CLASSIFIABLE_TEXT`), which are never classified in part: neither
:func:`decide` nor :func:`decide_classified` raises.

**The audit span** (optional): with an *audit* sender (:class:`sentry.audit.AuditSender`,
dg's receiver), a span of the decided call goes to dg on a background thread. Nothing it
does, fails or raises changes or delays the decision. Its ``lineage.principal`` is the
people's one principal (:func:`sentry.people.principal`): the usernames joined, and the
roles every person holds, the only roles that can be said of all of them in dg's one list.

:func:`decide_classified` is steps 2 to 5 for a caller that classified the arguments
itself and holds the :class:`~sentry.classification.Verdict`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import uuid
import warnings
from typing import Any, Final, Protocol

from sentry import carries as _carries
from sentry.audit import AuditSender, serialise_arguments, utf8
from sentry.classification import Detector, Verdict, classify, detector_model_version, is_projectable, project
from sentry.data_rules import destinations
from sentry.data_rules.opa import OpaClient
from sentry.data_rules.opa_input import AnchorFacts, LegEvidence, build_opa_input
from sentry.data_rules.policy_text import caller_verdict
from sentry.data_rules.written import ComposedPolicy
from sentry.people import People, Persons, Principal, persons, principal
from sentry.util.text import is_text

__all__ = [
    "ALLOW",
    "BLOCK",
    "MAX_CLASSIFIABLE_TEXT",
    "NO_CLASSIFIER",
    "UNDECIDED",
    "Decision",
    "decide",
    "decide_classified",
    "labels_of",
    "request_input",
]

log = logging.getLogger(__name__)

#: The outcomes. A block is the caller's verdict ``block``: OPA's ``block``, or one of the
#: restrictive outcomes this version refuses (:data:`~sentry.data_rules.policy_text.REFUSED_OUTCOMES`).
#: An allow is a permissive outcome (:data:`sentry.severity.PERMISSIVE_ENFORCEMENT`); anything
#: else is undecided.
ALLOW = "allow"
BLOCK = "block"
UNDECIDED = "undecided"

#: The most classifiable text :func:`decide` classifies, in characters (1 MiB): past it the
#: call is refused, undecided, never classified in part. A huge argument made thousands of
#: 512-token windows for the model; a prefix classified and allowed would let the rest go
#: unread.
MAX_CLASSIFIABLE_TEXT = 1 << 20

#: Why :func:`decide` is :data:`UNDECIDED` when it is given no detector (``detector=None``):
#: it never classifies with the no-op detector unasked, which finds nothing and lets every
#: call through a policy that refuses only the data it finds. A caller that means to
#: classify with no classifier passes :class:`~sentry.classification.NullDetector` itself.
NO_CLASSIFIER = "no classifier configured"

#: Why :func:`decide` is :data:`UNDECIDED` for arguments that hold a surrogate code point:
#: a lone one, or a valid pair given as two code units; both are refused, so the reason
#: names neither.
_NOT_WELL_FORMED = "the arguments are not well-formed Unicode (surrogate code units)"

#: The *policy* parameter's default: not given. :func:`decide` and :func:`decide_classified`
#: no longer read a policy (the fired rules' sentences are OPA's answer's alone); one given,
#: ``None`` included, is warned of (:data:`POLICY_DEPRECATED`).
_NOT_GIVEN: Final[Any] = object()

#: The :class:`DeprecationWarning` a *policy* given to :func:`decide` or
#: :func:`decide_classified` raises. The parameter will be removed in a later release; a
#: caller drops the argument, and nothing else changes (it is not read).
POLICY_DEPRECATED = (
    "decide(policy=...) is deprecated and not read: the fired rules' sentences are OPA's answer's "
    "alone; drop the argument, it will be removed in a later release"
)


def _warn_policy(policy: Any) -> None:
    if policy is not _NOT_GIVEN:
        warnings.warn(POLICY_DEPRECATED, DeprecationWarning, stacklevel=3)


# The anchor facts of an outbound MCP tool call, as the sidecar's request span states them.
_URL_SCHEME = "https"
_MCP_PATH = "/mcp"
_REQUEST = "request"


class _CatalogueSource(Protocol):
    def get(self) -> destinations.Catalogue: ...


@dataclasses.dataclass(frozen=True)
class Decision:
    """What :func:`decide` decided for one tool call.

    - ``outcome``: :data:`ALLOW`, :data:`BLOCK` or :data:`UNDECIDED` (no decision: OPA
      or the detector failed, or OPA's enforcement type is missing or unknown; ``reason``
      says why, for a log).
    - ``enforcement_type``, ``risk_level``, ``triggered_rules``: OPA's decision, as the
      compiled policy gives it (``triggered_rules`` keyed ``org/<id>`` or
      ``agent/<agent>/<id>``, and the policy's fallback rule when nothing else fired).
    - ``sentences``: the written rules' sentences among ``triggered_rules``, in order,
      each once, as OPA's answer states them (``rule_explanations``); a shipped rule has none.
    - ``labels``: the distinct categories of the arguments' findings (a finding's entity
      type when it has none), sorted: what dg's verdict service answers as ``labels``.
    - ``carries``: for a block, what the data carries in plain words, and for a soft
      outcome what the policy asked for (:func:`sentry.carries.carries`); else ``None``.
    - ``verdict``: the caller's verdict (:func:`~sentry.data_rules.policy_text.caller_verdict`),
      ``{"verdict": "block" | "allow", "note"?, "quotes"?}``; ``None`` when undecided.
    - ``interaction_id``: the id OPA was asked under (given, or generated).
    - ``audit``: the audit span's ``(trace id, exchange id)``, hex, when one was queued
      (``None`` when the sender's queue was full and dropped it).
    """

    outcome: str
    enforcement_type: str | None
    risk_level: str | None
    triggered_rules: tuple[str, ...]
    sentences: tuple[str, ...]
    labels: tuple[str, ...]
    carries: str | None
    verdict: dict[str, Any] | None
    interaction_id: str
    reason: str | None = None
    audit: tuple[str, str] | None = None

    @property
    def allowed(self) -> bool:
        return self.outcome == ALLOW


def _label(finding: Any) -> str | None:
    if isinstance(finding, dict):
        for key in ("category", "entity_type"):
            value = finding.get(key)
            if isinstance(value, str) and value:
                return value
    return None


def labels_of(verdict: Verdict) -> tuple[str, ...]:
    """The verdict's labels: its findings' distinct categories (an entity type when a
    finding has none), sorted (dg's verdict service's ``labels``)."""
    return tuple(sorted({name for finding in verdict.findings if (name := _label(finding))}))


def _text_hash(text: str) -> str:
    """The payload hash of *text*: :func:`decide` hashes the same text the audit span carries
    (:func:`sentry.audit.arguments_json`), as the span encodes it (:func:`sentry.audit.utf8`:
    a lone surrogate as one U+FFFD, a pair given as two code units as its character), so the
    two agree for any text and the hash never raises."""
    return hashlib.sha256(utf8(text)).hexdigest()


def _classifiable_text(arguments: Any, text: str) -> str | None:
    """*text* (``arguments_json(arguments)``) when it is the arguments' classifiable text
    too: when the projection serialises them whole (:func:`~sentry.classification.is_projectable`
    is false), as :func:`~sentry.audit.arguments_json` does, and they are not ``None``
    (which the projection serialises as ``null``, the audit as ``{}``). Else ``None``: the
    projection is another text (a bare string, the message bodies and the rest), which
    :func:`decide` projects itself (:func:`~sentry.classification.project`)."""
    if arguments is None or is_projectable(arguments):
        return None
    return text


def _catalogue(catalogue: destinations.Catalogue | _CatalogueSource) -> destinations.Catalogue:
    return catalogue if isinstance(catalogue, destinations.Catalogue) else catalogue.get()


def _peer_host(host: Any) -> str:
    """*host* (``host[:port]`` or a URL) as ``host[:port]`` (:func:`~sentry.data_rules.destinations.host_port`),
    the anchor's peer host and the audit span's: a URL would be the destination's name, and
    its URL ``https://https://...``. A value that is not a ``host[:port]`` is kept as given,
    and a missing one (``None``, or not a string) is ``""``: either is a destination no
    entry names, the unknown one (:func:`sentry.data_rules.opa_input.build_opa_input`)."""
    if not isinstance(host, str):
        return ""
    return destinations.host_port(host) or host


def request_input(
    verdict: Verdict,
    *,
    host: str,
    agent: str,
    catalogue: destinations.Catalogue,
    people: People | None = None,
    principal: Principal | None = None,
    payload_hash: str | None = None,
) -> dict[str, Any]:
    """OPA's input for one outbound MCP tool call: its request flow, as dg builds it for
    the same call from the sidecar's request span (``evidence.py``'s anchor facts and
    processing agents, ``compute.py``'s call of :func:`build_opa_input`).

    Who the call is for is *people*, every person (one ``accessing_user``, or several
    ``accessing_users``), or, when *people* is not given, one *principal*, as a span names
    one (``accessing_user`` alone). *host* is ``host[:port]`` or a URL; an empty, missing or
    unparseable one is a destination no entry names (external, ``UNTRUSTED_EXTERNAL``)."""
    return _request_input(
        verdict,
        host=_peer_host(host),
        agent=agent,
        catalogue=catalogue,
        people=people,
        principal=principal,
        payload_hash=payload_hash,
    )


def _request_input(
    verdict: Verdict,
    *,
    host: str,
    agent: str,
    catalogue: destinations.Catalogue,
    people: People | None,
    principal: Principal | None,
    payload_hash: str | None,
) -> dict[str, Any]:
    """:func:`request_input` for a *host* already ``host[:port]``."""
    anchor = AnchorFacts(
        direction="outbound",
        peer_host=host,
        self_id=agent,
        url_scheme=_URL_SCHEME,
        url_path=_MCP_PATH,
        principal_sub=principal.sub if principal is not None else None,
        principal_roles=principal.roles if principal is not None else None,
    )
    opa_input = build_opa_input(
        legs=[LegEvidence(leg_type=_REQUEST, payload_hash=payload_hash)],
        span_ids=[],
        classifications={_REQUEST: verdict},
        caller_entity_id=agent,
        callee_entity_id=None,
        catalogue=catalogue,
        anchor=anchor,
        processing_agent_names=(agent,),
        people=people,
    )
    return opa_input


def _audit(
    audit: AuditSender | None,
    *,
    agent: str,
    host: str,
    tool: str | None,
    arguments: Any,
    people: Persons,
    refused: bool,
    arguments_text: str | None = None,
) -> tuple[str, str] | None:
    """Send the decision's audit span, when there is a sender. Never raises: the people's
    principal is made, and the span encoded, inside the one guard."""
    if audit is None:
        return None
    try:
        return audit.record(
            agent=agent,
            host=host,
            tool=tool,
            arguments=arguments,
            principal=principal(people),
            refused=refused,
            arguments_text=arguments_text,
        )
    except Exception as exc:  # noqa: BLE001 - the audit never changes a decision
        log.warning("audit: the decision's span was not sent (%s)", type(exc).__name__)
        return None


def _undecided(interaction_id: str, reason: str, labels: tuple[str, ...] = ()) -> Decision:
    return Decision(
        outcome=UNDECIDED,
        enforcement_type=None,
        risk_level=None,
        triggered_rules=(),
        sentences=(),
        labels=labels,
        carries=None,
        verdict=None,
        interaction_id=interaction_id,
        reason=reason,
    )


def _failed(interaction_id: str, what: str, exc: Exception, labels: tuple[str, ...] = ()) -> Decision:
    """:data:`UNDECIDED` because *what* failed with *exc*, logged with the exception's
    type (never its message, which may quote the call's data). Whatever the error, also
    a programming error, the call is refused, never allowed."""
    log.warning("decide: %s (%s)", what, type(exc).__name__)
    return _undecided(interaction_id, f"{what} ({type(exc).__name__})", labels)


def _decided(
    verdict: Verdict,
    *,
    host: str,
    agent: str,
    people: Persons,
    catalogue: destinations.Catalogue | _CatalogueSource,
    opa: OpaClient,
    interaction_id: str,
    payload_hash: str | None,
) -> Decision:
    try:
        labels = labels_of(verdict)
    except Exception as exc:  # noqa: BLE001 - a verdict that cannot be read is no reason to allow
        return _failed(interaction_id, "the verdict's labels could not be read", exc)
    try:
        resolved = _catalogue(catalogue)
    except Exception as exc:  # noqa: BLE001 - a destination not known is no reason to allow
        return _failed(interaction_id, "the destination catalogue could not be read", exc, labels)
    try:
        opa_input = _request_input(
            verdict,
            host=host,
            agent=agent,
            people=people,
            principal=None,
            catalogue=resolved,
            payload_hash=payload_hash,
        )
    except Exception as exc:  # noqa: BLE001 - an input that cannot be built is no reason to allow
        return _failed(interaction_id, "OPA's input could not be built", exc, labels)
    try:
        answer = opa.evaluate(interaction_id=interaction_id, opa_input=opa_input)
    except Exception as exc:  # noqa: BLE001 - OpaError; or e.g. a value JSON cannot encode, an invalid URL
        # The exception's type only, never its message or OPA's answer (OpaError.detail),
        # which may quote the call's data.
        return _failed(interaction_id, "no decision from OPA", exc, labels)
    try:
        return _answered(answer, labels=labels, interaction_id=interaction_id)
    except Exception as exc:  # noqa: BLE001 - a decision that cannot be said is no reason to allow
        return _failed(interaction_id, "OPA's decision could not be mapped to its sentences", exc, labels)


def _sentences(answer: Any) -> tuple[str, ...]:
    """The sentences of *answer*'s fired rules, in their order, each once: OPA's own
    (``rule_explanations``), from the policy it serves, never a local copy, which is stale
    once another replica's write renumbers the rule ids. A fired rule it gives none for has
    none, and a block with no sentence is the caller's to word, as a shipped rule's is."""
    said = answer.rule_explanations
    return tuple(dict.fromkeys(text for key in answer.triggered_rules if (text := said.get(key))))


def _answered(answer: Any, *, labels: tuple[str, ...], interaction_id: str) -> Decision:
    """OPA's *answer* as a :class:`Decision`: its fired rules' sentences, and the caller's verdict."""
    sentences = _sentences(answer)
    said = caller_verdict(answer.enforcement_type, list(sentences))
    if said["verdict"] == "undecided":
        log.warning("decide: %s", said["reason"])
        return dataclasses.replace(
            _undecided(interaction_id, said["reason"], labels),
            enforcement_type=answer.enforcement_type,
            risk_level=answer.risk_level,
            triggered_rules=tuple(answer.triggered_rules),
            sentences=sentences,
        )
    outcome = BLOCK if said["verdict"] == "block" else ALLOW
    return Decision(
        outcome=outcome,
        enforcement_type=answer.enforcement_type,
        risk_level=answer.risk_level,
        triggered_rules=tuple(answer.triggered_rules),
        sentences=sentences,
        labels=labels,
        carries=_carries.carries(labels, answer.enforcement_type) if outcome == BLOCK else None,
        verdict=said,
        interaction_id=interaction_id,
    )


def _read_people(people: People | None, interaction_id: str) -> Persons | Decision:
    """*people* read once (:func:`sentry.people.persons`), or the :data:`UNDECIDED`
    decision for people of the wrong shape (a single person or mapping, a string, roles
    that are not a list of strings)."""
    try:
        return persons(people)
    except Exception as exc:  # noqa: BLE001 - people that cannot be read are no reason to allow
        return _failed(interaction_id, "the people could not be read", exc)


def _with_audit(decision: Decision, audit: AuditSender | None, *, people: Persons, **call: Any) -> Decision:
    ids = _audit(audit, people=people, refused=not decision.allowed, **call)
    return dataclasses.replace(decision, audit=ids) if ids else decision


def decide_classified(
    verdict: Verdict,
    *,
    host: str,
    agent: str,
    people: People | None,
    catalogue: destinations.Catalogue | _CatalogueSource,
    opa: OpaClient,
    policy: ComposedPolicy | None = _NOT_GIVEN,
    interaction_id: str | None = None,
    audit: AuditSender | None = None,
    tool: str | None = None,
    arguments: Any = None,
    payload_hash: str | None = None,
    arguments_text: str | None = None,
) -> Decision:
    """:func:`decide` for arguments already classified: *verdict* is their
    :class:`~sentry.classification.Verdict`. *arguments* are only for the audit span;
    *arguments_text* is ``sentry.audit.arguments_json(arguments)`` when the caller holds
    it (:func:`decide` does), so the span does not serialise them again. *policy* is
    deprecated and not read, as :func:`decide`'s."""
    _warn_policy(policy)
    return _classified(
        verdict,
        host=_peer_host(host),
        agent=agent,
        people=people,
        catalogue=catalogue,
        opa=opa,
        interaction_id=interaction_id,
        audit=audit,
        tool=tool,
        arguments=arguments,
        payload_hash=payload_hash,
        arguments_text=arguments_text,
    )


def _classified(
    verdict: Verdict,
    *,
    host: str,
    agent: str,
    people: People | None,
    catalogue: destinations.Catalogue | _CatalogueSource,
    opa: OpaClient,
    interaction_id: str | None,
    audit: AuditSender | None,
    tool: str | None,
    arguments: Any,
    payload_hash: str | None,
    arguments_text: str | None,
) -> Decision:
    """:func:`decide_classified` for a *host* already ``host[:port]``."""
    interaction_id = interaction_id or uuid.uuid4().hex
    call = {"agent": agent, "host": host, "tool": tool, "arguments": arguments, "arguments_text": arguments_text}
    everyone = _read_people(people, interaction_id)
    if isinstance(everyone, Decision):
        return _with_audit(everyone, audit, people=Persons(), **call)
    try:
        decision = _decided(
            verdict,
            host=host,
            agent=agent,
            people=everyone,
            catalogue=catalogue,
            opa=opa,
            interaction_id=interaction_id,
            payload_hash=payload_hash,
        )
    except Exception as exc:  # noqa: BLE001 - the last guard: whatever failed, the call is refused
        decision = _failed(interaction_id, "the call could not be decided", exc)
    return _with_audit(decision, audit, people=everyone, **call)


def decide(
    arguments: Any,
    *,
    host: str,
    agent: str,
    people: People | None,
    catalogue: destinations.Catalogue | _CatalogueSource,
    detector: Detector | None,
    opa: OpaClient,
    policy: ComposedPolicy | None = _NOT_GIVEN,
    interaction_id: str | None = None,
    audit: AuditSender | None = None,
    tool: str | None = None,
    max_classifiable_text: int = MAX_CLASSIFIABLE_TEXT,
) -> Decision:
    """Decide one outbound MCP tool call's data (the module docstring).

    - *arguments*: the tool call's arguments (JSON-shaped), classified as dg classifies
      a request span's ``input.value``.
    - *host*: the MCP server's host (``host[:port]`` or a URL, reduced to ``host[:port]``
      for the flow and the audit span), resolved in *catalogue*:
      a :class:`~sentry.data_rules.destinations.Catalogue`, or anything with a ``get()``
      returning one (:class:`sentry.store.CachedCatalogue`).
    - *agent*: the processing agent, by the name dg's rules use for it.
    - *people*: the people the call is made for, each a :class:`~sentry.people.Person`
      or a ``{"username", "roles"}`` mapping; empty or ``None`` for nobody. Every person
      is in the flow: an exception for roles of a restrictive rule is met when each holds
      one of them, of a permissive rule when any one does.
    - *policy*: **deprecated**, not read: the fired rules' sentences are OPA's answer's
      alone. Still taken, so a caller that passes it (the DAM extension) keeps working, but
      passing it (``None`` included) emits a :class:`DeprecationWarning`
      (:data:`POLICY_DEPRECATED`); it will be removed in a later release. Drop the argument.
    - *detector*: finds the arguments' findings; the verdict's ``model_version`` is the
      detector's (:func:`~sentry.classification.detector_model_version`). ``None`` is no
      classifier: :data:`UNDECIDED` (:data:`NO_CLASSIFIER`), never the no-op detector
      unasked. To classify with no classifier, pass
      :class:`~sentry.classification.NullDetector` (it finds nothing).
    - *interaction_id*: the id OPA is asked under; one is generated when none is given.
    - *audit*: dg's receiver, to send a span of the decision to, without waiting.
    - *tool*: the tool's name, for the audit span (``mcp.tool``) only.
    - *max_classifiable_text*: the most classifiable text classified, in characters
      (:data:`MAX_CLASSIFIABLE_TEXT`, 1 MiB, by default). Arguments whose text is longer are
      refused, :data:`UNDECIDED` ("the arguments are too large to classify"), never
      classified in part, and the audit span is still sent.
    """
    _warn_policy(policy)
    interaction_id = interaction_id or uuid.uuid4().hex
    host = _peer_host(host)  # once: the flow and the audit span name the same host[:port]
    call: dict[str, Any] = {"agent": agent, "host": host, "tool": tool, "arguments": arguments}
    everyone = _read_people(people, interaction_id)
    if isinstance(everyone, Decision):
        return _with_audit(everyone, audit, people=Persons(), **call)
    try:
        # The arguments are serialised once: the payload hash, the audit span and, where
        # it is the same text, the classification read this one text.
        text, not_serialisable = serialise_arguments(arguments)
        call["arguments_text"] = text
        if not_serialisable is not None:
            # Refused, and recorded: the span carries the flagged text, with the denied
            # response, as for any refused call.
            log.warning("decide: the arguments are not serialisable as JSON (%s)", not_serialisable)
            return _with_audit(
                _undecided(interaction_id, f"the arguments are not serialisable as JSON ({not_serialisable})"),
                audit,
                people=everyone,
                **call,
            )
        payload_hash = _text_hash(text)
        # Well-formed Unicode: no surrogate code point, which UTF-8 has no form for. A lone
        # surrogate is refused, and so is a pair given as two code units (the span and the
        # hash read it as its character, but the classifier would read two code units):
        # fail closed. NUL is text here: the arguments are never stored.
        if not is_text(text, nul=True):
            # Refused as before, and now recorded: the span carries the text with U+FFFD
            # in place of each lone surrogate, as the payload hash read it.
            log.warning("decide: %s", _NOT_WELL_FORMED)
            return _with_audit(
                _undecided(interaction_id, _NOT_WELL_FORMED),
                audit,
                people=everyone,
                **call,
            )
        classifiable = _classifiable_text(arguments, text)
        if classifiable is None:
            classifiable = project(arguments)
        if len(classifiable) > max_classifiable_text:
            # Refused, never a prefix classified and allowed; recorded as any refused call.
            log.warning("decide: the arguments are too large to classify (%d characters)", len(classifiable))
            return _with_audit(
                _undecided(
                    interaction_id,
                    f"the arguments are too large to classify (more than {max_classifiable_text} characters)",
                ),
                audit,
                people=everyone,
                **call,
            )
        if detector is None:
            # Fail closed: no classifier is no reason to find nothing. NullDetector() is the
            # explicit opt-in to classify without one.
            log.warning("decide: %s", NO_CLASSIFIER)
            return _with_audit(_undecided(interaction_id, NO_CLASSIFIER), audit, people=everyone, **call)
        verdict = classify(payload_hash, arguments, detector, detector_model_version(detector), text=classifiable)
    except Exception as exc:  # noqa: BLE001 - a call that cannot be classified is not allowed
        return _with_audit(
            _failed(interaction_id, "the arguments could not be classified", exc), audit, people=everyone, **call
        )
    return _classified(
        verdict,
        host=host,
        agent=agent,
        people=everyone,
        catalogue=catalogue,
        opa=opa,
        interaction_id=interaction_id,
        audit=audit,
        tool=tool,
        arguments=arguments,
        payload_hash=payload_hash,
        arguments_text=text,
    )
