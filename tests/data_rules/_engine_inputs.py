"""The engine's inputs for the compiled-Rego OPA tests, built by sentry's own
:func:`sentry.data_rules.opa_input.build_opa_input`.

#9 froze these from dg's ``build_opa_input`` (``lab-data-governance`` branch
``sentry_refactor``) while the builder was still dg's; the frozen outputs are kept as
``fixtures/dg_engine_inputs.json``, and ``test_engine_inputs_parity.py`` checks that each
input built here is the one dg built, key for key.

Each builder is the call dg's tests made (dg's ``tests/risk/rules/test_rego_opa.py`` and
``test_rego_predicates_opa.py``), with dg's internal-host patterns as catalogue entries.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sentry.classification import Verdict
from sentry.data_rules import destinations, labels, opa_input

# dg's tests ran with these patterns (``internal_patterns=["*.svc.cluster.local", "*.svc"]``),
# and with none for the runtime-predicates input.
CLUSTER = destinations.default_catalogue(["*.svc.cluster.local", "*.svc"])
NO_INTERNAL = destinations.default_catalogue([])


def exfil(peer_host: str) -> dict[str, Any]:
    """The live A/B's payload (PII and PHI, RESTRICTED, no findings) from
    ``priorauth-clinical`` to *peer_host*."""
    verdict = Verdict(
        sensitivity_level="RESTRICTED",
        regulatory_tags=["PII", "PHI"],
        contains_identity_bundle=False,
        is_personalized=True,
        primary_domain="healthcare",
        findings=[],
        model_version=1,
    )
    return opa_input.build_opa_input(
        legs=[],
        span_ids=[],
        classifications={"request": verdict},
        caller_entity_id="priorauth-clinical",
        callee_entity_id=None,
        catalogue=CLUSTER,
        anchor=opa_input.AnchorFacts(
            direction="outbound",
            peer_host=peer_host,
            url_scheme="http",
            url_path="/v1/chat/completions",
            self_id="priorauth-clinical",
        ),
    )


def leg(
    *, request_tags: list[str], response_tags: list[str], inherited: labels.Inherited | None = None
) -> dict[str, Any]:
    """An outbound call to an external peer whose two legs carry the given regulatory
    tags (``[]`` = a clean payload), with *inherited* labels carried between hops."""

    def verdict(tags: list[str]) -> Verdict:
        return Verdict(
            sensitivity_level="CONFIDENTIAL" if tags else "PUBLIC",
            regulatory_tags=tags,
            contains_identity_bundle=False,
            is_personalized=bool(tags),
            primary_domain="travel",
            findings=[],
            model_version=1,
        )

    return opa_input.build_opa_input(
        legs=[
            opa_input.LegEvidence(leg_type="request", payload_hash="h-request"),
            opa_input.LegEvidence(leg_type="response", payload_hash="h-response"),
        ],
        span_ids=[],
        classifications={"request": verdict(request_tags), "response": verdict(response_tags)},
        caller_entity_id="booking-agent",
        callee_entity_id=None,
        catalogue=CLUSTER,
        anchor=opa_input.AnchorFacts(
            direction="outbound",
            peer_host="api.partner.example:443",
            url_scheme="https",
            url_path="/v1/bookings/search",
            self_id="booking-agent",
        ),
        inherited=inherited,
    )


# An SSN (PII) the request inherited from an earlier hop of the conversation.
INHERITED_SSN = labels.Inherited(
    mode="on",
    by_leg={
        "request": [
            labels.InheritedEdge(
                trace_id="T",
                entity_type="SSN",
                regulatory_tags=("PII",),
                sensitivity_level="CONFIDENTIAL",
                match_kind="whole",
                matched_text="123-45-6789",
                matched_start=12,
                matched_end=23,
            )
        ]
    },
)


def runtime_all_predicates() -> dict[str, Any]:
    """A RESTRICTED payload with one SSN finding and an identity bundle, sent by
    ``review-agent`` for ``review-user`` to ``https://outside.example.test/data``."""
    verdict = Verdict(
        sensitivity_level="RESTRICTED",
        regulatory_tags=["PII"],
        contains_identity_bundle=True,
        is_personalized=False,
        primary_domain="finance",
        model_version=1,
        findings=[
            {
                "entity_type": "SSN",
                "start": 0,
                "end": 11,
                "text": "123-45-6789",
                "domain": "finance",
                "category": "finance.data",
                "regulatory_tags": ["PII"],
                "identifier_type": "PID",
                "sensitivity_level": "RESTRICTED",
            }
        ],
    )
    return opa_input.build_opa_input(
        legs=[opa_input.LegEvidence("request", "synthetic-request")],
        span_ids=[],
        classifications={"request": verdict},
        caller_entity_id="review-agent",
        callee_entity_id="outside-service",
        catalogue=NO_INTERNAL,
        anchor=opa_input.AnchorFacts(
            direction="outbound",
            self_id="review-agent",
            peer_host="outside.example.test",
            url_scheme="https",
            url_path="/data",
            principal_sub="review-user",
        ),
    )


ENGINE_INPUTS: dict[str, Callable[[], dict[str, Any]]] = {
    "exfil_external": lambda: exfil("api.exfil-partner.example:8000"),
    "exfil_internal": lambda: exfil("partner-echo.extern-sim.svc.cluster.local:8000"),
    "leg_clean": lambda: leg(request_tags=[], response_tags=[]),
    "leg_request_pii": lambda: leg(request_tags=["PII"], response_tags=[]),
    "leg_response_pii": lambda: leg(request_tags=[], response_tags=["PII"]),
    "leg_request_pii_response_phi": lambda: leg(request_tags=["PII"], response_tags=["PHI"]),
    "leg_response_phi": lambda: leg(request_tags=[], response_tags=["PHI"]),
    "leg_request_inherited_pii": lambda: leg(request_tags=[], response_tags=[], inherited=INHERITED_SSN),
    "runtime_all_predicates": runtime_all_predicates,
}


def engine_input(name: str) -> dict[str, Any]:
    """One engine input, freshly built."""
    return ENGINE_INPUTS[name]()
