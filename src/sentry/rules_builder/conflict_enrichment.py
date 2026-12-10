"""LLM enrichment of a structural ``ConflictReport`` (#2503).

``detect_conflicts`` (#2502, :mod:`conflict_detection`) finds allow∩deny ``(role, scope)`` overlaps
**deterministically** and returns a *structural* :class:`ConflictReport`: real ids,
``kind=DIRECT``, a synthesized ``explanation``, and no quotes (``quotes_verified=False``). This
module upgrades EXACTLY those already-found pairs — never a blind full re-survey — by running the
diagnostic ``explain``/quote pass over each one to (1) classify the ``kind`` (``direct`` vs
``coarse_scope``) and (2) extract verbatim, substring-validated ``granting_quotes`` /
``prohibiting_quotes`` from the candidate policy text.

It is invoked by ``ServicePolicyBuilder.build()`` **only when** ``detect_conflicts`` returns
conflicts, so a clean apply makes ZERO explain-LLM calls (the explain seam is
:func:`_explain_pair`). The pairs are fixed (the structural detector's output); each is explained
once against the candidate ``policy_text``. On ANY quote-validation failure the conflict is KEPT
with ``quotes_verified=False`` and the explanation falls back to the structural synthesized
description (identify-never-reconcile design decision: surface, never drop — reversing
the earlier settled design Q15/Q16, which had decided the on-``/apply`` report would be quote-less / no-LLM).
So too when a pair's explain call fails (an :class:`~sentry.llm.LLMError`): that pair keeps its
structural report, unverified. An unparseable answer (:class:`~sentry.llm.UnparseableLLMResponseError`)
is that pair's alone, and the others are still explained. An unreachable endpoint
(:class:`~sentry.llm.LLMAccessError`, after its own retry budget) or refused credentials
(:class:`~sentry.llm.LLMCredentialsError`) is the whole endpoint's: no further pair is sent, and
every remaining pair keeps its structural report, unverified.
"""

import logging

from sentry.llm import LLMAccessError, LLMCredentialsError, LLMError, LLMSettings, load_llm_settings
from sentry.models import PolicyRule

from .diagnostic import ExplainResult, quotes_verified
from .diagnostic_models import Conflict, ConflictReport
from .graph import _role_focal, _scope_focal, _structured_call
from .prompts import build_explain_messages

log = logging.getLogger(__name__)

# The failures of the whole endpoint, not of one pair: once one is raised, no pair is sent.
_ENDPOINT_ERRORS = (LLMAccessError, LLMCredentialsError)


def _explain_pair(policy_text: str, role, scope, hint: str, *, settings: LLMSettings | None = None) -> ExplainResult:
    """THE explain seam for enrichment — one structured LLM call per already-confirmed colliding
    pair. Isolated so a deterministic test can patch it and assert it is NEVER called on a clean
    apply, and so the same ``graph._structured_call`` transport-retry path drives it as the live
    proposer/auditor. ``role`` / ``scope`` are the typed IdP objects (descriptions feed the prompt);
    ``hint`` is the structural synthesized explanation used purely to locate/classify the collision."""
    return _structured_call(
        ExplainResult,
        build_explain_messages(policy_text, _role_focal(role), _scope_focal(scope), hint),
        settings=settings,
    )


def enrich_report(
    report: ConflictReport,
    rules: list[PolicyRule],
    policy_text: str,
    *,
    settings: LLMSettings | None = None,
) -> ConflictReport:
    """Return ``report`` with every conflict enriched with a classified ``kind`` + validated quotes.

    ``rules`` is the assembled rule list — it supplies the full typed ``Role`` / ``Scope`` objects
    (with descriptions) for each colliding ``(role.id, scope.id)`` pair; ``policy_text`` is the
    candidate prose each quote is validated against with the engine's own :func:`_verify_quote`
    (whitespace-normalized substring). Each conflict is explained exactly once (no full re-survey,
    never abort on the first). Quotes are verified only when there is at least one granting AND at
    least one prohibiting quote, and every quote is a verbatim substring
    (:func:`~sentry.rules_builder.diagnostic.quotes_verified`); otherwise the conflict is kept
    with ``quotes_verified=False`` and the explanation falls back to the structural synthesized
    description. ``status`` is unchanged (the conflict set is neither grown nor shrunk —
    enrichment never reconciles). A pair whose explain call fails with an
    :class:`~sentry.llm.LLMError` keeps its structural report with ``quotes_verified=False``: one
    failure never drops the report. After an unparseable answer the next pair is explained; after
    an :class:`~sentry.llm.LLMAccessError` or an :class:`~sentry.llm.LLMCredentialsError`, which
    are the endpoint's, the LLM is not called again, and every remaining pair keeps its structural
    report with ``quotes_verified=False``. ``settings`` are the LLM settings of every explain call;
    with none given, they are read once from ``LLM_*``."""
    if settings is None and report.conflicts:
        settings = load_llm_settings()
    typed = {(r.role.id, r.scope.id): (r.role, r.scope) for r in rules}
    enriched: list[Conflict] = []
    endpoint_down: LLMError | None = None
    not_sent = 0
    for c in report.conflicts:
        role, scope = typed[(c.role.id, c.scope.id)]
        if endpoint_down is not None:
            enriched.append(c.model_copy(update={"quotes_verified": False}))
            not_sent += 1
            continue
        try:
            result = _explain_pair(policy_text, role, scope, c.explanation, settings=settings)
        except LLMError as exc:
            # The sanitized error's type only: the pair is kept as the detector found it.
            log.warning(
                "conflict enrichment: the pair %s / %s was not explained (%s)", role.id, scope.id, type(exc).__name__
            )
            enriched.append(c.model_copy(update={"quotes_verified": False}))
            if isinstance(exc, _ENDPOINT_ERRORS):
                endpoint_down = exc
            continue
        granting = list(result.granting_quotes)
        prohibiting = list(result.prohibiting_quotes)
        verified = quotes_verified(granting, prohibiting, policy_text)
        enriched.append(
            c.model_copy(
                update={
                    "kind": result.kind,
                    "granting_quotes": granting,
                    "prohibiting_quotes": prohibiting,
                    "explanation": result.explanation if verified else c.explanation,
                    "quotes_verified": verified,
                }
            )
        )
    if not_sent:
        log.warning(
            "conflict enrichment: the LLM endpoint failed (%s); %d remaining pair(s) not sent, kept structural",
            type(endpoint_down).__name__,
            not_sent,
        )
    return report.model_copy(update={"conflicts": enriched})
