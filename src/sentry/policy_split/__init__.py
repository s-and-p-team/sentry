"""The Company Policy Splitter: a security policy, one plain-language text (an organisation's, or one
agent's), split into the rules Sentry enforces on an agent's tool calls.

- **Role rules** (aiac, access control): who may make which operations, or use which agent: what
  is decided without looking inside the call's content. Each names the operations or the agents it
  covers, by the names it was given, the roles it names, and its kind: a ``grant`` opens the
  operations to a person holding one of the roles ("may", "can"), a ``restrict`` refuses them to a
  person holding none ("only", "used by ... only").
- **Data rules** (dg): which data may go where, decided by looking inside the call's content (its
  entity types, tags, classification or category). Each is dg's own rule format filled from one
  sentence, with ``source_text`` (the sentence, verbatim) and ``unless`` (who it does not apply to),
  checked against dg's schema and the values of dg's enums and entity list (``dg_rules``).
- **Unclear**: sentences the split reports, with a reason, rather than enforce: a sentence no rule
  field expresses, a conflict (the stricter sentence is kept), an instruction inside the policy.
  A sentence that only permits what is allowed anyway makes nothing and is listed in
  ``already_allowed``. A sentence the split placed nowhere is reported too (``NOT_SPLIT``).
- **Unmatched**: role rules refused for their quote, their kind or their names, and grants that
  cover every operation through every agent, by empty lists or by listing each of two or more
  (``blanket``: a
  grant names what it allows).

``split`` is one LLM pass. Each rule's text is verbatim (``quoted``: a role rule's clause, a data
rule's whole sentence; one that is not is asked for once more; still not, it is refused, never
quoted by a guess). Each role rule is a grant or a restrict as the model classified it
(``classified``). Each data sentence's rules are checked; a sentence whose rules fail is asked for
once more, given the errors; still failing, it is reported in unclear, never kept in part
(``written``). ``checked`` then moves every role rule that names something not given to unmatched.

The same component splits an organisation's policy and one agent's: for an agent's policy, the
caller gives that agent alone as the agents, its own operations, and its scope (``agent_scope``),
which every data rule of it carries.

The component knows no platform: the caller gives the policy text, the operations (name ->
description), the agents (name -> description) and the roles. dg's catalogue and dg's vocabulary
(its rule schema and entity list) default to the ones sentry ships, read in-process
(``shipped_catalogue``, ``shipped_vocabulary``): the split needs no HTTP call to dg. A caller that
wants a running dg's reads them with ``fetch_dg_catalogue`` (dg's API) and ``fetch_dg_vocabulary`` (a
path or a URL); each raises rather than return nothing, and then the split does not run. The LLM
settings are passed in (``settings``); none given, the ``LLM_*`` environment's (``sentry.llm``).
The caller maps the Split onto its own enforcement points.

Needs the ``llm`` extra.
"""

from .dg_catalogue import DgCatalogueUnavailable, catalogue_of, fetch_dg_catalogue, shipped_catalogue
from .dg_rules import ORGANISATION, OUTCOMES, agent_scope, errors_of, template
from .dg_vocabulary import (
    DgVocabulary,
    DgVocabularyUnavailable,
    fetch_dg_vocabulary,
    shipped_vocabulary,
    vocabulary_of,
)
from .models import DataRule, RoleRule, Split, Unclear
from .split import (
    GRANT_NAMES_NOTHING,
    KIND_UNCLEAR,
    NOT_A_DG_RULE,
    NOT_SPLIT,
    NOT_VERBATIM,
    blanket,
    checked,
    classified,
    quoted,
    refused,
    split,
    unclear,
    written,
)

__all__ = [
    "GRANT_NAMES_NOTHING",
    "KIND_UNCLEAR",
    "NOT_A_DG_RULE",
    "NOT_SPLIT",
    "NOT_VERBATIM",
    "ORGANISATION",
    "OUTCOMES",
    "DataRule",
    "DgCatalogueUnavailable",
    "DgVocabulary",
    "DgVocabularyUnavailable",
    "RoleRule",
    "Split",
    "Unclear",
    "agent_scope",
    "blanket",
    "catalogue_of",
    "checked",
    "classified",
    "errors_of",
    "fetch_dg_catalogue",
    "fetch_dg_vocabulary",
    "quoted",
    "refused",
    "shipped_catalogue",
    "shipped_vocabulary",
    "split",
    "template",
    "unclear",
    "vocabulary_of",
    "written",
]
