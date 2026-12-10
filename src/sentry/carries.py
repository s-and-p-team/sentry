"""What a call's data carries, in plain words: the labels of its findings as a refusal says them.

A **label** is a finding's category in the entity table (``person.contact``,
``finance.pci``; the entity type when the table gives none), the names dg's verdict
service answers in ``labels`` and :func:`sentry.decide.decide` returns in
:attr:`~sentry.decide.Decision.labels`. Moved from the DAM data check
(lab-data-governance ``demos/dam/policy-service/dg_check.py``), which said them to the
person refused:

- :func:`labels_in_words`: the labels as one phrase ("personal contact details and an
  address" ...);
- :func:`carries`: that phrase, and for an outcome other than a block, what the policy
  asked for (:data:`ASKED_FOR`), "which is not done yet".

What comes from the entity table (sentry's ``EntityTypesForTokenClassification_with_tags.csv``,
through :func:`sentry.classification.config.load_entity_metadata`) is not repeated here:

- the categories there are (:func:`categories`);
- which are **context only** (:func:`context_only_labels`): a category none of whose
  entity types carries a PII, PHI, PCI or CREDENTIALS tag, only PI. On its own such a
  finding triggers no shipped rule, so a refusal names it only when nothing else is there.

The table has no words for a category, so :data:`LABEL_WORDS` gives them, keyed by the
table's categories (a test holds every key to one: the DAM check's ``person.personal``,
which no entity type has, is gone); a category it does not name reads as its second
part, "``<part>`` information" (``person.device``: "device information").

Standard library, the classifier's config and the caller's rule's notes
(:mod:`sentry.data_rules.policy_text`) only: nothing heavy.
"""

from __future__ import annotations

import functools
from collections.abc import Iterable, Mapping

from sentry.classification.config import load_entity_metadata
from sentry.data_rules.policy_text import REFUSED_OUTCOMES

__all__ = [
    "ASKED_FOR",
    "DECISIVE_TAGS",
    "LABEL_WORDS",
    "NOTHING_NAMED",
    "carries",
    "categories",
    "context_only_labels",
    "label_words",
    "labels_in_words",
]

#: How a refusal says what kind of data the arguments carry, per entity-table category.
LABEL_WORDS: dict[str, str] = {
    "person.govID": "a government ID or a person's name",
    "person.operationalID": "an operational identifier",
    "person.security": "credentials or a username",
    "person.contact": "personal contact details",
    "person.places": "an address",
    "person.employment": "employment information",
    "person.organization": "an organization's name",
    "finance.pci": "payment card data",
    "finance.banking": "banking details",
    "finance.tax": "a tax identifier",
    "medical.identifiers": "medical identifiers",
    "medical.codes": "medical codes",
}

#: How a refusal names what the policy asked for, for an outcome other than a block: the
#: caller's own note (:data:`sentry.data_rules.policy_text.REFUSED_OUTCOMES`, the contract's
#: wording), so a refusal's ``note`` and its ``carries`` say the same thing. The same map,
#: not a copy: read-only by convention.
ASKED_FOR: Mapping[str, str] = REFUSED_OUTCOMES

#: The regulatory tags that make a category decisive: a finding with none of them is PI only.
DECISIVE_TAGS = frozenset({"PII", "PHI", "PCI", "CREDENTIALS"})

#: What a refusal says when no label is known.
NOTHING_NAMED = "sensitive data"


@functools.lru_cache(maxsize=1)
def _tags_by_category() -> dict[str, frozenset[str]]:
    by_category: dict[str, set[str]] = {}
    for metadata in load_entity_metadata().values():
        if metadata["category"]:
            by_category.setdefault(metadata["category"], set()).update(metadata["regulatory_tags"])
    return {category: frozenset(tags) for category, tags in by_category.items()}


@functools.lru_cache(maxsize=1)
def categories() -> frozenset[str]:
    """Every category the entity table names."""
    return frozenset(_tags_by_category())


@functools.lru_cache(maxsize=1)
def context_only_labels() -> frozenset[str]:
    """The categories whose entity types carry no tag of :data:`DECISIVE_TAGS`: context only.
    Computed once: the entity table is immutable package data."""
    return frozenset(c for c, tags in _tags_by_category().items() if not tags & DECISIVE_TAGS)


def label_words(label: str) -> str:
    """One label in words: :data:`LABEL_WORDS`, else its part after the dot, "information"."""
    return LABEL_WORDS.get(label) or (label.split(".", 1)[1] + " information" if "." in label else label)


def _join(words: list[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def labels_in_words(labels: Iterable[str]) -> str:
    """The labels as one phrase, each kind of data once. Context-only labels are left out
    unless nothing else is there; no label at all reads :data:`NOTHING_NAMED`."""
    labels = list(labels)
    context_only = context_only_labels()
    decisive = [label for label in labels if label not in context_only] or labels
    words: list[str] = []
    for label in decisive:
        word = label_words(label)
        if word not in words:
            words.append(word)
    return _join(words) if words else NOTHING_NAMED


def carries(labels: Iterable[str], enforcement_type: str | None = None) -> str:
    """What a refusal says the arguments carry: :func:`labels_in_words`, and for an outcome
    of :data:`ASKED_FOR`, what the policy asked for, "which is not done yet"."""
    words = labels_in_words(labels)
    if enforcement_type in ASKED_FOR:
        words = f"{words}, and {ASKED_FOR[enforcement_type]}, which is not done yet"
    return words
