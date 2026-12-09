"""What the data carries, in plain words (``sentry.carries``): the DAM data check's words."""

from __future__ import annotations

import pytest

from sentry import carries


def test_the_words_name_only_the_entity_tables_categories():
    assert set(carries.LABEL_WORDS) <= carries.categories()


def test_the_context_only_labels_come_from_the_entity_table():
    """The DAM check's hand-kept list, now derived: the categories with PI findings only."""
    assert carries.context_only_labels() == {
        "person.employment",
        "person.organization",
        "person.operationalID",
        "person.places",
        "person.dates",
        "person.demographics",
        "finance.data",
        "medical.codes",
        "medical.data",
    }


@pytest.mark.parametrize(
    ("labels", "words"),
    [
        (["person.contact", "person.employment"], "personal contact details"),
        (
            ["person.contact", "finance.pci", "person.govID"],
            "personal contact details, payment card data and a government ID or a person's name",
        ),
        (["person.employment", "person.places"], "employment information and an address"),
        (["person.device"], "device information"),
        (["finance.banking", "finance.banking"], "banking details"),
        (["PN"], "PN"),
        ([], "sensitive data"),
    ],
)
def test_labels_in_words(labels, words):
    assert carries.labels_in_words(labels) == words


@pytest.mark.parametrize(
    ("outcome", "asked"),
    [
        ("mask", "the policy asks to mask it"),
        ("redact", "the policy asks to redact it"),
        ("require_approval", "the policy asks for an approval first"),
        ("escalate", "the policy asks to escalate it"),
    ],
)
def test_an_outcome_not_carried_out_is_named(outcome, asked):
    assert (
        carries.carries(["person.contact"], outcome) == f"personal contact details, and {asked}, which is not done yet"
    )


def test_a_block_says_the_data_only():
    assert carries.carries(["person.contact"], "block") == "personal contact details"


def test_the_context_only_labels_are_computed_once():
    # Review round 3: recomputed on every refusal; the entity table is immutable.
    assert carries.context_only_labels() is carries.context_only_labels()
    assert carries.categories() is carries.categories()
