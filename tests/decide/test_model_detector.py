"""``decide()`` with the real NER model (``ModelDetector``) on the DAM story's sign-off comment.

Needs the ``classifier`` extra and the weights: skips unless torch and transformers import
and ``CLASSIFICATION_MODEL_DIR`` names a directory (dg's weights:
``lab-data-governance/classification/model/20260304``). The base tokenizer comes from
the Hugging Face cache, or the Hub. OPA is faked: what is checked is what the model
finds and what ``decide()`` asks OPA about it."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from tests.decide._fake_opa import FakeOpa
from tests.decide._probes import CATALOGUE
from tests.decide.test_decide import POLICY

MODEL_DIR = os.environ.get("CLASSIFICATION_MODEL_DIR", "")
# Looked up, not imported: the offline lane collects this module without loading torch.
pytestmark = [
    pytest.mark.skipif(
        not all(importlib.util.find_spec(m) for m in ("torch", "transformers")),
        reason="the classifier extra (torch, transformers) is not installed",
    ),
    pytest.mark.skipif(
        not MODEL_DIR or not Path(MODEL_DIR, "config.json").is_file(),
        reason="CLASSIFICATION_MODEL_DIR does not name the model's weights",
    ),
]

SIGN_OFF = {
    "owner": "s-and-p-team",
    "repo": "demo-public",
    "issue_number": 1,
    "body": "Verified. Alice Mayer resolved it; reach Alice at alice.mayer@company.com.",
}


@pytest.fixture(scope="module")
def detector():
    from sentry.classification.model import ModelDetector

    return ModelDetector(model_dir=MODEL_DIR)


def test_the_model_finds_the_email_address_and_decide_asks_opa_about_it(detector):
    from sentry.decide import decide

    fake = FakeOpa({"risk_level": "high", "enforcement_type": "block", "triggered_rules": ["org/R1"]})
    decision = decide(
        SIGN_OFF,
        host="api.github.com",
        agent="qa-signoff",
        people=[],
        policy=POLICY,
        catalogue=CATALOGUE,
        detector=detector,
        opa=fake.client,
    )
    (item,) = fake.request_flow["data_items"]
    assert "EMAIL" in item["list_of_entities"]
    assert "PII" in item["regulatory_tags"]
    assert any(e["text"] == "alice.mayer@company.com" for e in item["entities"])
    assert "person.contact" in decision.labels
    assert "personal contact details" in decision.carries
    print(
        f"\nmodel findings: {[(e['entity_type'], e['text']) for e in item['entities']]}; "
        f"labels {decision.labels}; carries {decision.carries!r}"
    )


def test_a_clean_comment_has_no_finding(detector):
    from sentry.decide import decide

    fake = FakeOpa()
    decision = decide(
        {**SIGN_OFF, "body": "Verified on Safari 17 and 18, fixed in PR #12."},
        host="api.github.com",
        agent="qa-signoff",
        people=[],
        policy=POLICY,
        catalogue=CATALOGUE,
        detector=detector,
        opa=fake.client,
    )
    print(f"\nclean comment labels: {decision.labels}")
    assert "person.contact" not in decision.labels
