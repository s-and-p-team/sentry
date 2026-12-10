"""The in-process NER model's pure token-grouping port (dg #79).

The fine-tuned NER model emits one BIO label per sub-word token; turning that
per-token label stream into a list of **Finding** regions — ``(start, end, tag)``
:data:`~sentry.classification.detector.Annotation` triples,
char offsets into the **Classifiable text** — is pure Python (no torch): buffer
sub-words back into words, coalesce ``B-``/``I-`` runs of the same tag, merge runs
that straddle a small gap, and drop the special-token slots.

This logic is ported verbatim (behaviour-preserving) from the reference eval
harness (``classification/model/utils/predict_entities.py``), which stays intact
as the offline harness. The port lives in :mod:`.model` so it is importable and
testable *without* torch or the ~500 MB weights (those are baked into the
classification image, dg's ADR-0022/0023). These tests pin the observable contract:
label stream + offsets in, **Finding** annotations out — a finding is a
``(start, end, tag)`` region, the tag is an NER tag, never an **Entity**
(CONTEXT.md).

The expected annotations below match the reference harness's output on the same
inputs, and are the very offsets the verdict/detector seam tests already inject
(e.g. ``(0, 10, "PN")`` / ``(11, 22, "SSN")``), so the port stays consistent with
the whole classification stack.
"""

from __future__ import annotations

from sentry.classification import model


def _group(text, tokens, offsets, labels, word_ids):
    """Run the pure grouping over one tokenized chunk (confidences are uniform —
    they do not affect the region boundaries)."""
    return model.group_annotations(
        text=text,
        tokens=tokens,
        offset_mapping=offsets,
        labels=labels,
        confidences=[0.9] * len(tokens),
        word_ids=word_ids,
    )


def test_groups_a_name_and_an_ssn_into_two_findings() -> None:
    """A ``B-PN I-PN`` run and a ``B-SSN I-SSN...`` run coalesce into two
    **Findings**, each a ``(start, end, tag)`` region over the classifiable text —
    the reference harness's output for this input, and the offsets the seam tests
    inject."""
    text = "John Smith 123-45-6789"
    annotations = _group(
        text,
        ["<s>", "John", "Smith", "123", "-", "45", "-", "6789", "</s>"],
        [(0, 0), (0, 4), (5, 10), (11, 14), (14, 15), (15, 17), (17, 18), (18, 22), (0, 0)],
        ["O", "B-PN", "I-PN", "B-SSN", "I-SSN", "I-SSN", "I-SSN", "I-SSN", "O"],
        [None, 0, 1, 2, 2, 3, 3, 4, None],
    )
    assert annotations == [(0, 10, "PN"), (11, 22, "SSN")]


def test_all_outside_labels_yield_no_findings() -> None:
    """A chunk with only ``O`` labels detects nothing — a real zero-**Findings**
    result (the clean-payload path; dg's ADR-0024)."""
    text = "book a flight"
    annotations = _group(
        text,
        ["<s>", "book", "a", "flight", "</s>"],
        [(0, 0), (0, 4), (5, 6), (7, 13), (0, 0)],
        ["O", "O", "O", "O", "O"],
        [None, 0, 1, 2, None],
    )
    assert annotations == []


def test_single_token_finding_spans_its_offsets() -> None:
    """A lone ``B-EMAIL`` token becomes one **Finding** whose region is that
    token's char offsets — matching the ``(6, 18, "EMAIL")`` the seam tests
    inject."""
    text = "email jane@doe.org"
    annotations = _group(
        text,
        ["<s>", "email", "jane@doe.org", "</s>"],
        [(0, 0), (0, 5), (6, 18), (0, 0)],
        ["O", "O", "B-EMAIL", "O"],
        [None, 0, 1, None],
    )
    assert annotations == [(6, 18, "EMAIL")]


# --- the chunks run through the model in fixed-size batches (review round 9, finding 8) ------


class _StubModel:
    """Records each forward pass's batch; its logits are the batch's chunk ids."""

    def __init__(self) -> None:
        self.batches: list[list[int]] = []

    def __call__(self, **batch):
        self.batches.append(list(batch["input_ids"]))
        assert all(len(v) == len(batch["input_ids"]) for v in batch.values())
        return type("Output", (), {"logits": list(batch["input_ids"])})()


def test_the_chunks_run_through_the_model_sixteen_at_a_time_in_order() -> None:
    """A huge argument made thousands of 512-token windows, all in one forward pass."""
    stub = _StubModel()
    inputs = {"input_ids": list(range(40)), "attention_mask": [f"m{i}" for i in range(40)]}
    labels, confidences = model.forward_in_batches(
        stub, inputs, 40, lambda logits: ([f"L{i}" for i in logits], [[i / 100] for i in logits])
    )
    assert model.BATCH_SIZE == 16
    assert [len(b) for b in stub.batches] == [16, 16, 8]
    assert [i for b in stub.batches for i in b] == list(range(40))
    assert labels == [f"L{i}" for i in range(40)] and confidences == [[i / 100] for i in range(40)]


def test_batches_of_any_size_give_what_one_pass_gives() -> None:
    inputs = {"input_ids": list(range(7))}

    def score(logits):
        return [i * 2 for i in logits], [[i] for i in logits]

    whole = model.forward_in_batches(_StubModel(), inputs, 7, score, batch_size=7)
    for size in (1, 2, 3, 16):
        stub = _StubModel()
        assert model.forward_in_batches(stub, inputs, 7, score, batch_size=size) == whole
        assert max(len(b) for b in stub.batches) == min(size, 7)
    stub = _StubModel()
    assert model.forward_in_batches(stub, {"input_ids": []}, 0, score) == ([], []) and stub.batches == []


def test_predict_entities_runs_the_model_in_batches() -> None:
    """With torch and the base tokenizer (the classifier extra; skips without them): a stub
    model over a text of many windows sees at most BATCH_SIZE of them per pass, and the
    findings are those of one pass over every window."""
    import importlib.util

    import pytest

    if not all(importlib.util.find_spec(m) for m in ("torch", "transformers")):
        pytest.skip("the classifier extra (torch, transformers) is not installed")
    import torch
    from transformers import AutoTokenizer

    try:
        tokenizer = AutoTokenizer.from_pretrained(model.BASE_TOKENIZER)
    except Exception as exc:  # noqa: BLE001 - no network and no cache: nothing to run
        pytest.skip(f"the base tokenizer is not available ({type(exc).__name__})")

    id2label = {0: "O", 1: "B-EMAIL", 2: "I-EMAIL"}

    class Tagger(torch.nn.Module):
        """Tags every token of '@' and its neighbours as an email, deterministically."""

        def __init__(self) -> None:
            super().__init__()
            self.sizes: list[int] = []

        def forward(self, input_ids, attention_mask=None, **_):
            self.sizes.append(int(input_ids.shape[0]))
            at = torch.tensor(tokenizer.convert_tokens_to_ids("@"))
            logits = torch.zeros((*input_ids.shape, 3))
            logits[..., 0] = 1.0
            logits[..., 1] = (input_ids == at).float() * 2
            return type("Output", (), {"logits": logits})()

    text = " ".join(f"word{i} reach bob{i}@example.com" for i in range(1500))
    batched, whole = Tagger(), Tagger()
    found = model.predict_entities(text, batched, tokenizer, id2label, torch.device("cpu"))
    assert len(batched.sizes) > 1 and max(batched.sizes) <= model.BATCH_SIZE
    assert found == model.predict_entities(text, whole, tokenizer, id2label, torch.device("cpu"), batch_size=10**6)
    assert len(whole.sizes) == 1 and whole.sizes[0] == sum(batched.sizes)
    assert found
