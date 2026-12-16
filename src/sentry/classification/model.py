"""The in-process NER model: :class:`ModelDetector` and its inference.

Needs the ``classifier`` extra (``pip install 'sentry[classifier]'``: torch, CPU build,
and transformers). The core never imports this module; the import guard lists it among
the optional modules.

The fine-tuned token-classification model (a ``RobertaForTokenClassification``) tags
each sub-word token of the **Classifiable text** with a BIO label. This module turns
that per-token label stream into **Finding** regions, :data:`~.detector.Annotation`
``(start, end, tag)`` triples: char offsets into the text, the tag an NER tag (never an
**Entity**).

The logic is ported verbatim from dg's reference eval harness
(``classification/model/utils/predict_entities.py``), with two shape changes:

* The pure token-grouping (buffer sub-words into words, coalesce ``B-``/``I-`` runs,
  merge across small gaps, drop special-token slots) is :func:`group_annotations`. It
  needs no torch, so it is testable without torch or the weights.
* :func:`predict_entities` runs the sliding-window tokenization and the forward pass,
  then calls :func:`group_annotations`. ``torch`` and ``transformers`` are imported
  inside the functions that need them, so importing this module stays cheap.

**The weights are a separate artifact**, not part of the package: :class:`ModelDetector`
takes the model directory (``config.json`` + ``model.safetensors``), by default from
``$CLASSIFICATION_MODEL_DIR``, else ``/app/model``. They are the assets of sentry's
GitHub release ``classifier-<version>``, named with their digests by the pin sentry ships
(:func:`sentry.classification.pin`); ``python -m sentry.classification.fetch <dir>`` puts
them into ``<dir>``. The README says how an image gets them.
"""

from __future__ import annotations

import os
from typing import Any

from .detector import Annotation

# The base tokenizer the fine-tuned NER model was trained on. Its vocab must
# match the model's ``vocab_size``. An image bakes it into its HF cache so startup does
# no Hub fetch (dg's ADR-0023); ModelDetector takes another name as a parameter.
BASE_TOKENIZER = "ibm-granite/granite-embedding-125m-english"

# Sliding-window tokenization parameters (mirrors the reference harness): text
# beyond ``MAX_LENGTH`` tokens is not silently dropped — it produces further
# overflow chunks, ``STRIDE`` tokens of which overlap the previous chunk so a
# finding straddling a window boundary is not lost.
MAX_LENGTH = 512
STRIDE = 32

# The chunks of one text run through the model at most this many at a time. A huge
# argument made thousands of windows, and one forward pass over all of them held every
# window's activations at once. Each chunk is decided alone, so the findings do not depend
# on how the chunks are grouped.
BATCH_SIZE = 16

# The fine-tuned model's generation, stamped on its verdicts: the one dg passes for it
# (the no-model generation, STUB_MODEL_VERSION, is 1). A new model's weights, entity
# table and config move together, and so does this number.
MODEL_VERSION = 2


# ---------------------------------------------------------------------------
# Pure token-grouping (torch-free) — ported from the reference harness.
# ---------------------------------------------------------------------------


def _merge_entities_with_gap(entities: list[dict], text: str) -> list[dict]:
    """Merge adjacent same-tag runs separated by a <=2-char non-separator gap.

    Two same-tag runs with a tiny gap between them are one finding unless the
    intervening text is a ``,`` or ``and`` (a genuine list separator), which keeps
    them apart. Ported verbatim from the reference harness."""
    if not entities:
        return []
    merged = [entities[0]]
    for i in range(1, len(entities)):
        prev = merged[-1]
        curr = entities[i]
        if curr["label"] == prev["label"] and curr["start"] - prev["end"] <= 2:
            intervening = text[prev["end"] : curr["start"]].strip()
            if intervening in {",", "and"}:
                merged.append(curr)
            else:
                prev["end"] = curr["end"]
                prev["text"] = text[prev["start"] : prev["end"]]
                prev["confidence"] = round((prev["confidence"] + curr["confidence"]) / 2, 4)
        else:
            merged.append(curr)
    return merged


def _apply_abbreviation_heuristic(pred_labels: list[str], tokens: list[str]) -> list[str]:
    """Rescue a personal-name initial split by a period token (e.g. ``A. Smith``).

    When an ``I-PN`` sits on a ``.`` between a capitalized alpha word and another
    ``I-`` token, promote the preceding word to ``B-PN`` so the initial joins the
    name. Ported verbatim from the reference harness."""
    for i in range(1, len(pred_labels) - 1):
        if (
            pred_labels[i] == "I-PN"
            and tokens[i] == "."
            and pred_labels[i - 1] == "O"
            and tokens[i - 1].isalpha()
            and tokens[i - 1][0].isupper()
            and pred_labels[i + 1].startswith("I-")
        ):
            pred_labels[i - 1] = "B-PN"
            pred_labels[i] = "I-PN"
    return pred_labels


def _process_buffer(buffer, current_entity, gap_token, entities, force_new_entity=False):
    """Fold one word's worth of sub-word tokens (``buffer``) into the running
    entity, or start a new one. Ported verbatim from the reference harness."""
    if not buffer:
        return current_entity, gap_token

    entity_label = None
    for tok in buffer:
        if tok["label"].startswith("B-") or tok["label"].startswith("I-"):
            entity_label = tok["label"][2:]
            break

    if entity_label is None:
        for tok in buffer:
            if tok["label"].startswith("I-"):
                tok["label"] = "B-" + tok["label"][2:]
        for tok in buffer:
            if tok["label"].startswith("B-") or tok["label"].startswith("I-"):
                entity_label = tok["label"][2:]
                break

    if entity_label:
        word_start = buffer[0]["start"]
        word_end = buffer[-1]["end"]
        avg_conf = sum(t["confidence"] for t in buffer) / len(buffer)

        if not force_new_entity and current_entity and current_entity["label"] == entity_label:
            if gap_token:
                current_entity["end"] = gap_token["end"]
                current_entity["score_sum"] += gap_token["confidence"]
                current_entity["token_count"] += 1
                gap_token = None
            current_entity["end"] = word_end
            current_entity["score_sum"] += avg_conf
            current_entity["token_count"] += 1
        else:
            if current_entity:
                current_entity["confidence"] = round(current_entity["score_sum"] / current_entity["token_count"], 4)
                entities.append(current_entity)
            current_entity = {
                "start": word_start,
                "end": word_end,
                "label": entity_label,
                "score_sum": avg_conf,
                "token_count": 1,
            }
    else:
        if current_entity:
            current_entity["confidence"] = round(current_entity["score_sum"] / current_entity["token_count"], 4)
            entities.append(current_entity)
            current_entity = None

    return current_entity, gap_token


def _group_tokens_into_entities(pred_labels, offset_mapping, confidences, word_ids, tokens):
    """Buffer sub-word tokens into words and coalesce BIO runs into entity dicts.
    Ported verbatim from the reference harness."""
    entities: list[dict] = []
    current_entity = None
    gap_token = None
    buffer: list[dict] = []
    last_word_id = None

    for i, (label, (start, end), confidence, wid) in enumerate(zip(pred_labels, offset_mapping, confidences, word_ids)):
        if start == end:
            continue

        if label.startswith("B-") and current_entity and current_entity["label"] == label[2:] and wid != last_word_id:
            prev_token = tokens[i - 1] if i > 0 else ""
            if prev_token.strip().lower() in {",", "and"}:
                current_entity["confidence"] = round(current_entity["score_sum"] / current_entity["token_count"], 4)
                entities.append(current_entity)
                current_entity = None
                current_entity, gap_token = _process_buffer(
                    buffer, current_entity, gap_token, entities, force_new_entity=True
                )
                buffer = [{"start": start, "end": end, "label": label, "confidence": confidence}]
                last_word_id = wid
                continue

        if label.startswith("B-") and current_entity and current_entity["label"] == label[2:] and wid == last_word_id:
            label = "I-" + label[2:]

        if wid != last_word_id:
            current_entity, gap_token = _process_buffer(buffer, current_entity, gap_token, entities)
            buffer = []
            last_word_id = wid

        buffer.append({"start": start, "end": end, "label": label, "confidence": confidence})

    current_entity, gap_token = _process_buffer(buffer, current_entity, gap_token, entities)
    if current_entity:
        current_entity["confidence"] = round(current_entity["score_sum"] / current_entity["token_count"], 4)
        entities.append(current_entity)

    return entities


def group_annotations(
    *,
    text: str,
    tokens: list[str],
    offset_mapping: list[tuple[int, int]],
    labels: list[str],
    confidences: list[float],
    word_ids: list[int | None],
) -> list[Annotation]:
    """Group one tokenized chunk's per-token BIO *labels* into **Finding**
    annotations — ``(start, end, tag)`` triples over *text*.

    Torch-free: it operates on plain Python lists (the label strings, char
    offsets, and word ids a tokenizer/model produce), so it is unit-testable and
    importable without torch. This is the pure core :func:`predict_entities` calls
    per chunk after the forward pass.
    """
    labels = _apply_abbreviation_heuristic(list(labels), tokens)
    raw = _group_tokens_into_entities(labels, offset_mapping, confidences, word_ids, tokens)
    entities = [
        {
            "start": e["start"],
            "end": e["end"],
            "label": e["label"],
            "confidence": e["confidence"],
        }
        for e in raw
    ]
    merged = _merge_entities_with_gap(entities, text)
    return [(e["start"], e["end"], e["label"]) for e in merged]


# ---------------------------------------------------------------------------
# Torch-backed inference (torch imported lazily: the ``classifier`` extra).
# ---------------------------------------------------------------------------


def get_optimal_device():
    """Detect the best available device: CUDA → MPS → CPU.

    Returns ``(device, is_cuda)``. ``torch`` is imported here, not at module top,
    so the module stays importable without torch."""
    import torch  # local import: the classifier extra

    if torch.cuda.is_available():
        return torch.device("cuda"), True
    if torch.backends.mps.is_available():
        return torch.device("mps"), False
    return torch.device("cpu"), False


def forward_in_batches(
    model: Any,
    inputs: dict[str, Any],
    count: int,
    score: Any,
    batch_size: int = BATCH_SIZE,
) -> tuple[list[Any], list[Any]]:
    """*model* over the *count* chunks of *inputs* (each value sliceable by chunk, a tensor
    or a list), at most *batch_size* chunks per forward pass, in order. *score* turns one
    pass's logits into ``(label ids per chunk, confidences per chunk)``; the chunks' are
    returned joined, as one pass over every chunk would give them. Torch-free itself, so a
    stub model drives it."""
    if batch_size < 1:
        raise ValueError(f"batch_size is at least 1, not {batch_size!r}")
    labels: list[Any] = []
    confidences: list[Any] = []
    for start in range(0, count, batch_size):
        batch = {key: value[start : start + batch_size] for key, value in inputs.items()}
        ids, confs = score(model(**batch).logits)
        labels.extend(ids)
        confidences.extend(confs)
    return labels, confidences


def predict_entities(
    text: str,
    model: Any,
    tokenizer: Any,
    id2label: dict[int, str],
    device: Any,
    is_cuda: bool = False,
    batch_size: int = BATCH_SIZE,
) -> list[Annotation]:
    """Run the fine-tuned NER *model* over *text*, returning **Finding**
    annotations.

    Sliding-window tokenization (``MAX_LENGTH`` / ``STRIDE`` overflow chunks) so
    text beyond one window is not dropped; a forward pass per *batch_size* chunks
    (:func:`forward_in_batches`; one pass over every chunk held them all in memory at
    once); then :func:`group_annotations` per chunk and a cross-chunk merge. Behaviour-
    preserving port of the reference harness's ``predict_entities``. ``torch`` is
    imported here (the ``classifier`` extra).
    """
    import torch  # local import: the classifier extra
    import torch.nn.functional as F

    inputs = tokenizer(
        text,
        return_tensors="pt",
        max_length=MAX_LENGTH,
        return_overflowing_tokens=True,
        return_offsets_mapping=True,
        truncation=True,
        padding=True,
        stride=STRIDE,
    )

    offset_mapping = inputs.pop("offset_mapping")
    inputs.pop("overflow_to_sample_mapping")

    inputs_original = inputs
    inputs_device = {k: v.to(device) for k, v in inputs.items()}

    def score(logits: Any) -> tuple[Any, list[list[float]]]:
        probs = F.softmax(logits, dim=-1)
        return torch.argmax(logits, dim=-1), torch.max(probs, dim=-1).values.tolist()

    model.eval()
    with torch.no_grad():
        predicted_label_ids, confidences = forward_in_batches(
            model, inputs_device, len(inputs_device["input_ids"]), score, batch_size
        )

    if is_cuda:
        torch.cuda.empty_cache()

    tokens_per_chunk = [tokenizer.convert_ids_to_tokens(ids.tolist()) for ids in inputs_device["input_ids"]]
    predicted_labels_per_chunk = [
        [id2label.get(cid.item(), "O") for cid in label_tensor] for label_tensor in predicted_label_ids
    ]

    all_findings: list[dict] = []
    for i, (pred_labels, om, confs, toks) in enumerate(
        zip(predicted_labels_per_chunk, offset_mapping, confidences, tokens_per_chunk)
    ):
        word_ids = inputs_original.word_ids(i)
        for start, end, label in group_annotations(
            text=text,
            tokens=toks,
            offset_mapping=om.tolist(),
            labels=pred_labels,
            confidences=confs,
            word_ids=word_ids,
        ):
            all_findings.append({"start": start, "end": end, "label": label, "confidence": 1.0})

    return [(e["start"], e["end"], e["label"]) for e in _merge_entities_with_gap(all_findings, text)]


# ---------------------------------------------------------------------------
# The detector over the loaded model.
# ---------------------------------------------------------------------------

# The environment variable that names the model directory, and its default (where dg's
# classification image copies the weights). Read when a ModelDetector is built, not at
# import, so a caller or a test can set it late.
MODEL_DIR_ENV = "CLASSIFICATION_MODEL_DIR"
DEFAULT_MODEL_DIR = "/app/model"


def default_model_dir() -> str:
    """The model directory a :class:`ModelDetector` loads when given none:
    ``$CLASSIFICATION_MODEL_DIR``, else ``/app/model``."""
    return os.environ.get(MODEL_DIR_ENV) or DEFAULT_MODEL_DIR


class ModelDetector:
    """The in-process fine-tuned NER model behind the :class:`~.detector.Detector` seam.

    Loads the fine-tuned weights from *model_dir* (``config.json`` +
    ``model.safetensors``; default :func:`default_model_dir`) and the base tokenizer
    *base_tokenizer* (default :data:`BASE_TOKENIZER`, a Hub name or a local path) once,
    at construction, not per call, then runs inference over each **Classifiable text**.

    ``torch`` and ``transformers`` (the ``classifier`` extra) are imported in
    :meth:`_load` and :func:`predict_entities`, so only building a ``ModelDetector``
    pulls them in. To load with no network, bake the tokenizer into an HF cache and set
    ``HF_HUB_OFFLINE=1`` (see the README). *model_version* is the weights' generation
    (default :data:`MODEL_VERSION`), stamped on the verdicts of a decision that uses it.
    """

    #: The generation :func:`sentry.classification.classify` stamps on this detector's
    #: verdicts (:func:`sentry.classification.detector_model_version`).
    model_version: int = MODEL_VERSION

    def __init__(
        self,
        model_dir: str | os.PathLike[str] | None = None,
        base_tokenizer: str | None = None,
        model_version: int = MODEL_VERSION,
    ) -> None:
        self.model_version = model_version
        resolved_dir = str(model_dir) if model_dir is not None else default_model_dir()
        resolved_tokenizer = base_tokenizer or BASE_TOKENIZER
        # Load once, here: the hot path must not pay it per payload. ``_load`` also
        # resolves the device and moves the model onto it.
        (
            self._model,
            self._tokenizer,
            self._id2label,
            self._device,
            self._is_cuda,
        ) = self._load(resolved_dir, resolved_tokenizer)

    @staticmethod
    def _load(model_dir: str, base_tokenizer: str) -> tuple[Any, Any, dict[int, str], Any, bool]:
        """Load ``(model, tokenizer, id2label, device, is_cuda)``, with the model moved
        onto the chosen device. The single load seam: tests stub it to run without torch
        or the weights."""
        from transformers import AutoModelForTokenClassification, AutoTokenizer

        device, is_cuda = get_optimal_device()
        tokenizer = AutoTokenizer.from_pretrained(base_tokenizer)
        model = AutoModelForTokenClassification.from_pretrained(str(model_dir)).to(device)
        return model, tokenizer, model.config.id2label, device, is_cuda

    def detect(self, text: str) -> list[Annotation]:
        """Run the loaded model over *text*, returning its **Finding** annotations."""
        return predict_entities(
            text,
            self._model,
            self._tokenizer,
            self._id2label,
            self._device,
            self._is_cuda,
        )
