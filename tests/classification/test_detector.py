"""The detector seam — the narrow text-in/annotations-out boundary (dg #78).

P-classification detects sensitive regions behind one narrow seam: a
:class:`~sentry.classification.detector.Detector` takes the
**Classifiable text** and returns annotations — ``(start, end, tag)`` triples, one
per detected **Finding** region. dg #78 ships the seam plus a no-op default
(:class:`NullDetector`, which finds nothing) so the ported logic is fully testable
without a model; dg #79 swaps in the in-process NER model behind this exact
seam, changing nothing else (dg's ADR-0023: the text-in/findings-out seam is the
reversibility hook).

A finding's type is an NER **tag** (``SSN``, ``PN``), never an **Entity**
(CONTEXT.md flagged ambiguity); the detected region is a **Finding**, never a span.
"""

from __future__ import annotations

from sentry.classification.detector import (
    Detector,
    ModelDetector,
    NullDetector,
)


def test_null_detector_finds_nothing() -> None:
    """The default detector reports no findings for any text — the stand-in until
    the real NER model lands (dg #79). A payload run through it yields a real
    zero-**Findings** verdict, not a null (dg's ADR-0024)."""
    assert NullDetector().detect("John Smith SSN 123-45-6789") == []


def test_null_detector_satisfies_the_detector_protocol() -> None:
    """The no-op default is a structural :class:`Detector` — so dg #79's model
    swaps in behind the same seam with no call-site change."""
    detector: Detector = NullDetector()
    assert detector.detect("") == []


def test_a_fake_detector_drives_the_seam_with_injected_annotations() -> None:
    """The seam is text-in / annotations-out: a fake detector returning fixed
    ``(start, end, tag)`` triples exercises the whole classification path without
    a model, which is how the ported logic is tested independently of dg #79."""

    class FakeDetector:
        def detect(self, text: str) -> list[tuple[int, int, str]]:
            return [(0, 10, "PN"), (11, 22, "SSN")]

    detector: Detector = FakeDetector()
    assert detector.detect("anything") == [(0, 10, "PN"), (11, 22, "SSN")]


# --- ModelDetector: the in-process fine-tuned NER model behind the seam (dg #79) --
#
# ModelDetector loads the fine-tuned token-classification model + tokenizer ONCE
# at construction (processor startup, not per payload; dg's ADR-0023) and runs
# inference over the Classifiable text, returning **Finding** annotations. The
# torch/transformers load is exercised in the classification image (the weights
# are a ~500 MB git-LFS artifact baked into that image, absent from the dev
# checkout — like test_image_build.py, the real load/inference is a manual/image
# concern). These tests pin the seam contract and the load-once + orchestration
# behaviour with the heavy load stubbed out, so no torch is needed here.


class _StubLoaded:
    """A stand-in for a loaded (model, tokenizer, id2label) bundle. The
    ``ModelDetector`` treats these opaquely and hands them to the inference
    function, so a stub with the right attributes drives the seam torch-free."""

    def __init__(self) -> None:
        self.id2label = {0: "O", 1: "B-PN"}
        self.load_count = 0


def test_model_detector_is_a_structural_detector(monkeypatch) -> None:
    """The in-process model swaps in behind the *exact* seam — a
    ``ModelDetector`` is a structural :class:`Detector`, so the driver injects it
    with no call-site change (dg's ADR-0023 reversibility hook)."""
    stub = _StubLoaded()
    monkeypatch.setattr(
        ModelDetector,
        "_load",
        staticmethod(
            lambda model_dir, base_tokenizer: (
                "model",
                "tok",
                stub.id2label,
                "cpu",
                False,
            )
        ),
    )

    detector: Detector = ModelDetector(model_dir="/baked/in")
    assert isinstance(detector, Detector)


def test_model_detector_loads_the_model_once_at_construction(monkeypatch) -> None:
    """The model is loaded at construction (startup), NOT per ``detect`` call —
    the hot path stays load-free (dg's ADR-0023). Two detect calls trigger no
    re-load."""
    stub = _StubLoaded()

    def _fake_load(model_dir, base_tokenizer):
        stub.load_count += 1
        return ("model", "tok", stub.id2label, "cpu", False)

    monkeypatch.setattr(ModelDetector, "_load", staticmethod(_fake_load))
    monkeypatch.setattr(
        "sentry.classification.model.predict_entities",
        lambda *a, **k: [],
    )

    detector = ModelDetector(model_dir="/baked/in")
    assert stub.load_count == 1
    detector.detect("some text")
    detector.detect("more text")
    assert stub.load_count == 1, "detect() must not reload the model"


def test_model_detector_detect_returns_the_models_annotations(monkeypatch) -> None:
    """``detect`` runs inference over the given text and returns the model's
    ``(start, end, tag)`` **Findings** — the text-in / annotations-out seam. The
    text is passed through to the inference unchanged."""
    stub = _StubLoaded()
    monkeypatch.setattr(
        ModelDetector,
        "_load",
        staticmethod(lambda model_dir, base_tokenizer: ("M", "T", stub.id2label, "cpu", False)),
    )

    seen: dict = {}

    def _fake_predict(text, model, tokenizer, id2label, device, is_cuda):
        seen["text"] = text
        seen["model"] = model
        seen["id2label"] = id2label
        return [(0, 10, "PN"), (11, 22, "SSN")]

    monkeypatch.setattr(
        "sentry.classification.model.predict_entities",
        _fake_predict,
    )

    detector = ModelDetector(model_dir="/baked/in")
    annotations = detector.detect("John Smith 123-45-6789")

    assert annotations == [(0, 10, "PN"), (11, 22, "SSN")]
    assert seen["text"] == "John Smith 123-45-6789"
    assert seen["model"] == "M"
    assert seen["id2label"] == stub.id2label


def test_model_detector_resolves_by_its_old_name_without_torch() -> None:
    """``from sentry.classification.detector import ModelDetector`` is the model
    module's class, resolved lazily."""
    from sentry.classification import model

    assert ModelDetector is model.ModelDetector


def test_model_detector_reads_the_model_dir_from_the_env_at_construction(monkeypatch) -> None:
    """With no *model_dir*, the directory is ``$CLASSIFICATION_MODEL_DIR`` (read when the
    detector is built, not at import), else ``/app/model``; the base tokenizer defaults
    to the model's base and can be overridden."""
    from sentry.classification import model

    seen: list[tuple[str, str]] = []

    def _fake_load(model_dir, base_tokenizer):
        seen.append((model_dir, base_tokenizer))
        return ("M", "T", {}, "cpu", False)

    monkeypatch.setattr(ModelDetector, "_load", staticmethod(_fake_load))
    monkeypatch.delenv("CLASSIFICATION_MODEL_DIR", raising=False)
    ModelDetector()
    monkeypatch.setenv("CLASSIFICATION_MODEL_DIR", "/weights/20260304")
    ModelDetector(base_tokenizer="/tokenizers/granite")
    ModelDetector(model_dir="/explicit")

    assert seen == [
        ("/app/model", model.BASE_TOKENIZER),
        ("/weights/20260304", "/tokenizers/granite"),
        ("/explicit", model.BASE_TOKENIZER),
    ]


_IMPORT_SEAM = """
import json, sys
import sentry.classification
import sentry.classification.detector as detector
import sentry.classification.model
import sentry.classification.verdict
detector.ModelDetector  # the lazy name loads the model module, still not torch
print(json.dumps(sorted(sys.modules)))
"""


def test_importing_the_seam_does_not_pull_in_torch() -> None:
    """Importing the classification package, the detector seam, the verdict and even the
    model module (and resolving ``ModelDetector``) loads neither torch nor transformers:
    only *constructing* a :class:`ModelDetector` does. Checked in a fresh interpreter,
    so whatever this test process has loaded does not count."""
    import json
    import subprocess
    import sys

    out = subprocess.run([sys.executable, "-c", _IMPORT_SEAM], capture_output=True, text=True, check=True)
    loaded = set(json.loads(out.stdout))
    assert "sentry.classification.model" in loaded
    heavy = sorted(m for m in loaded if m.split(".")[0] in {"torch", "transformers"})
    assert heavy == [], "importing the classification seam pulled in torch/transformers"
