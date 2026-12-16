"""Payload classification: a payload's content to a sensitivity verdict and its findings.

- :mod:`.projection`: the Text projection rule, a payload's JSON ``content`` to its
  **Classifiable text** (:func:`project`, :func:`is_projectable`).
- :mod:`.detector`: the narrow text-in / annotations-out :class:`Detector` seam and the
  no-op :class:`NullDetector`.
- :mod:`.logic`: the classification logic ported from dg's reference tool
  (:func:`classify_text`, :class:`Classification`), parity-tested against it.
- :mod:`.config`: the classifier's config and entity table, read from ``sentry.data``.
- :mod:`.verdict`: the three wired together, :func:`classify` returning a
  :class:`Verdict`.
- :mod:`.model`: the in-process NER model, ``ModelDetector``. **Optional**: it needs the
  ``classifier`` extra (torch, CPU build, and transformers) and the weights, a separate
  artifact. This package never imports it; import it from
  ``sentry.classification.model``.
- :mod:`.weights`: the weights' pin, :func:`pin`, read from ``sentry.data/classifier.pin``:
  the model generation, its GitHub release (``classifier-<version>`` on
  ``s-and-p-team/sentry``), each asset's URL and SHA-256.
- :mod:`.fetch`: ``python -m sentry.classification.fetch <dir> [--from <local-dir>]`` puts
  the pinned ``config.json`` and ``model.safetensors`` into ``<dir>``, checking both
  digests; an image runs it at build time and points ``CLASSIFICATION_MODEL_DIR`` at
  ``<dir>``. Standard library only; this package does not import it.

A new model generation is published in three steps: train and evaluate it with the
repository's ``training/classification``; create the release ``classifier-<version>`` with
the two files as assets; update the pin.

Importing this package loads neither torch nor transformers.
"""

from __future__ import annotations

from .detector import Annotation, Detector, NullDetector
from .logic import Classification, classify_text
from .projection import is_projectable, project
from .verdict import STUB_MODEL_VERSION, Verdict, classify, detector_model_version
from .weights import ClassifierPin, PinnedFile, pin

__all__ = [
    "STUB_MODEL_VERSION",
    "Annotation",
    "Classification",
    "ClassifierPin",
    "Detector",
    "NullDetector",
    "PinnedFile",
    "Verdict",
    "classify",
    "detector_model_version",
    "classify_text",
    "is_projectable",
    "pin",
    "project",
]
