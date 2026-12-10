"""The detector seam: the narrow text-in / annotations-out boundary.

Classification finds sensitive regions in a payload's **Classifiable text** behind a
single narrow interface. A :class:`Detector` takes the text and returns
:data:`Annotation` triples, ``(start, end, tag)``, one per detected **Finding** region:
``start``/``end`` are char offsets into the *Classifiable text* (not the stored JSON),
and ``tag`` is the NER tag naming the finding's detected type (``SSN``, ``PN``, ...). It
is not an **Entity** (the interaction participant), and the region is a **Finding**,
never a span.

- :class:`NullDetector`, the no-op default: finds nothing.
- ``ModelDetector``, the in-process fine-tuned NER model. It lives in
  :mod:`sentry.classification.model` and needs the ``classifier`` extra (torch and
  transformers). ``from sentry.classification.detector import ModelDetector`` still
  works: the name resolves lazily, so importing this module never imports the model
  module, torch or transformers.

The seam is the reversibility hook dg's ADR-0023 names: keep it narrow and a move from
in-process inference to a remote service stays a swap of one class.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from sentry.classification.model import ModelDetector

__all__ = ["Annotation", "Detector", "ModelDetector", "NullDetector"]

# One detected **Finding** region: (start, end, tag). ``start``/``end`` are char offsets
# into the **Classifiable text**; ``tag`` is the NER tag (the finding's detected type).
# Matches the reference tool's ``[start, end, TAG]`` annotation shape, so the logic
# consumes detector output unchanged.
Annotation = tuple[int, int, str]


@runtime_checkable
class Detector(Protocol):
    """Detects **Findings** in **Classifiable text**.

    The one method a real NER model or any fake must implement. Nothing else in
    classification depends on *how* findings are detected, only on this shape.

    A detector may also carry ``model_version``, the generation of its verdicts
    (``ModelDetector``'s is 2); :func:`sentry.classification.detector_model_version` reads
    it, the no-model generation (1) when there is none.
    """

    def detect(self, text: str) -> list[Annotation]:
        """Return the detected ``(start, end, tag)`` regions in *text*."""
        ...


class NullDetector:
    """The no-op default detector: finds nothing.

    A payload run through it gets a real ``PUBLIC`` / zero-**Findings** verdict, never
    a null.
    """

    def detect(self, text: str) -> list[Annotation]:
        return []


def __getattr__(name: str) -> Any:
    # ModelDetector lives in the optional model module (the ``classifier`` extra); load
    # it only when someone asks for it by this module's name.
    if name == "ModelDetector":
        from sentry.classification.model import ModelDetector

        return ModelDetector
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
