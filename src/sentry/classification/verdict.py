"""The **Classification** verdict over one payload: :class:`Verdict` and :func:`classify`.

1. Project the payload's JSON ``content`` into its **Classifiable text**
   (:mod:`.projection`), a function of the content alone.
2. Detect sensitive regions in that text as **Finding** annotations, through the narrow
   :class:`~.detector.Detector` seam (default :class:`~.detector.NullDetector`).
3. Aggregate the findings into the document-level verdict (:mod:`.logic`),
   parity-tested against dg's reference tool.

``model_version`` is a monotonic integer stamped on every verdict so verdicts from
different model and config generations are comparable. The caller that injects a
detector passes its generation with it (dg's classification processor passes 2 with the
NER model); :data:`STUB_MODEL_VERSION` (1) is the no-model generation.
"""

from __future__ import annotations

import dataclasses

from . import config as _config
from . import logic, projection
from .detector import Detector, NullDetector

# The no-model generation: real projection and logic, detection by the no-op default.
# A caller that injects the NER model passes its own generation (dg passes 2).
STUB_MODEL_VERSION = 1

# The default no-op detector, shared across calls (it is stateless).
_DEFAULT_DETECTOR: Detector = NullDetector()


def detector_model_version(detector: Detector | None) -> int:
    """The generation of *detector*'s verdicts: its ``model_version`` attribute
    (``ModelDetector``'s is ``MODEL_VERSION``, 2), else :data:`STUB_MODEL_VERSION`, as for
    the no-op detector or ``None``. A ``model_version`` that is not an integer raises
    ``TypeError``: a verdict's generation is never a guess."""
    version = getattr(detector, "model_version", STUB_MODEL_VERSION)
    if isinstance(version, bool) or not isinstance(version, int):
        raise TypeError(f"a detector's model_version is an integer, not {type(version).__name__}")
    return version


@dataclasses.dataclass(frozen=True)
class Verdict:
    """The document-level **Classification** verdict over one payload, plus its
    **Findings**. It mirrors dg's ``payload_classifications`` row, which dg's driver
    writes from it verbatim.

    ``findings`` is the list of detected sensitive items; it is empty for a clean
    payload (a clean verdict is a real zero-**Findings** verdict, never a null).
    """

    sensitivity_level: str
    regulatory_tags: list[str]
    contains_identity_bundle: bool
    is_personalized: bool
    primary_domain: str | None
    findings: list[dict]
    model_version: int


def classify(
    content_hash: str,
    content: object,
    detector: Detector | None = None,
    model_version: int = STUB_MODEL_VERSION,
    *,
    text: str | None = None,
) -> Verdict:
    """Return the **Classification** verdict for one payload.

    Projects *content* into its **Classifiable text**, detects **Findings** in that
    text through *detector* (default: :class:`~.detector.NullDetector`), and aggregates
    them into the document-level verdict.

    *content_hash* is accepted for parity with dg's driver call site; the verdict is a
    pure function of *content*, which is what makes one classification per content hash
    sound. A payload that projects to prose with no findings is a real ``PUBLIC`` /
    zero-**Findings** verdict, not a null and not a skip.

    *model_version* is stamped on the verdict. Pass it together with *detector*, so a
    verdict's findings and its generation never disagree.

    *text* is *content*'s **Classifiable text** (:func:`.projection.project`) when the
    caller already holds it, so the content is not serialised a second time; the caller
    passes only that exact text (:func:`sentry.decide.decide` passes its serialisation of
    the arguments only where the projection is that same serialisation).
    """
    det = detector if detector is not None else _DEFAULT_DETECTOR

    classifiable_text = projection.project(content) if text is None else text
    annotations = det.detect(classifiable_text)

    entity_metadata = _config.load_entity_metadata()
    cfg = _config.load_config()
    result = logic.classify_text(classifiable_text, annotations, entity_metadata, cfg)

    return Verdict(
        sensitivity_level=result.sensitivity_level,
        regulatory_tags=result.regulatory_tags,
        contains_identity_bundle=result.contains_identity_bundle,
        is_personalized=result.is_personalized,
        primary_domain=result.primary_domain,
        findings=result.findings,
        model_version=model_version,
    )
