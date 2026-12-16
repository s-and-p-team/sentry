"""The classifier's weights pin: which model generation sentry's NER detector loads.

The weights are not package data: they are the two assets of a GitHub release of
``s-and-p-team/sentry`` (``classifier-<version>``). What sentry ships is the pin,
``sentry/data/classifier.pin``, a ``key=value`` file naming the generation, its release
tag, and each asset's URL and SHA-256 digest. :func:`pin` reads it;
:mod:`.fetch` downloads (or copies) the files it names and checks their digests.

Standard library only, and nothing is read at import.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

PIN_RESOURCE = "classifier.pin"

# The files a model directory holds, keyed by their prefix in the pin
# (``config-url``, ``config-sha256``, ...): what ModelDetector loads.
FILES = {"config": "config.json", "model": "model.safetensors"}


@dataclass(frozen=True)
class PinnedFile:
    """One file of the model directory: its name there, where to get it, its digest."""

    name: str
    url: str
    sha256: str


@dataclass(frozen=True)
class ClassifierPin:
    """One model generation: ``version`` (``20260304``), its release ``tag``, its files."""

    version: str
    tag: str
    files: tuple[PinnedFile, ...]


def parse_pin(text: str) -> ClassifierPin:
    """Parse a pin's text. ``#`` lines and blank lines are skipped; every key is required."""
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not key.strip() or not value.strip():
            raise ValueError(f"classifier pin line {number}: expected key=value, got {raw!r}")
        values[key.strip()] = value.strip()

    required = ["version", "tag", *(f"{k}-{part}" for k in FILES for part in ("url", "sha256"))]
    missing = [k for k in required if k not in values]
    if missing:
        raise ValueError(f"classifier pin: missing {', '.join(missing)}")
    files = []
    for key, name in FILES.items():
        digest = values[f"{key}-sha256"].lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"classifier pin: {key}-sha256 is not a SHA-256 hex digest: {digest!r}")
        files.append(PinnedFile(name=name, url=values[f"{key}-url"], sha256=digest))
    return ClassifierPin(version=values["version"], tag=values["tag"], files=tuple(files))


def pin(path: str | Path | None = None) -> ClassifierPin:
    """The classifier pin: the one sentry ships (``sentry/data/classifier.pin``), or ``path``."""
    if path is not None:
        return parse_pin(Path(path).read_text(encoding="utf-8"))
    return parse_pin((resources.files("sentry.data") / PIN_RESOURCE).read_text(encoding="utf-8"))
