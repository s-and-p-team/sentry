"""Fetch the classifier's weights into a model directory, checked against the pin.

    python -m sentry.classification.fetch <dest-dir> [--from <local-dir>] [--pin <file>] [--timeout <s>]

Puts ``config.json`` and ``model.safetensors`` into ``<dest-dir>``, the directory
``ModelDetector`` loads (``$CLASSIFICATION_MODEL_DIR``):

- by default it downloads each file from the URL the pin names (a GitHub release asset,
  which redirects; redirects are followed);
- with ``--from <local-dir>`` it copies them from a local directory instead, such as a
  checkout's model folder.

Either way each file is written to a temporary file in ``<dest-dir>`` first, its SHA-256
checked against the pin, and only then renamed into place; a file whose digest does not
match is refused and nothing is left behind. A file already in ``<dest-dir>`` with the
pinned digest is kept, so a second run does nothing.

The pin is the one sentry ships (:func:`sentry.classification.pin`) unless ``--pin``
names another, for example a new generation's before it is published. Standard library
only: no runtime dependency beyond sentry's base.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

from .weights import ClassifierPin, PinnedFile, pin

# Seconds a connection or a single read may stall before the download fails.
DEFAULT_TIMEOUT = 60.0
_CHUNK = 1 << 20
_USER_AGENT = "sentry-classifier-fetch"


class FetchError(RuntimeError):
    """A file could not be fetched, or its digest is not the pinned one."""


def sha256_of(path: Path) -> str:
    """The SHA-256 hex digest of a file, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_hashing(src: BinaryIO, dst: BinaryIO) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: src.read(_CHUNK), b""):
        digest.update(chunk)
        dst.write(chunk)
    return digest.hexdigest()


def _download(url: str, out: BinaryIO, timeout: float) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        # urlopen follows redirects (GitHub's release assets answer with a 302).
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return _copy_hashing(response, out)
    except urllib.error.HTTPError as e:
        raise FetchError(f"GET {url}: HTTP {e.code} {e.reason}") from e
    except urllib.error.URLError as e:
        raise FetchError(f"GET {url}: {e.reason}") from e
    except TimeoutError as e:
        raise FetchError(f"GET {url}: timed out after {timeout:g}s") from e
    except OSError as e:
        raise FetchError(f"GET {url}: {e}") from e


def _copy(path: Path, out: BinaryIO) -> str:
    try:
        with path.open("rb") as src:
            return _copy_hashing(src, out)
    except OSError as e:
        raise FetchError(f"cannot read {path}: {e}") from e


def _fetch_one(file: PinnedFile, dest: Path, source: Path | None, timeout: float) -> bool:
    """Put one pinned file into ``dest``; False when it was already there."""
    target = dest / file.name
    if target.is_file() and sha256_of(target) == file.sha256:
        return False
    origin = str(source / file.name) if source is not None else file.url
    fd, tmp_name = tempfile.mkstemp(dir=dest, prefix=f".{file.name}.", suffix=".part")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out:
            got = _copy(source / file.name, out) if source is not None else _download(file.url, out, timeout)
        if got != file.sha256:
            raise FetchError(f"{origin}: SHA-256 is {got}, the pin says {file.sha256}; refused")
        # mkstemp makes the file 0600; an image fetches as root and runs as another user.
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return True


def fetch(
    dest: str | Path,
    *,
    source: str | Path | None = None,
    classifier_pin: ClassifierPin | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    log: Callable[[str], None] | None = None,
) -> list[Path]:
    """Put the pinned model files into ``dest``; return the paths it wrote (none if all matched).

    ``source`` copies from a local directory instead of downloading. Raises
    :class:`FetchError` when a file cannot be had or its digest is not the pinned one.
    """
    the_pin = classifier_pin if classifier_pin is not None else pin()
    dest = Path(dest)
    src = Path(source) if source is not None else None
    if src is not None and not src.is_dir():
        raise FetchError(f"--from {src}: not a directory")
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise FetchError(f"cannot create {dest}: {e}") from e
    written = []
    for file in the_pin.files:
        if _fetch_one(file, dest, src, timeout):
            written.append(dest / file.name)
            if log:
                log(f"{dest / file.name}: fetched, sha256 {file.sha256}")
        elif log:
            log(f"{dest / file.name}: already there, sha256 {file.sha256}")
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sentry.classification.fetch",
        description="Put the classifier's pinned weights (config.json, model.safetensors) into a "
        "directory, refusing any file whose SHA-256 is not the pinned one.",
    )
    parser.add_argument("dest", type=Path, help="the model directory to fill (CLASSIFICATION_MODEL_DIR)")
    parser.add_argument(
        "--from",
        dest="source",
        type=Path,
        metavar="DIR",
        help="copy the files from this local directory instead of downloading them",
    )
    parser.add_argument("--pin", type=Path, help="a pin file to use instead of the one sentry ships")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"seconds a connection or read may stall (default {DEFAULT_TIMEOUT:g})",
    )
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        the_pin = pin(args.pin)
    except (OSError, ValueError) as e:
        print(f"error: classifier pin: {e}", file=sys.stderr)
        return 1
    log = lambda line: print(line, file=sys.stderr)  # noqa: E731
    log(f"classifier {the_pin.version} ({the_pin.tag})")
    try:
        fetch(args.dest, source=args.source, classifier_pin=the_pin, timeout=args.timeout, log=log)
    except FetchError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
