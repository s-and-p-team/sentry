"""Logging configuration for a service entrypoint, and a log-injection guard.

``configure_logging()`` installs a root-logger handler on **stdout** and sets its level from
``LOG_LEVEL`` (default ``INFO``). A service entrypoint calls it before the app object is built,
because nothing else configures the root logger: uvicorn's own ``LOGGING_CONFIG`` defines handlers
for ``uvicorn``/``uvicorn.error``/``uvicorn.access`` only, so without this call the root logger has
no handler and defaults to ``WARNING`` and every ``logger.info(...)`` of the application is
discarded. ``uvicorn --log-level`` is not a substitute: it retargets uvicorn's own loggers and
leaves the root logger untouched.

Ordering is safe in both directions. uvicorn applies its ``LOGGING_CONFIG`` before it imports the
app, and that config sets ``disable_existing_loggers: False`` and configures no root logger, so a
module-import-time call here is neither wiped by uvicorn nor duplicates uvicorn's lines (uvicorn's
loggers carry ``propagate: False``).

``loggable()`` drops CR/LF from a value before it is logged, so a caller-controlled name cannot
forge extra log lines.
"""

from __future__ import annotations

import logging
import os
import sys

_DEFAULT_LEVEL = "INFO"

# ``levelname:name:message`` — the stdlib ``basicConfig`` default shape. Kept so every process of
# a deployment reads the same way; the container runtime supplies per-line timestamps anyway.
_FORMAT = "%(levelname)s:%(name)s:%(message)s"


def log_level() -> int:
    """Level from ``LOG_LEVEL`` (default ``INFO``), tolerant of an unset, misspelled, or
    numeric value — a bad value must not stop a service from booting, it falls back to the
    default. Accepts a name (``DEBUG``, case-insensitive) or a number (``10``)."""
    raw = os.getenv("LOG_LEVEL", _DEFAULT_LEVEL).strip()
    if raw.isdigit():
        return int(raw)
    # ``getLevelName`` maps a known name to its int and returns the string "Level X"
    # for an unknown one — so anything non-int is an unrecognized name.
    level = logging.getLevelName(raw.upper())
    return level if isinstance(level, int) else logging.getLevelName(_DEFAULT_LEVEL)


def configure_logging() -> None:
    """Point the root logger at stdout and set its level from ``LOG_LEVEL``. Idempotent:
    safe to call from several entrypoints or twice in one process."""
    level = log_level()
    logging.basicConfig(level=level, format=_FORMAT, stream=sys.stdout)
    # ``basicConfig`` is a no-op when the root logger already has a handler (a second call,
    # or another harness that configured it first) — and in that case it does not apply
    # ``level`` either. Set it explicitly so ``LOG_LEVEL`` is authoritative regardless.
    logging.getLogger().setLevel(level)


def loggable(value: object) -> str:
    """Neutralize a value for single-line logging: coerce to ``str`` and drop CR/LF so a
    user-controlled ``service_id``, role id or entity name cannot forge or inject extra log lines
    (mitigates CodeQL ``py/log-injection``)."""
    return str(value).replace("\r", "").replace("\n", "")
