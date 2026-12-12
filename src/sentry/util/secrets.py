"""A secret read from a mounted file or from an environment variable, never shown.

``secret_from_env("X")`` reads the file named by ``X_FILE`` when that is set (a mounted Kubernetes
Secret, read again on every ``value()`` so a rotated Secret is picked up), else the value of ``X``.
The value never appears in a ``repr``, a ``str`` or a log line: only where it comes from does.
"""

from __future__ import annotations

import os
from pathlib import Path


class Secret:
    """A secret's source: a file (``path``) or a literal value given in the environment.

    Not a dataclass: its literal value is no field, so ``dataclasses.asdict``, ``fields`` and
    ``replace`` cannot reach it (``asdict`` refuses a ``Secret``), and nothing serialises it by
    accident. Immutable, and equal to another ``Secret`` of the same source and value."""

    __slots__ = ("env", "path", "_literal")

    env: str
    path: str | None
    _literal: str

    def __init__(self, env: str, path: str | None = None, _literal: str = "") -> None:
        object.__setattr__(self, "env", env)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "_literal", _literal)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(f"Secret is immutable: cannot set {name}")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"Secret is immutable: cannot delete {name}")

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Secret):
            return NotImplemented
        return (self.env, self.path, self._literal) == (other.env, other.path, other._literal)

    def __hash__(self) -> int:
        return hash((self.env, self.path, self._literal))

    def __reduce__(self) -> tuple:
        # copy and pickle build it again through __init__, as they did the frozen dataclass.
        return (Secret, (self.env, self.path, self._literal))

    def __repr__(self) -> str:
        return f"Secret({self.source})"

    __str__ = __repr__

    @property
    def source(self) -> str:
        """Where the secret comes from, safe to log: ``file <path>``, ``env <NAME>`` or ``unset``."""
        if self.path:
            return f"file {self.path}"
        return f"env {self.env}" if self._literal else "unset"

    @property
    def is_set(self) -> bool:
        return bool(self.path or self._literal)

    def value(self) -> str:
        """The secret, stripped of surrounding whitespace; empty when unset. A file that cannot be
        read raises ``OSError``."""
        if self.path:
            return Path(self.path).read_text(encoding="utf-8").strip()
        return self._literal.strip()


def secret_from_env(name: str) -> Secret:
    """The secret ``name``: from the file at ``{name}_FILE`` when set, else from ``{name}``."""
    path = os.environ.get(f"{name}_FILE", "").strip()
    if path:
        return Secret(env=name, path=path)
    return Secret(env=name, _literal=os.environ.get(name, ""))
