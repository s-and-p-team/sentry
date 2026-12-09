"""No module of the data rules reads the environment at import: a setting (a
catalogue's path) is a parameter. dg reads its own settings and passes them in."""

from __future__ import annotations

import subprocess
import sys

_MODULES = ("catalog", "combining", "compile", "policy_text", "rego", "written")

_SCRIPT = """
import os, sys

class _Unread(dict):
    def _refuse(self, *args, **kwargs):
        raise AssertionError(f"the environment was read at import: {args!r}")
    __getitem__ = get = __contains__ = keys = items = values = __iter__ = copy = _refuse

import jsonschema  # a third-party import may read what it likes; the guard is on sentry's

os.environ = _Unread()
import importlib
for name in sys.argv[1:]:
    importlib.import_module(name)
print("ok")
"""


def test_importing_the_data_rules_reads_no_environment() -> None:
    names = ["sentry.data_rules", *(f"sentry.data_rules.{m}" for m in _MODULES)]
    out = subprocess.run([sys.executable, "-c", _SCRIPT, *names], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "ok"


def test_the_guard_catches_a_read() -> None:
    out = subprocess.run(
        [sys.executable, "-c", _SCRIPT.replace('print("ok")', 'os.environ.get("RISK_RULES_SOURCE")')],
        capture_output=True,
        text=True,
    )
    assert out.returncode != 0 and "the environment was read at import" in out.stderr
