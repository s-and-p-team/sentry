"""No module of the data rules reads the environment at import, nor when the destination
catalogue and OPA's input are built: a setting (a catalogue's path, the
internal-host patterns, OPA's URL) is a parameter. dg reads its own settings and passes
them in."""

from __future__ import annotations

import subprocess
import sys

_MODULES = (
    "catalog",
    "combining",
    "compile",
    "destinations",
    "labels",
    "opa",
    "opa_input",
    "policy_text",
    "rego",
    "trace",
    "written",
)

_SCRIPT = """
import os, sys

class _Unread(dict):
    def _refuse(self, *args, **kwargs):
        raise AssertionError(f"the environment was read at import: {args!r}")
    __getitem__ = get = __contains__ = keys = items = values = __iter__ = copy = _refuse

# A third-party import may read what it likes; the guard is on sentry's.
import httpx
import jsonschema

os.environ = _Unread()
import importlib
for name in sys.argv[1:]:
    importlib.import_module(name)
print("ok")
"""

_BUILD = """
from sentry.data_rules import destinations, opa_input

catalogue = destinations.default_catalogue(["*.svc"])
opa_input.build_opa_input(
    legs=[opa_input.LegEvidence("request", "h")], span_ids=[], classifications={},
    caller_entity_id="a", callee_entity_id=None, catalogue=catalogue,
    anchor=opa_input.AnchorFacts(direction="outbound", peer_host="api.github.com", self_id="a"),
)
# create_opa_client is left out: its httpx.Client reads the proxy variables (HTTP_PROXY,
# NO_PROXY, ...), as dg's did; that read is httpx's, and test_opa.py checks the client
# takes no setting of sentry's or dg's from the environment.
print("built")
"""


def test_importing_the_data_rules_reads_no_environment() -> None:
    names = ["sentry.data_rules", *(f"sentry.data_rules.{m}" for m in _MODULES)]
    out = subprocess.run([sys.executable, "-c", _SCRIPT, *names], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "ok"


def test_building_a_catalogue_and_an_input_reads_no_environment() -> None:
    script = _SCRIPT.replace('print("ok")', _BUILD)
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "built"


def test_the_guard_catches_a_read() -> None:
    out = subprocess.run(
        [sys.executable, "-c", _SCRIPT.replace('print("ok")', 'os.environ.get("RISK_RULES_SOURCE")')],
        capture_output=True,
        text=True,
    )
    assert out.returncode != 0 and "the environment was read at import" in out.stderr
