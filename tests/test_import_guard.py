"""Guards on what ``sentry`` may import.

1. No ``sentry`` module imports aiac's or dg's platform packages, or the platform-only
   third-party packages, anywhere in its source (top level or inside a function).
   ``psycopg`` is allowed only in ``sentry.store.postgres``.
2. Importing ``sentry`` and every core module loads neither the optional modules
   (``sentry.idp.keycloak``, ``sentry.classification.model``, ...) nor heavy optional
   libraries (``torch``, ``transformers``): those load only when an integration
   imports them itself.

Both guards hold trivially while the modules they protect do not exist yet; the
self-tests below show that the checks catch what they are meant to catch.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

import sentry

# Top-level names no sentry module may import.
BANNED = frozenset({"aiac", "data_governance", "kubernetes", "nats", "grpc", "opentelemetry"})
# Allowed only inside the named package (and its submodules).
CONFINED = {"psycopg": "sentry.store.postgres", "psycopg_pool": "sentry.store.postgres"}

# Optional modules: they need an extra, so the core never imports them and the
# import-time guard does not import them either. A slice that adds an optional
# module (for example the classifier's model detector) adds it here.
OPTIONAL_MODULES = (
    "sentry.idp.keycloak",
    "sentry.store.postgres",
    "sentry.llm",
    # The NER model detector: the classifier extra (torch, transformers).
    "sentry.classification.model",
    # The policy split and the policy digester: the llm extra.
    "sentry.policy_split",
    "sentry.policy_digester",
    # The rules builder: the rules-builder extra (llm plus langgraph).
    "sentry.rules_builder",
)
# Must not be loaded by `import sentry` plus every core module.
NOT_AT_IMPORT_TIME = (
    "torch",
    "transformers",
    "keycloak",
    "langchain_core",
    "langchain_openai",
    "tenacity",
    "langgraph",
    *OPTIONAL_MODULES,
    *BANNED,
    *CONFINED,
)

PACKAGE_ROOT = Path(sentry.__file__).resolve().parent


def _within(module: str, package: str) -> bool:
    return module == package or module.startswith(package + ".")


def _module_name(path: Path) -> str:
    parts = ["sentry", *path.relative_to(PACKAGE_ROOT).with_suffix("").parts]
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _imported_top_levels(source: str) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    # importlib.import_module("x") / __import__("x") with a literal name.
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Call)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and (
                (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
                or (isinstance(node.func, ast.Name) and node.func.id in {"import_module", "__import__"})
            )
        ):
            names.add(node.args[0].value.split(".")[0])
    return names


def platform_import_violations(module: str, source: str) -> list[str]:
    """The banned imports in one module's source, as ``"<module> imports <name>"``."""
    found = []
    for name in sorted(_imported_top_levels(source)):
        if name in BANNED or (name in CONFINED and not _within(module, CONFINED[name])):
            found.append(f"{module} imports {name}")
    return found


def _sentry_sources() -> list[Path]:
    return sorted(PACKAGE_ROOT.rglob("*.py"))


def test_no_sentry_module_imports_platform_packages() -> None:
    sources = _sentry_sources()
    assert sources, f"no sources found under {PACKAGE_ROOT}"
    violations = [v for path in sources for v in platform_import_violations(_module_name(path), path.read_text())]
    assert violations == []


_IMPORT_CORE = """
import importlib, json, pkgutil, sys
optional = tuple(json.loads(sys.argv[1]))
import sentry
# A manual walk: pkgutil.walk_packages imports every package it recurses into, so it would
# import an optional package (sentry.policy_split, sentry.rules_builder) just to list its modules.
def walk(path, prefix):
    for info in pkgutil.iter_modules(path, prefix):
        if any(info.name == o or info.name.startswith(o + ".") for o in optional):
            continue
        module = importlib.import_module(info.name)
        if info.ispkg:
            walk(module.__path__, info.name + ".")
walk(sentry.__path__, "sentry.")
print(json.dumps(sorted(sys.modules)))
"""


def _loaded_after_importing_core() -> set[str]:
    # A fresh interpreter, so pytest's own imports do not count.
    out = subprocess.run(
        [sys.executable, "-c", _IMPORT_CORE, json.dumps(OPTIONAL_MODULES)],
        capture_output=True,
        text=True,
        check=True,
    )
    return set(json.loads(out.stdout))


def test_core_import_loads_no_optional_or_platform_module() -> None:
    loaded = _loaded_after_importing_core()
    assert "sentry" in loaded
    offending = sorted(m for m in loaded if any(_within(m, banned) for banned in NOT_AT_IMPORT_TIME))
    assert offending == []


# --- Self-tests: the checks catch what they guard against. ---


@pytest.mark.parametrize(
    "source",
    [
        "import aiac",
        "from data_governance.risk import rego",
        "import kubernetes.client",
        "from nats.aio.client import Client",
        "import grpc",
        "from opentelemetry import trace",
        "def f():\n    import grpc\n",
        "import importlib\nimportlib.import_module('aiac.agent')",
        "import psycopg",
    ],
)
def test_guard_catches(source: str) -> None:
    assert platform_import_violations("sentry.policy", source) != []


@pytest.mark.parametrize(
    ("module", "source"),
    [
        ("sentry.store.postgres", "import psycopg"),
        ("sentry.store.postgres.rules", "from psycopg_pool import ConnectionPool"),
        ("sentry.policy", "import json\nfrom . import models\nfrom sentry.data import x"),
        ("sentry.policy", "import aiac_helpers"),
    ],
)
def test_guard_allows(module: str, source: str) -> None:
    assert platform_import_violations(module, source) == []


def test_module_names() -> None:
    assert _module_name(PACKAGE_ROOT / "__init__.py") == "sentry"
    assert _module_name(PACKAGE_ROOT / "store" / "postgres" / "rules.py") == "sentry.store.postgres.rules"


def test_test_setup_imports_no_service_library() -> None:
    """The offline lane's conftest loads no Postgres driver, gRPC or testcontainers."""
    script = "import json, sys; import tests.conftest; print(json.dumps(sorted(sys.modules)))"
    root = Path(__file__).resolve().parents[1]
    out = subprocess.run([sys.executable, "-c", script], cwd=root, capture_output=True, text=True, check=True)
    loaded = set(json.loads(out.stdout))
    heavy = ("testcontainers", "docker", "psycopg", "psycopg2", "grpc", "opentelemetry")
    assert sorted(m for m in loaded if any(_within(m, h) for h in heavy)) == []
