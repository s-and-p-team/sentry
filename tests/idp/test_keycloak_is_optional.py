"""No core module imports ``sentry.idp.keycloak``, in any form, anywhere in its source.

``tests/test_import_guard.py`` checks that importing the core does not *load* the adapter; this
checks the source statically, so an import inside a function that has not run is caught too.
Only the adapter itself (``sentry.idp.keycloak`` and any submodule) may name it.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import sentry

OPTIONAL = "sentry.idp.keycloak"
PACKAGE_ROOT = Path(sentry.__file__).resolve().parent


def _within(module: str, package: str) -> bool:
    return module == package or module.startswith(package + ".")


def _module_name(path: Path) -> tuple[str, bool]:
    parts = ["sentry", *path.relative_to(PACKAGE_ROOT).with_suffix("").parts]
    is_package = parts[-1] == "__init__"
    if is_package:
        parts.pop()
    return ".".join(parts), is_package


def _imported_modules(module: str, is_package: bool, source: str) -> set[str]:
    """Every absolute module name the source imports, ``from a import b`` counted as ``a`` and ``a.b``."""
    package = module if is_package else module.rpartition(".")[0]
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base_parts = package.split(".")
                base_parts = base_parts[: len(base_parts) - (node.level - 1)]
                base = ".".join(base_parts + ([node.module] if node.module else []))
            else:
                base = node.module or ""
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
        elif (
            isinstance(node, ast.Call)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and (
                (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
                or (isinstance(node.func, ast.Name) and node.func.id in {"import_module", "__import__"})
            )
        ):
            names.add(node.args[0].value)
    return names


def keycloak_import_violations(module: str, source: str, *, is_package: bool = False) -> list[str]:
    """``["<module> imports sentry.idp.keycloak"]`` when a core module names the adapter."""
    if _within(module, OPTIONAL):
        return []
    if any(_within(name, OPTIONAL) for name in _imported_modules(module, is_package, source)):
        return [f"{module} imports {OPTIONAL}"]
    return []


def test_no_core_module_imports_the_keycloak_adapter() -> None:
    sources = sorted(PACKAGE_ROOT.rglob("*.py"))
    assert any(_module_name(p)[0] == OPTIONAL for p in sources), "the adapter is missing"
    violations = [
        v
        for path in sources
        for v in keycloak_import_violations(_module_name(path)[0], path.read_text(), is_package=_module_name(path)[1])
    ]
    assert violations == []


# --- Self-tests: the check catches what it guards against. ---


@pytest.mark.parametrize(
    ("module", "is_package", "source"),
    [
        ("sentry.policy", False, "import sentry.idp.keycloak"),
        ("sentry.policy", False, "from sentry.idp.keycloak import KeycloakRealmRoles"),
        ("sentry.policy", False, "from sentry.idp import keycloak"),
        ("sentry.policy", False, "def f():\n    from sentry.idp.keycloak import built_in_roles\n"),
        ("sentry.policy", False, "import importlib\nimportlib.import_module('sentry.idp.keycloak')"),
        ("sentry.idp", True, "from .keycloak import KeycloakRealmRoles"),
        ("sentry.idp", True, "from . import keycloak"),
        ("sentry.idp.other", False, "from .keycloak import built_in_roles"),
        ("sentry.policy.split", False, "from ..idp import keycloak"),
    ],
)
def test_guard_catches(module: str, is_package: bool, source: str) -> None:
    assert keycloak_import_violations(module, source, is_package=is_package) != []


@pytest.mark.parametrize(
    ("module", "is_package", "source"),
    [
        ("sentry.policy", False, "from sentry.idp import RealmRoles"),
        ("sentry.policy", False, "import sentry.idp"),
        ("sentry.idp", True, "from typing import Protocol"),
        ("sentry.idp.keycloak", False, "from sentry.idp import SecretValue"),
        ("sentry.policy", False, "import keycloak_helpers"),
    ],
)
def test_guard_allows(module: str, is_package: bool, source: str) -> None:
    assert keycloak_import_violations(module, source, is_package=is_package) == []
