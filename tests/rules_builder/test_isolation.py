"""Architecture guard: the rules builder and the digester import no aiac platform code.

The policy computation engine (the only caller of aiac's PDP and policy-model-store libraries),
aiac's controller, its IdP configuration service and its onboarding all stay in aiac, as does the
FastAPI surface of the conflict-check survey. An AST scan of the packages' own source (a
``sys.modules`` check would give false positives from other imports).
"""

import ast
import pathlib

import pytest

import sentry.policy_digester as digester
import sentry.rules_builder as prb

FORBIDDEN = ("aiac", "fastapi")


@pytest.mark.parametrize("package", [prb, digester], ids=["rules_builder", "policy_digester"])
def test_package_imports_no_platform_code(package):
    pkg_dir = pathlib.Path(package.__file__).parent
    seen: set[str] = set()
    for py in pkg_dir.rglob("*.py"):
        for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                seen.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                seen.add(node.module)
    leaked = sorted(m for m in seen for f in FORBIDDEN if m == f or m.startswith(f + "."))
    assert not leaked, f"leaked platform imports: {leaked}"
