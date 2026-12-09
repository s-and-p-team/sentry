"""Sentry's platform-free core: aiac (automated access control management) and dg (data governance).

Importing this package must stay cheap and free of platform code; see
``tests/test_import_guard.py``.
"""

from importlib.metadata import version

__version__ = version("sentry")
