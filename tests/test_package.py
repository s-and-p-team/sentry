"""The installed package: its version, its extras and its data directory."""

from __future__ import annotations

from importlib import resources
from importlib.metadata import metadata

import sentry


def test_version() -> None:
    assert sentry.__version__ == "0.1.0"


def test_extras_are_declared() -> None:
    extras = set(metadata("sentry").get_all("Provides-Extra") or [])
    assert {"classifier", "keycloak", "postgres", "llm", "test"} <= extras


def test_package_data_directory_resolves() -> None:
    assert resources.files("sentry.data").is_dir()
