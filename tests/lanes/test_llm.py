"""The ``llm`` lane reaches the configured OpenAI-compatible endpoint with its key."""

from __future__ import annotations

import json
import os
import urllib.request

import pytest

pytestmark = pytest.mark.llm


def test_llm_endpoint_answers_with_the_key() -> None:
    base_url = os.environ["LLM_BASE_URL"].rstrip("/")
    req = urllib.request.Request(f"{base_url}/models", headers={"Authorization": f"Bearer {os.environ['LLM_API_KEY']}"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        models = json.load(resp)
    assert isinstance(models.get("data"), list)
