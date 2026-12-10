"""The policy digester's tests need the ``llm`` extra; without it the directory is not collected."""

import importlib.util

if importlib.util.find_spec("langchain_openai") is None:
    collect_ignore_glob = ["test_*.py"]
