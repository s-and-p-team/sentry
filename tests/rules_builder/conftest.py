"""The rules builder's tests need the ``rules-builder`` extra (langgraph and the LLM client).

Without it the directory is not collected, the same way ``tests/test_llm.py`` skips without the
``llm`` extra.
"""

import importlib.util

if importlib.util.find_spec("langgraph") is None or importlib.util.find_spec("langchain_openai") is None:
    collect_ignore_glob = ["test_*.py"]
