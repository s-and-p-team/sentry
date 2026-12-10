"""Whether a string is text: every character one UTF-8 encodes, and the store can hold.

One statement for the three places that ask it: the decision's arguments
(:func:`sentry.decide.decide`), OPA's answer (:mod:`sentry.data_rules.opa`) and a write's
strings (:func:`sentry.data_rules.written.unstorable`).
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["SURROGATE_OR_NUL", "is_text"]

# A surrogate code point (U+D800 to U+DFFF), lone or one of a pair given as two code units:
# strict UTF-8 encodes neither, and Postgres's JSONB holds neither.
_SURROGATE = re.compile("[\ud800-\udfff]")
#: The same, or NUL (U+0000), which Postgres's TEXT and JSONB do not hold either: a string
#: holds one of its characters exactly when :func:`is_text` refuses it.
SURROGATE_OR_NUL = re.compile("[\x00\ud800-\udfff]")


def is_text(value: Any, *, nul: bool = False) -> bool:
    """Whether *value* is a ``str`` that UTF-8 encodes (no surrogate code point: a lone
    one, or a pair given as two code units, as ``value.encode("utf-8")`` refuses) and,
    unless *nul* is true, holds no NUL (U+0000): a string Postgres can store. *nul* is
    for a text that is never stored. Never encodes *value*: no copy of it is made."""
    if not isinstance(value, str):
        return False
    return (_SURROGATE if nul else SURROGATE_OR_NUL).search(value) is None
