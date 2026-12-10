"""sentry.util.text.is_text: the one statement of "text UTF-8 and the store can hold"
(review round 12, finding 9), with each caller's rules as they were."""

from __future__ import annotations

import re

import pytest

from sentry.util.text import is_text

_SAMPLES = [
    "",
    "plain",
    "é ü 😀",
    "a\x00b",
    "\x00",
    "a\ud800b",
    "\udfff",
    chr(0xD83D) + chr(0xDE00),  # a pair given as two code units
    "😀\x00",
    "x" * 10_000 + "\ud800",
    "�",
    "￿",
    "\U0010ffff",
]
_NOT_STRINGS = [None, 1, 1.0, b"bytes", ["a"], {"a": "b"}, True]


def _encodes(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


@pytest.mark.parametrize("value", _SAMPLES)
def test_is_text_is_each_callers_rule_as_it_was(value):
    # decide's _well_formed: the arguments encode as UTF-8; NUL is allowed.
    assert is_text(value, nul=True) is _encodes(value)
    # opa's _is_text: a string, no NUL, encodes as UTF-8.
    assert is_text(value) is ("\x00" not in value and _encodes(value))
    # written.unstorable: no NUL and no code point U+D800 to U+DFFF.
    assert is_text(value) is (re.search("[\x00\ud800-\udfff]", value) is None)


@pytest.mark.parametrize("value", _NOT_STRINGS)
def test_a_value_that_is_not_a_string_is_not_text(value):
    assert is_text(value) is False and is_text(value, nul=True) is False


def test_the_three_callers_read_the_one_helper():
    import sentry.data_rules.opa as opa
    import sentry.data_rules.written as written
    import sentry.decide as decide

    assert opa.is_text is written.is_text is decide.is_text is is_text
    assert not hasattr(opa, "_is_text") and not hasattr(decide, "_well_formed")


# --- review round 13, finding 10: the pattern is exported, one sub per key --------------------


def test_surrogate_or_nul_matches_exactly_the_characters_is_text_refuses():
    """unstorable names a key's unstorable characters as "?" with one SURROGATE_OR_NUL.sub,
    as it did with is_text per character: the two agree on every code point."""
    from sentry.util.text import SURROGATE_OR_NUL

    for code_point in range(0x110000):
        char = chr(code_point)
        assert (SURROGATE_OR_NUL.search(char) is not None) is (not is_text(char)), hex(code_point)


def test_an_unstorable_keys_path_names_its_characters_as_question_marks():
    from sentry.data_rules.written import unstorable

    key = f"a\x00b{chr(0xD800)}c{chr(0xD83D)}{chr(0xDE00)}é"
    assert unstorable({key: "x\x00"}, "rules") == ["rules (a key)", "rules.a?b?c??é"]
