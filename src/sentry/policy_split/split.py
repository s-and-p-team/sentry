"""The split (one LLM pass) and its check against the facts it was given.

The LLM settings are passed in (``settings``); with none, ``load_llm_settings()`` reads the
``LLM_*`` environment. Each public entry point that calls the LLM resolves them once and hands the
same settings to every call it makes. dg's catalogue and vocabulary default to the ones sentry
ships (``shipped_catalogue``, ``shipped_vocabulary``), read in-process: the split makes no HTTP
call to dg."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Mapping
from functools import lru_cache
from types import MappingProxyType
from typing import Any, TypeVar

from langchain_core.messages import BaseMessage

from sentry.llm import (
    LLMAccessError,
    LLMCredentialsError,
    LLMSettings,
    UnparseableLLMResponseError,
    load_llm_settings,
    structured_call,
)

from .dg_catalogue import shipped_catalogue
from .dg_rules import ORGANISATION, Scope, errors_of, numbered, template
from .dg_vocabulary import DgVocabulary, shipped_vocabulary
from .models import KINDS, DataRetry, DataRule, Draft, Quote, Split, Unclear
from .prompts import build_data_retry_messages, build_requote_messages, build_split_messages

_Answer = TypeVar("_Answer", Draft, Quote, DataRetry)

# The reasons a refused rule is reported with in the split's unmatched (role rules) or unclear
# (data rules).
NOT_VERBATIM = "not quoted verbatim"
KIND_UNCLEAR = "kind unclear"
NOT_A_DG_RULE = "not a rule dg takes"
# A grant whose operations and agents are both empty would grant every operation through every
# agent (empty means "every"): it is refused, never kept as a blanket grant.
GRANT_NAMES_NOTHING = "grant names no operation or agent"
# A sentence of the policy the split placed nowhere (no rule, no report, no permission): reported,
# so that a sentence the model left out is never silently lost.
NOT_SPLIT = "not split"


def _resolved(settings: LLMSettings | None) -> LLMSettings:
    """The settings given, or the ``LLM_*`` environment's."""
    return settings if settings is not None else load_llm_settings()


def _split_call(
    messages: list[BaseMessage], schema: type[_Answer] = Draft, *, settings: LLMSettings | None = None
) -> _Answer:
    """THE split's LLM seam: the split's pass (``Draft``), each quote's retry (``Quote``) and each data
    sentence's retry (``DataRetry``), with the settings the entry point resolved.

    The shared :func:`sentry.llm.structured_call`, with :mod:`sentry.llm`'s error types. Every
    failure is raised sanitised, as the rules builder's and the digester's are:
    ``LLMAccessError`` (unreachable after the retries: a timeout, a 5xx, a 408 or 429; or the
    client could not be built from the settings), ``LLMCredentialsError`` (401 or 403) or
    ``UnparseableLLMResponseError`` (anything else, an answer that does not validate
    included). Their messages never carry the endpoint, the key or what the LLM answered;
    the raw error is on ``__cause__``, for internal logs only."""
    return structured_call(
        schema,
        messages,
        _resolved(settings),
        access_error=LLMAccessError,
        unparseable_error=UnparseableLLMResponseError,
        credentials_error=LLMCredentialsError,
    )


def split(
    text: str,
    operations: Mapping[str, str],
    agents: Mapping[str, str],
    roles: list[str],
    catalogue: Mapping[str, Mapping[str, Any]] | None = None,
    vocabulary: DgVocabulary | None = None,
    scope: Scope = ORGANISATION,
    policy_version: str = "",
    *,
    settings: LLMSettings | None = None,
) -> Split:
    """Split the policy text against the operations (name -> description), the agents (name ->
    description), the roles, dg's catalogue (id -> describing fields) and dg's rule vocabulary, for
    the scope the policy is (the organisation's, or one agent's: then ``agents`` is that agent).
    An empty policy is no rules, with no LLM call.

    - ``catalogue``: none given, sentry's shipped catalogue (``shipped_catalogue``); a caller that
      reads dg's own passes ``fetch_dg_catalogue(...)``.
    - ``vocabulary``: none given, sentry's own copy of dg's schema and entity list
      (``shipped_vocabulary``); a caller that reads another passes ``fetch_dg_vocabulary(...)``.
    - ``settings``: the LLM's; none given, the ``LLM_*`` environment's, resolved once for every call.

    - Role rules: each is a grant or a restrict (``classified``) and quotes a verbatim clause
      (``quoted``); their names are checked against ``operations``, ``agents`` and ``roles``
      (``checked``, run here): a rule naming one not given is in ``unmatched``.
    - Data rules: each is dg's rule template filled from one sentence, quoting it whole, and checked
      against dg's schema, the contract's fields and outcomes, the scope, the agents and the roles
      (``written``). A sentence whose rules fail is asked for once more; still failing, it is
      reported in ``unclear``, never kept in part.
    - Sentences neither kind expresses, conflicts and instructions inside the policy are reported in
      ``unclear`` with a reason; one that only permits what is allowed anyway makes nothing, and is
      listed in ``already_allowed`` (verbatim; an entry that is not is left out).
    - Every statement of the policy is placed: one that no kept role rule, data rule, ``unclear``,
      ``unmatched`` or ``already_allowed`` entry covers, wholly or but for a connective ("and"), is
      reported in ``unclear`` (``NOT_SPLIT``), so a sentence the model left out is never lost."""
    if not text.strip():
        return Split()
    settings = _resolved(settings)
    catalogue = shipped_catalogue() if catalogue is None else catalogue
    vocabulary = shipped_vocabulary() if vocabulary is None else vocabulary
    facts = (operations, agents, roles, catalogue, vocabulary, scope)
    draft = _split_call(build_split_messages(text, *facts), settings=settings)
    # The role rules' names are checked here (``checked``), as the package says: a rule naming an
    # operation, agent or role not given is unmatched, never returned as valid. ``checked`` is
    # idempotent, so a caller that also runs it gets the same split. ``classified`` runs before
    # ``quoted``: a rule refused for its kind is never asked for its quote again.
    out = checked(quoted(classified(Split(role_rules=draft.role_rules)), text, settings=settings), *facts[:3])
    out.unclear = [_quoted_unclear(u, text) for u in draft.unclear]
    rules, unclear = written(draft.data_rules, text, facts, policy_version=policy_version, settings=settings)
    out.data_rules = rules
    out.unclear += unclear
    out.already_allowed = [a for a in (_allowed(t, text) for t in draft.already_allowed) if a]
    out.unclear += _not_split(text, out)
    return out


def _allowed(entry: str, policy: str) -> str | None:
    """An ``already_allowed`` entry as the policy writes it: a whole sentence, or a verbatim clause
    (a permission inside a sentence that is a rule); ``None`` when it is neither. Only a whole
    sentence places what it says (:func:`_not_split`): a clause, or clauses of several entries
    together, never cover a sentence."""
    return _full_sentence(entry, policy) or _verbatim(entry, policy)


# Where a statement of the policy may end: after its final punctuation, or at a line's end; either
# only when what follows does not go on in lower case (an abbreviation, a line wrapped mid-sentence),
# but always before a heading, a list item or a blank line, and at a heading's own line end. A
# heading is reported like any other statement the split placed nowhere. A closing quote or
# bracket after a stop, ASCII or full-width, belongs to the statement it closes.
_CLOSERS = "\"')\\]」』）】"
_BREAK = re.compile(rf"[.!?…][{_CLOSERS}]*(?=\s)|[。！？][{_CLOSERS}]*|\n")
# At a line's start only (:func:`_line_marks`), a heading's markers, and then a list marker followed
# by something on its line ("## 1) ", "- "): not part of what it says. Mid-line, after a stop, a
# "-" or a "0)" is content ("Agents may read all files. - secrets."), and so is a marker alone on
# its line ("Delete for testers:\n-"); and which markers are bullets is decided once per policy
# (:func:`_markup`): no "- " in a policy that writes "+" signs, a number only in an enumeration.
# Nor are a heading's closing ``#``s part of it (``_CLOSING``, at the line's end, and
# ``_CLOSING_TAIL``, at the end of the statement that ends there).
_HEADING_MARKS = re.compile(r"#+(?:[ \t]+|(?=\n)|\Z)")
_BULLET = re.compile(r"(?:[-*•]|\d+[.)])[ \t]+(?=[^\s])")
_PLUS_LINE = re.compile(r"[ \t]*\+")
# A "+" sign mid-line: before a word, right after ":" or "," ("Testers: + read", "+read, +write");
# never one of a number ("+1 555", "1+1").
_PLUS_SIGN = re.compile(r"[:,][ \t]*\+[ \t]*[^\W\d_]")
_CLOSING = re.compile(r"[ \t]+#+[ \t]*(?:\n|\Z)")
_CLOSING_TAIL = re.compile(r"[ \t]+#+\Z")
# A markdown horizontal rule: a line of three or more of one of "-", "*" or "_", spaced or not, and
# nothing else ("---", "* * *"). Layout, no statement.
_RULE = re.compile(r"[ \t]*([-*_])(?:[ \t]*\1){2,}[ \t]*")
# A line that is a heading, or that starts a list item (matched at the line's start).
_HEADING = re.compile(r"\s*#+(?=\s|\Z)")
_NEW_LINE_STARTS = re.compile(r"[ \t]*(?:#+|[-*•]|\d+[.)])(?=\s|\Z)|[ \t]*(?:\n|\Z)")
# The words of a heading that only names its section (a title: "Security policy", "1) Overview"):
# none is a modal, a negation, a verb, data or a destination, so a heading of these alone, of a
# few words (``_TITLE_LENGTH``), states no rule. Any other word, and the heading may state one.
_TITLE_WORDS = frozenset(
    {"policy", "policies", "security", "rule", "rules", "guideline", "guidelines", "standard", "standards"}
    | {"overview", "introduction", "intro", "summary", "scope", "purpose", "background", "definitions"}
    | {"glossary", "appendix", "section", "part", "chapter", "contents", "notes", "general", "version"}
    | {"revision", "history", "changelog", "company", "organisation", "organization", "acceptable"}
    | {"usage", "governance", "compliance", "agent", "agents", "the", "of", "and", "our", "a", "an"}
)
_TITLE_LENGTH = 4
# A title's characters: letters (a hyphen only inside a word), spaces and ``:().,``; a number only
# as its leading section number ("Section 2: Scope"; "2." and "2)" are markers, left out already).
# A symbol or another number may say no or none ("🚫 Agents", "Agents — 0"): then no title.
# Letters are ``str.isalpha`` (not ``\w``, which takes "²", "⁰" and "⓪"), the number ASCII.
_TITLE_NUMBER = re.compile(r"(?:section|part|chapter)[ \t]+[0-9]+[.:)]?[ \t]+", re.IGNORECASE)
_TITLE_SEPARATORS = re.compile(r"[ \t:().,]+")
# What may join two clauses that are each placed: left over, they say nothing on their own.
# Purely additive: a contrast word ("but", "however", "yet", "whereas", "while") may mean "except"
# ("all files but secrets"), so it is said, and a piece must hold it.
_CONNECTIVES = frozenset({"and", "or", "so", "also", "then"})


def _statement_spans(policy: str) -> Iterator[tuple[int, int]]:
    """Each statement of the policy as ``(start, end)``, its list marker or heading markers left
    out; a piece with no word (a blank line, a bullet alone) is none. Used only to report what the split
    placed nowhere, never to make a rule's text."""
    start = 0
    for found in _BREAK.finditer(policy):
        end = found.end()
        if not _ends(policy, start, end, at_line_end=found.group() == "\n"):
            continue
        yield from _content(policy, start, end)
        start = end
    yield from _content(policy, start, len(policy))


@lru_cache(maxsize=8)
def _statements(policy: str) -> frozenset[tuple[int, int]]:
    """The statements' spans (:func:`_statement_spans`), read once per policy for the quote check."""
    return frozenset(_statement_spans(policy))


def _ends(policy: str, start: int, end: int, *, at_line_end: bool) -> bool:
    """Whether the statement begun at *start* ends at *end*."""
    if at_line_end and (_HEADING.match(policy, start) or _NEW_LINE_STARTS.match(policy, end)):
        return True
    rest = policy[end:].lstrip()
    return not (rest and rest[0].islower())


def _content(policy: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """The piece ``policy[start:end]`` without its list marker, or a heading's ``#`` markers (its
    closing ones too, only when the piece ends on the heading's line, at them), and its trailing
    blanks; nothing for a piece with no unit (:func:`_units`: a word, or symbols such as "🚫"), or
    on a line that is a markdown horizontal rule (:data:`_RULE`). A heading is a statement like any
    other: it may state a rule."""
    piece = policy[start:end]
    first, last = start + len(piece) - len(piece.lstrip()), start + len(piece.rstrip())
    line_start = policy.rfind("\n", 0, first) + 1
    line_end = policy.find("\n", line_start)
    line_end = len(policy) if line_end < 0 else line_end
    if last <= line_end and _RULE.fullmatch(policy, line_start, line_end):
        return
    begin = max(_line_marks(policy, line_start)) if not policy[line_start:first].strip() else first
    stop = start + len(piece.rstrip())
    if begin < stop and _on_heading(policy, stop):
        closing = _CLOSING_TAIL.search(policy, begin, stop)
        stop = closing.start() if closing else stop
    if begin < stop and next(_units(policy, begin, stop), None) is not None:
        yield begin, stop


def _line_marks(policy: str, line_start: int) -> tuple[int, ...]:
    """Where a statement beginning the line at *line_start* may begin: at its first character but
    blanks, after a heading's ``#`` markers, and after a list marker (``_BULLET``) there, in order
    (:func:`_markup`, decided once per policy)."""
    return _markup(policy)[line_start]


@lru_cache(maxsize=8)
def _markup(policy: str) -> Mapping[int, tuple[int, ...]]:
    """For each line's start, where a statement beginning it may begin (:func:`_line_marks`). A list
    marker counts only as a bullet, decided for the whole policy:

    - a "- " is no bullet when any line of the policy starts with "+" ("+ read", "+read"), or a
      "+" before a word follows a ":" or "," (``_PLUS_SIGN``: "Testers: + read"): the policy writes
      signs, and "- delete" means "not delete";
    - a number ("1.", "2)") is a bullet only in an enumeration: the numbered lines of a run (one
      that a line at no indent but no number ends; blank lines and indented ones do not) count 1,
      2, 3... from 1 at each indent, restarting under a shallower one; after a heading's "#"s,
      when the policy's numbered headings count so at each level (:func:`_enumerated_headings`).
      "0) secrets", "5) logs", a lone "0." are content."""
    lines = policy.split("\n")
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    signs = any(_PLUS_LINE.match(line) for line in lines) or _PLUS_SIGN.search(policy) is not None
    enumerated = _enumerated(lines) | _enumerated_headings(lines)
    out: dict[int, tuple[int, ...]] = {}
    for at, (line, line_start) in enumerate(zip(lines, starts)):
        position = line_start + len(line) - len(line.lstrip())
        marks = [position]
        if heading := _HEADING_MARKS.match(policy, position, line_start + len(line)):
            position = heading.end()
            marks.append(position)
        bullet = _BULLET.match(policy, position, line_start + len(line))
        if bullet and not (policy[position] == "-" and signs) and (policy[position] in "-*•" or at in enumerated):
            marks.append(bullet.end())
        out[line_start] = tuple(marks)
    return MappingProxyType(out)


_NUMBERED = re.compile(r"([ \t]*)(\d+)[.)](?=\s|\Z)")


def _enumerated(lines: list[str]) -> set[int]:
    """The indexes of the numbered lines that are an enumeration's (:func:`_markup`)."""
    out: set[int] = set()
    run: list[int] = []
    for at, line in enumerate([*lines, "\x00"]):
        if _NUMBERED.match(line):
            run.append(at)
        elif line.strip() and not line[:1].isspace():
            if _counts(lines, run):
                out.update(run)
            run = []
    return out


_NUMBERED_HEADING = re.compile(r"[ \t]*(#+)[ \t]+(\d+)[.)](?=\s|\Z)")


def _enumerated_headings(lines: list[str]) -> set[int]:
    """The indexes of the numbered headings ("## 1) Scope"), when every numbered heading of the
    policy counts 1, 2, 3... from 1 at its level, restarting under a shallower heading; else none."""
    expected: dict[int, int] = {}
    numbered: list[int] = []
    for at, line in enumerate(lines):
        if not (heading := _HEADING.match(line)):
            continue
        level = heading.group().strip().count("#")
        expected = {lv: n for lv, n in expected.items() if lv <= level}
        if found := _NUMBERED_HEADING.match(line):
            if int(found.group(2)) != expected.get(level, 1):
                return set()
            expected[level] = int(found.group(2)) + 1
            numbered.append(at)
    return set(numbered)


def _counts(lines: list[str], run: list[int]) -> bool:
    """Whether the numbered lines *run* count 1, 2, 3... from 1 at each indent."""
    expected: dict[int, int] = {}
    for at in run:
        found = _NUMBERED.match(lines[at])
        indent, number = len(found.group(1).expandtabs()), int(found.group(2))
        expected = {i: n for i, n in expected.items() if i <= indent}
        if number != expected.get(indent, 1):
            return False
        expected[indent] = number + 1
    return True


def _title(policy: str, start: int, end: int) -> bool:
    """Whether the statement ``policy[start:end]`` is a heading that only names its section: a few
    words, each of :data:`_TITLE_WORDS` and of letters alone, between spaces and ``:().,`` (a
    leading section number aside, ``_TITLE_NUMBER``).
    Not reported when placed nowhere; any heading that may state a rule is, as any other statement."""
    if not _on_heading(policy, start):
        return False
    number = _TITLE_NUMBER.match(policy, start, end)
    words = [w for w in _TITLE_SEPARATORS.split(policy[number.end() if number else start : end]) if w]
    return (
        len(words) <= _TITLE_LENGTH
        and all(part.isalpha() for w in words for part in w.split("-"))
        and {w.lower() for w in words} <= _TITLE_WORDS
    )


def _on_heading(policy: str, position: int) -> bool:
    """Whether the line *position* is on is a heading."""
    return _HEADING.match(policy, policy.rfind("\n", 0, position) + 1) is not None


def _covering(found: Split, policy: str) -> Iterator[tuple[str, bool]]:
    """The texts of the policy the split placed, each with whether it is kept output (a rule, or a
    sentence allowed anyway) rather than a report: its kept role rules' clauses, its data rules'
    sentences, the whole sentences allowed anyway; its reports (unclear, unmatched without the
    reason it was refused for)."""
    yield from ((r.text, True) for r in found.role_rules)
    yield from ((r.get("source_text") or "", True) for r in found.data_rules)
    yield from ((a, True) for a in found.already_allowed if _full_sentence(a, policy) is not None)
    yield from ((u.text, False) for u in found.unclear)
    for entry in found.unmatched:
        for reason in (NOT_VERBATIM, KIND_UNCLEAR, GRANT_NAMES_NOTHING):
            entry = entry.removeprefix(f"{reason}: ")
        yield entry, False


# What a statement says, to be placed: its units, each a run of characters between blanks, with
# only what never carries meaning trimmed (a closed set; anything else is content): before it,
# opening quotes and brackets and markdown's "*" (``_OPENING``); after it, stops and separators,
# closing quotes and brackets and "*" (``_TRAILING``). A sign stays: "-post", "!export", "write-",
# "read+". So "can't", "evil.com", "non-EU", "नहीं" and "日志，但不得" are one unit each. A run that
# trimming leaves empty is dropped only when it is stops and separators alone (``_SEPARATORS``):
# "-", "—", "!", "+", "[", "]" alone are units ("[ ] delete", "Delete for testers: —"), and so is
# a run of symbols ("🚫", "✗", "&"). A unit is covered only whole, so a piece ending inside a word
# never places it. Connectives aside.
_OPENING = "\"'‘“([{「『（【〔〈《*"
_SEPARATORS = ".,;:…。，、；："
_TRAILING = _SEPARATORS + "\"'’”)]}」』）】〕〉》*"


def _units(policy: str, start: int, end: int) -> Iterator[tuple[int, int, str]]:
    """Each unit of ``policy[start:end]``: its span, and its text."""
    for found in re.finditer(r"\S+", policy[start:end]):
        token, at = found.group(), start + found.start()
        head = len(token) - len(token.lstrip(_OPENING))
        tail = len(token.rstrip(_TRAILING))
        if head < tail:
            yield at + head, at + tail, token[head:tail]
        elif token.strip(_SEPARATORS):
            yield at, at + len(token), token


def _says(policy: str, start: int, end: int) -> list[tuple[int, int]]:
    """The spans of what ``policy[start:end]`` says: its units (:func:`_units`), connectives aside."""
    return [(s, e) for s, e, unit in _units(policy, start, end) if unit.lower() not in _CONNECTIVES]


def _not_split(policy: str, found: Split) -> list[Unclear]:
    """Each statement of the policy the split placed nowhere, or placed only in part, reported once
    with :data:`NOT_SPLIT`: a sentence the model left out is never silently lost. A heading that
    only names its section (:func:`_title`) is none.

    A statement is placed when one text the split placed covers all it says (its units, connectives
    aside, each whole: :func:`_units`), or when texts lying each wholly inside it do, each unit
    whole inside one of them (the clauses of a compound sentence, a rule each): a
    text crossing into another statement never adds to them. And only where a text is
    unambiguous: where its words occur exactly once, whatever the blanks between them
    (:func:`_occurrences`, a superset of the places the model's own text may be read at). A text
    that occurs twice or more covers nothing, since which copy it was written for cannot be told,
    and a copy may be read in another context (under another heading, after a sentence naming a
    destination): a sentence the policy repeats is reported.

    A kept text (a rule, a sentence allowed anyway) places only the statement it starts in: one
    rule for several statements enforces what it says, not each of them, so each further statement
    it spans is reported. A report (unclear, unmatched) places all it spans: its text is shown."""
    statements = list(_statement_spans(policy))
    placings: list[tuple[int, int, int | None]] = []  # a text's span, and the one statement it may place
    covered = bytearray(len(policy))
    for text, kept in _covering(found, policy):
        spans = list(_occurrences(text, policy))
        if len(spans) != 1:
            continue
        ((start, end),) = spans
        covered[start:end] = b"\x01" * (end - start)
        first = next((i for i, (_, stop) in enumerate(statements) if stop > start), None)
        placings.append((start, end, first if kept else None))
    out: dict[str, Unclear] = {}
    for i, (start, end) in enumerate(statements):
        says = _says(policy, start, end)
        if not says or _title(policy, start, end):
            continue
        whole = [only for s, e, only in placings if s <= says[0][0] and says[-1][1] <= e]
        if any(only is None or only == i for only in whole):
            continue
        inside = [(s, e) for s, e, _ in placings if start <= s and e <= end]
        if all(any(s <= us and ue <= e for s, e in inside) for us, ue in says):
            continue
        if whole:
            where = "quoted together with another statement by one rule; placed nowhere on its own"
        elif all(all(covered[s:e]) for s, e in says):
            where = "placed only in pieces; neither one text nor texts inside it cover it whole"
        else:
            where = "the split placed part of it nowhere" if any(covered[start:end]) else "the split placed it nowhere"
        text = policy[start:end]
        out.setdefault(text, Unclear(text=text, reason=f"{NOT_SPLIT}: {where}"))
    return list(out.values())


def _occurrences(text: str, policy: str) -> Iterator[tuple[int, int]]:
    """Every place *text*'s words occur in *policy* in order, with any blanks between them, line
    breaks and blank lines too; places that overlap too (a search from each one's next character),
    so none is missed. What a placed text may stand for (:func:`_not_split`)."""
    yield from _search(re.compile(r"\s+".join(map(re.escape, text.split()))), policy) if text.split() else ()


# The blanks between two words of a quote that has none but spaces there: spaces, and one line
# break at most (a line the policy wraps), never a blank line the quote does not have.
_ONE_BREAK = r"(?:[ \t]+(?:\n[ \t]*)?|\n[ \t]*)"


def _verbatim_spans(clause: str, policy: str) -> Iterator[tuple[int, int]]:
    """Every occurrence of *clause* in *policy*, whitespace aside, in order; occurrences that
    overlap too, so none is missed. A blank between its words matches the policy's blanks with one
    line break at most (a wrapped line), or any blanks when it has a line break itself: a clause
    never spans a blank line it does not quote."""
    parts = re.split(r"(\s+)", clause.strip())
    if not parts[0]:
        return
    blanks = (r"\s+" if "\n" in part else _ONE_BREAK for part in parts[1::2])
    pattern = re.escape(parts[0]) + "".join(blank + re.escape(word) for blank, word in zip(blanks, parts[2::2]))
    yield from _search(re.compile(pattern), policy)


def _search(pattern: re.Pattern[str], policy: str) -> Iterator[tuple[int, int]]:
    position = 0
    while (found := pattern.search(policy, position)) is not None:
        yield found.span()
        position = found.start() + 1


def _verbatim_span(clause: str, policy: str) -> tuple[int, int] | None:
    return next(_verbatim_spans(clause, policy), None)


def _verbatim(clause: str, policy: str) -> str | None:
    """The clause as the policy writes it, when it is a verbatim substring of the policy; a
    difference of whitespace alone (a line break the model wrote as a space) still matches, and
    the policy's own characters are kept."""
    span = _verbatim_span(clause, policy)
    return policy[span[0] : span[1]] if span else None


# Where a sentence of the policy may begin: at a line's start, or after the markers the statements
# leave out there (:func:`_line_marks`), or straight after a sentence's end (no marker: one there is
# content). And where it may end. The stops are the statements' (``_BREAK``): ``.!?…`` before
# whitespace, and the full-width ``。！？`` with or without it; each with the quotes and brackets it
# closes (``_CLOSERS``).
_AFTER_STOP = re.compile(rf"(?:[.!?…][{_CLOSERS}]*\s+|[。！？][{_CLOSERS}]*\s*)\Z")
_ENDS_WITH_STOP = re.compile(rf"[.!?…。！？][{_CLOSERS}]*\Z")
_ENDS_WITH_WIDE_STOP = re.compile(rf"[。！？][{_CLOSERS}]*\Z")


def _full_sentence(clause: str, policy: str) -> str | None:
    """The clause as the policy writes it, when it is verbatim and a whole sentence of the policy: it
    begins where a sentence begins and ends with its final punctuation (or where its line or the
    policy ends). Never widened to one: a clause that is not is refused or asked for again.

    The first occurrence that is a whole sentence: a sentence may also be the tail of an
    earlier one ("For the docs team, X. X.")."""
    for start, end in _verbatim_spans(clause, policy):
        if (sentence := _whole_at(policy, start, end)) is not None:
            return sentence
    return None


def _whole_at(policy: str, start: int, end: int) -> str | None:
    """``policy[start:end]`` when it is a whole sentence of *policy* there (:func:`_full_sentence`): a
    heading's too, without its closing ``#``s."""
    found, after = policy[start:end], policy[end:]
    line_start = policy.rfind("\n", 0, start) + 1
    at_line = not policy[line_start:start].strip() or start in _line_marks(policy, line_start)
    if not (at_line or _AFTER_STOP.search(policy, 0, start)):
        return None
    if _ENDS_WITH_STOP.search(found):
        return found if not after or after[0].isspace() or _ENDS_WITH_WIDE_STOP.search(found) else None
    if _CLOSING.match(after) and _on_heading(policy, end):
        # Before a heading's closing #s only when the statement ends there (``_content``'s
        # ``_CLOSING_TAIL``), not when it goes on to the next line.
        return found if (start, end) in _statements(policy) else None
    return found if not after.strip() or after[: len(after) - len(after.lstrip())].count("\n") else None


def _quoted_unclear(entry: Unclear, policy: str) -> Unclear:
    """An unclear entry with its text as the policy writes it, when it is verbatim; kept as the model
    gave it otherwise: it is a report, not a rule."""
    return entry.model_copy(update={"text": _verbatim(entry.text, policy) or entry.text})


def refused(text: str) -> str:
    """The split's unmatched entry for a rule refused because its text is not a verbatim clause."""
    return f"{NOT_VERBATIM}: {text}"


def unclear(text: str) -> str:
    """The split's unmatched entry for a role rule refused because its kind is neither grant nor
    restrict."""
    return f"{KIND_UNCLEAR}: {text}"


def classified(found: Split) -> Split:
    """Each role rule kept only when the model classified it as a grant or a restrict; one whose
    kind is unclear (or missing, or another word) is refused: dropped and reported in unmatched
    (``unclear``). A kind is never guessed from the sentence here."""
    out = found.model_copy(update={"role_rules": [], "unmatched": list(found.unmatched)})
    for rule in found.role_rules:
        if rule.kind in KINDS:
            out.role_rules.append(rule)
        else:
            out.unmatched.append(unclear(rule.text))
    return out


def quoted(found: Split, policy: str, *, settings: LLMSettings | None = None) -> Split:
    """Each role rule's text checked against the policy: kept when it is a verbatim clause of it. For
    a rule whose text is not, the model is asked once more, for that rule alone, with the policy and
    the text it gave, for a verbatim clause; when that is still not one, the rule is refused: it is
    dropped and reported in unmatched (``refused``). No clause is ever guessed. ``settings``: the
    LLM's for the retries; none given, the ``LLM_*`` environment's."""
    settings = _resolved(settings)
    out = found.model_copy(update={"role_rules": [], "unmatched": list(found.unmatched)})
    for rule in found.role_rules:
        clause = _verbatim(rule.text, policy)
        if clause is None:
            retry = _split_call(
                build_requote_messages(policy, rule.model_dump(exclude={"text"}), rule.text), Quote, settings=settings
            )
            clause = _verbatim(retry.text, policy)
        if clause is None:
            out.unmatched.append(refused(rule.text))
        else:
            out.role_rules.append(rule.model_copy(update={"text": clause}))
    return out


def _quote_sentence(rule: DataRule, policy: str, settings: LLMSettings) -> tuple[str | None, list[str]]:
    """A data rule's sentence, whole and verbatim; asked for once more when it is not. And the
    texts the model gave for it (its own, then the retry's), to tell which sentence a rule
    refused here came from (:func:`_attributed`)."""
    sentence = _full_sentence(rule.text, policy)
    if sentence is not None:
        return sentence, [rule.text]
    retry = _split_call(
        build_requote_messages(policy, rule.model_dump(exclude={"text"}), rule.text, data_rule=True),
        Quote,
        settings=settings,
    )
    return _full_sentence(retry.text, policy), [rule.text, retry.text]


_WORD = re.compile(r"\w+")


def _attributed(texts: list[str], sentences: Collection[str], policy: str) -> list[str]:
    """The sentences, of those quoted whole, that a refused data rule's texts come from: the ones
    a text overlaps where it occurs verbatim in the policy (a part of the sentence quoted, say).
    None, when no text is verbatim or none overlaps one of them: then nothing else is dropped.
    Never told by shared words: a guess could drop another sentence's valid rules."""
    spans = {s: list(_verbatim_spans(s, policy)) for s in sentences}
    found = [
        s
        for s, occurrences in spans.items()
        for text in texts
        for start, end in _verbatim_spans(text, policy)
        if any(start < e and b < end for b, e in occurrences)
    ]
    return list(dict.fromkeys(found))


def _rules_of(drafts: list[DataRule], facts: tuple, policy_version: str) -> tuple[list[dict], list[str]]:
    """The written rules of one sentence's data rules, and every error any of them has."""
    _, agents, roles, _, vocabulary, scope = facts
    rules, errors = [], []
    for draft in drafts:
        for rule in template(draft, scope, policy_version):
            rules.append(rule)
            errors += errors_of(rule, vocabulary, scope=scope, agents=agents, roles=roles)
    if not rules:
        errors.append("no data rule")
    return rules, errors


def written(
    drafts: list[DataRule], policy: str, facts: tuple, policy_version: str = "", *, settings: LLMSettings | None = None
) -> tuple[list[dict], list[Unclear]]:
    """The split's data rules as dg's rule format, and the sentences reported instead.

    Each rule's sentence is quoted whole and verbatim (asked for once more when not; then refused).
    A refused rule is always reported on its own (its text as the model gave it), and takes the
    rules of every sentence its text, where verbatim, lies in or overlaps with it: that sentence is
    reported once too, and none of its rules is kept.

    The rules of one sentence are checked together (``errors_of``); when any fails, the model is
    asked once more for that sentence's rules, given the errors; when they still fail, or the model
    answers that the sentence cannot be written, the sentence is reported with the reason and none
    of its rules is kept. ``settings``: the LLM's for the retries; none given, the ``LLM_*``
    environment's."""
    settings = _resolved(settings)
    by_sentence: dict[str, list[DataRule]] = {}
    unquoted: list[tuple[DataRule, list[str]]] = []
    reported: list[Unclear] = []
    for draft in drafts:
        sentence, texts = _quote_sentence(draft, policy, settings)
        if sentence is None:
            unquoted.append((draft, texts))
            continue
        by_sentence.setdefault(sentence, []).append(draft.model_copy(update={"text": sentence}))

    # A rule refused for its quote is always reported, as the model gave it: which sentence it came
    # from cannot be told for sure. Every sentence it overlaps also drops all its rules: never
    # half a sentence kept by a guess.
    dropped: dict[str, None] = {}
    for draft, texts in unquoted:
        reported.append(
            Unclear(text=draft.text, reason=f"{NOT_VERBATIM}: the rule's sentence is not copied whole from the policy")
        )
        dropped.update(dict.fromkeys(_attributed(texts, by_sentence, policy)))
    for sentence in dropped:
        del by_sentence[sentence]
        reported.append(
            Unclear(
                text=sentence,
                reason=f"{NOT_VERBATIM}: one of the sentence's rules does not copy it whole from the policy",
            )
        )

    rules: list[dict] = []
    for sentence, group in by_sentence.items():
        found, errors = _rules_of(group, facts, policy_version)
        if errors:
            retry = _split_call(
                build_data_retry_messages(policy, sentence, group, errors, *facts), DataRetry, settings=settings
            )
            if retry.unclear_reason.strip() and not retry.data_rules:
                reported.append(Unclear(text=sentence, reason=retry.unclear_reason.strip()))
                continue
            group = [r.model_copy(update={"text": sentence}) for r in retry.data_rules]
            found, errors = _rules_of(group, facts, policy_version)
        if errors:
            reported.append(Unclear(text=sentence, reason=f"{NOT_A_DG_RULE}: {'; '.join(errors)}"))
        else:
            rules += found
    return numbered(rules), reported


def blanket(text: str) -> str:
    """The split's unmatched entry for a grant refused because it names no operation and no agent."""
    return f"{GRANT_NAMES_NOTHING}: {text}"


def _every(named: list[str], given: set[str]) -> bool:
    """Whether a role rule's list covers every one given: empty (it means "every"), or naming each
    of two or more. Naming the only one given (an agent's own policy, one operation) is naming it."""
    return not named or (len(given) >= 2 and set(named) >= given)


def checked(
    found: Split,
    operations: Collection[str],
    agents: Collection[str],
    roles: Collection[str],
) -> Split:
    """The split with every role rule's name checked against the facts: a role rule naming an
    operation, agent or role that does not exist is moved to unmatched, never enforced in part, and
    one that is neither a grant nor a restrict is refused as ``classified`` refuses it. A grant whose
    operations and agents each cover every one given (empty, which means "every", or listing each
    of two or more given) grants every operation through every agent: it is refused too (``blanket``), a grant names
    what it allows. One that names some of the agents, or some of the operations, is kept. A
    restrict with both empty is kept: it refuses every operation to a person holding none of its
    roles, which fails closed. Data rules were checked by the split (``errors_of``) and are kept as they are."""
    operations, agents, roles = set(operations), set(agents), set(roles)
    out = found.model_copy(update={"role_rules": [], "unmatched": list(found.unmatched)})
    for rule in found.role_rules:
        if rule.kind not in KINDS:
            out.unmatched.append(unclear(rule.text))
        elif (
            (set(rule.operations) - operations)
            or (set(rule.agents) - agents)
            or not rule.roles
            or (set(rule.roles) - roles)
        ):
            out.unmatched.append(rule.text)
        elif rule.kind == "grant" and _every(rule.operations, operations) and _every(rule.agents, agents):
            out.unmatched.append(blanket(rule.text))
        else:
            out.role_rules.append(rule)
    return out
