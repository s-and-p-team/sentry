"""The destination catalogue: a call's destination, its types, category and trust level,
from the host the call went to. Moved from dg's ``data_governance/risk/destinations.py``
(dg issue #394; sentry's ``docs/written-rules.md`` section 3), the pure half.

Entries come from two kinds of source:

- **the operator:** the catalogue file (sentry's ``destinations.json``, through
  :func:`sentry.vocabulary.operator_destinations`, or a file the caller names), which
  ships with the common hosts, plus the internal-host patterns the caller passes (dg's
  ``RISK_INTERNAL_URL_WHITELIST_PATTERNS``), which become operator entries meaning what
  they meant (internal, trust level ``UNKNOWN``);
- **a writer:** another system, through its store. A written entry names a destination's
  types only: its category is ``external`` and its trust level ``UNTRUSTED_EXTERNAL``,
  what a host no entry names gets, and its types always hold ``unknown`` beside its own,
  so it can never make a destination safer than an unknown one (public, internal,
  trusted, ``UNKNOWN``, or out of reach of a rule for ``unknown`` destinations). Its pattern names at least a
  registrable domain (:func:`check_written_pattern`). A store's rows are held to the same
  rule when read (:func:`read_written`). A writer replaces or removes only
  its own entries. Storing written entries is not this module's: it validates them
  (:func:`validate_entry`) and ranks them (:class:`Catalogue`).

Which entry decides a host: any matching operator entry wins over every written one;
among one kind, the most specific pattern; between equally specific ones, the more
cautious (untrusted before trusted, public before external before internal), then the
source by name. A host no entry names is external and untrusted; a single-label host (a
cluster Service short name) is internal with trust level ``UNKNOWN`` unless an operator
entry names it.

Nothing here reads the environment, a file at import, or a database.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import functools
import ipaddress
import json
import logging
import os
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sentry import vocabulary

log = logging.getLogger(__name__)

__all__ = [
    "OPERATOR",
    "WRITTEN_CATEGORY",
    "WRITTEN_TRUST_LEVEL",
    "UNKNOWN_TYPE",
    "SINGLE_LABEL_HOST",
    "UNKNOWN_HOST",
    "Catalogue",
    "check_source",
    "check_written_pattern",
    "read_written",
    "Entry",
    "EntryRefused",
    "HostPattern",
    "Resolved",
    "default_catalogue",
    "host_address",
    "host_pattern",
    "hostname",
    "host_port",
    "is_service_name",
    "load_operator_entries",
    "parse_operator_entries",
    "trust_level_category",
    "validate_entry",
]

OPERATOR = "operator"

_CATEGORIES = ("internal", "external", "public")
# A written entry's category and trust level: what a host no entry names gets
# (UNKNOWN_HOST), so no written entry makes a destination look safer than an unknown one.
WRITTEN_CATEGORY = "external"
WRITTEN_TRUST_LEVEL = "UNTRUSTED_EXTERNAL"
# The type a host no entry names has (UNKNOWN_HOST): a written entry's types always hold it
# beside its own, so a rule aimed at unknown destinations still catches the hosts it names.
UNKNOWN_TYPE = "unknown"
# The narrowest network a written address pattern may name: an IANA-to-RIR /8 for IPv4,
# the smallest LIR allocation, a /32, for IPv6.
_WRITTEN_MIN_PREFIX = {4: 8, 6: 32}
# A DNS label with no glob character (a pattern is lower-cased first).
_LITERAL_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?")
_SOURCE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")

# More exposed first: the cautious answer between two equal entries.
_EXPOSURE = {"public": 0, "external": 1, "internal": 2}

# A Kubernetes Service name (an RFC 1035 label): the shape a cluster-DNS short name has.
# Deliberately not "has no dot": an IPv6 literal has none.
_SERVICE_NAME = re.compile(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?")

_ENTRY_FIELDS = {
    "host_pattern",
    "data_destination_types",
    "data_destination_category",
    "data_destination_trust_level",
}


@functools.cache
def _vocabulary() -> tuple[frozenset[str], frozenset[str]]:
    """The schema's destination types and trust levels (the empty placeholder dropped)."""
    defs = vocabulary.schema()["$defs"]
    types = frozenset(defs["dataDestinationTypeValues"]["enum"])
    levels = frozenset(v for v in defs["trustLevelValues"]["enum"] if v)
    return types, levels


class EntryRefused(ValueError):
    """An entry the catalogue does not take, with why."""


def trust_level_category(level: str) -> str:
    """``TRUSTED`` for every ``TRUSTED_*`` level, else ``UNTRUSTED``: the policy's
    ``trust_level_category.default_mapping``."""
    return "TRUSTED" if level.startswith("TRUSTED") else "UNTRUSTED"


def _address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _network(pattern: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None


@dataclasses.dataclass(frozen=True)
class HostPattern:
    """A host pattern, parsed once: an address or a network (``127.0.0.1``, ``::1``,
    ``10.96.0.0/16``), or else a glob, lower-cased as a :func:`hostname` is
    (``*.svc.cluster.local``).

    The one matcher of the catalogue (:class:`Catalogue`) and the internal-host whitelist
    (:func:`sentry.data_rules.opa_input.matches_internal_whitelist`): an address pattern
    matches only an IP-literal host, by membership, and a glob only a DNS name, so a name
    such as ``10.96.evil.com`` never rides an address pattern and an address never rides
    a glob. An empty host matches nothing."""

    text: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    glob: bool
    literals: int

    @classmethod
    def parse(cls, pattern: str) -> HostPattern:
        text = pattern.lower()
        return cls(text, _network(text), any(c in text for c in "*?["), sum(1 for c in text if c not in "*?[]"))

    def specificity(
        self, host: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    ) -> tuple[int, int] | None:
        """How specifically this pattern names *host* (a :func:`hostname`; *address* is
        :func:`ipaddress.ip_address` of it, ``None`` for a DNS name), or ``None`` when it does not: an exact name over a
        glob, more literal characters over fewer, a longer prefix over a shorter."""
        if not host:
            return None
        if self.network is not None:
            if address is not None and address in self.network:
                return (1, self.network.prefixlen)
            return None
        if address is not None or not fnmatch.fnmatch(host, self.text):
            return None
        if not self.glob:
            return (2, len(self.text))
        return (1, self.literals)


@functools.lru_cache(maxsize=4096)
def host_pattern(pattern: str) -> HostPattern:
    """*pattern* parsed (:meth:`HostPattern.parse`), once per distinct pattern."""
    return HostPattern.parse(pattern)


def host_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """*host* (a :func:`hostname`) as an address, or ``None`` for a DNS name: the
    *address* :meth:`HostPattern.specificity` takes."""
    return _address(host)


@dataclasses.dataclass(frozen=True)
class Entry:
    host_pattern: str
    data_destination_types: tuple[str, ...]
    data_destination_category: str
    data_destination_trust_level: str
    source: str = OPERATOR
    # The pattern parsed once, when the entry is built: resolve() parses no pattern.
    pattern: HostPattern = dataclasses.field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "pattern", host_pattern(self.host_pattern))

    def as_dict(self) -> dict[str, Any]:
        return {
            "host_pattern": self.host_pattern,
            "data_destination_types": list(self.data_destination_types),
            "data_destination_category": self.data_destination_category,
            "data_destination_trust_level": self.data_destination_trust_level,
            "source": self.source,
        }


def check_source(source: str) -> str:
    """*source* if it is a source's name (lower-case letters, digits, ``.``, ``_``,
    ``-``), else :class:`EntryRefused`. The operator is a name too; a store refuses it
    itself."""
    if not isinstance(source, str) or not _SOURCE_NAME.fullmatch(source):
        raise EntryRefused(f"source {source!r} is not a name of lower-case letters, digits, '.', '_' or '-'")
    return source


def validate_entry(raw: Any, *, source: str) -> Entry:
    """*raw* as an :class:`Entry` of *source*, or :class:`EntryRefused`.

    A written entry (any source but the operator) is refused, never changed, unless its
    category is :data:`WRITTEN_CATEGORY` (``external``), its trust level
    :data:`WRITTEN_TRUST_LEVEL` (``UNTRUSTED_EXTERNAL``), what a host no entry names gets,
    and its pattern passes :func:`check_written_pattern`. Its types are its own, and
    :data:`UNKNOWN_TYPE` (:func:`_written_types`): it resolves as the host it names and as
    an unnamed host, never safer than one."""
    check_source(source)
    if not isinstance(raw, dict):
        raise EntryRefused("an entry is an object")
    extra = set(raw) - _ENTRY_FIELDS - {"source"}
    if extra:
        raise EntryRefused(f"unknown field(s): {', '.join(sorted(extra))}")
    missing = _ENTRY_FIELDS - set(raw)
    if missing:
        raise EntryRefused(f"missing field(s): {', '.join(sorted(missing))}")
    # Every field's type first: a list or a dict where a name belongs is refused with a
    # reason, never a TypeError from a set lookup further on.
    for name in ("host_pattern", "data_destination_category", "data_destination_trust_level"):
        if not isinstance(raw[name], str):
            raise EntryRefused(f"{name} is a string, not {type(raw[name]).__name__}")
    if not isinstance(raw.get("source", source), str):
        raise EntryRefused(f"source is a string, not {type(raw['source']).__name__}")
    if raw.get("source", source) != source:
        raise EntryRefused(f"the entry names source {raw['source']!r}, not {source!r}")
    pattern = raw["host_pattern"]
    if not isinstance(pattern, str) or not pattern.strip() or pattern != pattern.strip():
        raise EntryRefused("host_pattern is a non-empty string without surrounding spaces")
    known_types, known_levels = _vocabulary()
    types = raw["data_destination_types"]
    if not isinstance(types, list) or not types or not all(isinstance(t, str) for t in types):
        raise EntryRefused("data_destination_types is a non-empty list of destination types")
    unknown = [t for t in types if t not in known_types]
    if unknown:
        raise EntryRefused(f"unknown destination type(s): {', '.join(unknown)}")
    category = raw["data_destination_category"]
    level = raw["data_destination_trust_level"]
    if level not in known_levels:
        raise EntryRefused(f"unknown trust level {level!r}")
    if source == OPERATOR:
        if category not in _CATEGORIES:
            raise EntryRefused(f"data_destination_category is one of {', '.join(_CATEGORIES)}")
    else:
        if category != WRITTEN_CATEGORY:
            raise EntryRefused(
                f"a written entry's category is {WRITTEN_CATEGORY}, never {category!r}: only the operator "
                "makes a destination public or internal (a written entry gives a host what an unknown host gets)"
            )
        if level != WRITTEN_TRUST_LEVEL:
            raise EntryRefused(
                f"a written entry's trust level is {WRITTEN_TRUST_LEVEL}, never {level!r}: only the operator "
                "trusts a destination or gives it another level (a written entry gives a host what an unknown "
                "host gets)"
            )
        check_written_pattern(pattern)
        return Entry(pattern.lower(), _written_types(types), category, level, source)
    return Entry(pattern.lower(), tuple(dict.fromkeys(types)), category, level, source)


def _written_types(types: Iterable[str]) -> tuple[str, ...]:
    """A written entry's types: its own, each once, then :data:`UNKNOWN_TYPE` when they do
    not hold it. A written entry is a host no entry names with more types, never fewer: it
    replaced ``unknown``, so a rule that blocks data to ``["unknown"]`` let it through to
    the host it named."""
    return tuple(dict.fromkeys([*types, UNKNOWN_TYPE]))


def check_written_pattern(pattern: str) -> str:
    """*pattern* if a writer may name it, else :class:`EntryRefused`: a written pattern
    names at least a registrable domain, never every host.

    - A DNS pattern ends in two labels with no glob character (``*``, ``?``, ``[``,
      ``]``): ``tool.example``, ``*.example.com`` and ``api-*.example.com`` are taken,
      ``*``, ``*.com``, ``*example.com``, ``*.example.c?`` and a single label are not.
      Two labels is the shape of a registrable domain; sentry holds no public-suffix
      list, so ``*.co.uk`` is taken (README, Known limits).
    - An address pattern is one address, or a network of at least a /8 (IPv4) or a /32
      (IPv6): ``0.0.0.0/0`` and ``::/0`` are not taken.

    The operator's patterns are not checked: the operator may name what it likes."""
    parsed = host_pattern(pattern)
    if parsed.network is not None:
        minimum = _WRITTEN_MIN_PREFIX[parsed.network.version]
        if parsed.network.prefixlen < minimum:
            raise EntryRefused(
                f"a written host_pattern {pattern!r} covers too many addresses: a written network is at least "
                f"a /{minimum}"
            )
        return pattern
    labels = parsed.text.split(".")
    if len(labels) < 2 or not all(_LITERAL_LABEL.fullmatch(label) for label in labels[-2:]):
        raise EntryRefused(
            f"a written host_pattern {pattern!r} is too broad: it ends in a registrable domain, two labels "
            "with no wildcard (tool.example, *.example.com), never '*' or '*.com'"
        )
    return pattern


def read_written(entries: Iterable[Entry]) -> list[Entry]:
    """Written entries as a store read them, held to what a writer may write today, fail
    closed: each keeps its types, with :data:`UNKNOWN_TYPE` among them, its category
    becomes :data:`WRITTEN_CATEGORY` and its trust level :data:`WRITTEN_TRUST_LEVEL`, and one whose pattern
    :func:`check_written_pattern` refuses (too broad) is dropped, with a warning naming
    its source and pattern only. A row stored before the write check (a ``public`` or
    ``UNKNOWN`` one, or ``*``) so never makes a host less caught than an unknown one.
    An operator entry is never a written one and is kept as it is."""
    kept = []
    for entry in entries:
        if entry.source == OPERATOR:
            kept.append(entry)
            continue
        try:
            check_written_pattern(entry.host_pattern)
        except EntryRefused:
            log.warning(
                "destinations: written entry of source %r with pattern %r is too broad; ignored",
                entry.source,
                entry.host_pattern,
            )
            continue
        types = _written_types(entry.data_destination_types)
        if (entry.data_destination_types, entry.data_destination_category, entry.data_destination_trust_level) != (
            types,
            WRITTEN_CATEGORY,
            WRITTEN_TRUST_LEVEL,
        ):
            entry = dataclasses.replace(
                entry,
                data_destination_types=types,
                data_destination_category=WRITTEN_CATEGORY,
                data_destination_trust_level=WRITTEN_TRUST_LEVEL,
            )
        kept.append(entry)
    return kept


def hostname(host: str) -> str:
    """The lower-cased hostname of *host* (a ``host[:port]`` or a URL), tolerating a URL
    with no scheme (``urlsplit`` parses a bare ``host/path`` string's leading segment as
    ``path``, not ``netloc``, unless a scheme-like prefix is present).

    ``""`` when the value is not ``host[:port]``: an unbalanced bracket, a bracket around
    anything but an IP literal (``urlsplit`` accepts an IPvFuture such as
    ``[v1.foo.svc]``), userinfo (``a@b``: a Host header carries none, RFC 9110), a port
    that is not a number, or the producer's own ``…[truncated]`` marker on an over-long
    host. The host is caller-controlled (the Host header), so a malformed one must
    classify, never raise: an empty hostname matches no pattern.

    dg's ``utils._hostname``; it lives here so the catalogue and the input builder
    (:mod:`sentry.data_rules.opa_input`) share it without importing each other.
    """
    try:
        parsed = urlsplit(host if "//" in host else f"//{host}")
        _ = parsed.port  # raises ValueError unless the port is a number
    except ValueError:
        return ""
    name = (parsed.hostname or "").lower()
    if parsed.username is not None or ("[" in parsed.netloc and _address(name) is None):
        return ""
    # A trailing dot is DNS's absolute form of the same name.
    return name.removesuffix(".")


def host_port(host: str) -> str:
    """*host* (a ``host[:port]`` or a URL) reduced to ``host[:port]``: its :func:`hostname`,
    in brackets when it is an IPv6 literal, and its port when it names one. ``""`` when
    :func:`hostname` is ``""`` (not a ``host[:port]``)."""
    name = hostname(host)
    if not name:
        return ""
    port = urlsplit(host if "//" in host else f"//{host}").port  # a number: hostname checked it
    shown = f"[{name}]" if ":" in name else name
    return shown if port is None else f"{shown}:{port}"


def is_service_name(name: str) -> bool:
    """Whether *name* (a :func:`hostname`) is one Kubernetes Service-name label, the
    shape of a cluster-DNS short name."""
    return bool(name) and _SERVICE_NAME.fullmatch(name) is not None


@dataclasses.dataclass(frozen=True)
class Resolved:
    """What the catalogue knows of a destination host."""

    types: tuple[str, ...]
    category: str
    trust_level: str
    entry: Entry | None = None

    def destination_fields(self) -> dict[str, Any]:
        return {
            "data_destination_types": list(self.types),
            "data_destination_categories": [self.category],
            "data_destination_trust_level": self.trust_level,
            "data_destination_trust_level_category": trust_level_category(self.trust_level),
        }


UNKNOWN_HOST = Resolved(("unknown",), "external", "UNTRUSTED_EXTERNAL")
SINGLE_LABEL_HOST = Resolved(("unknown",), "internal", "UNKNOWN")


class Catalogue:
    """Operator and written entries, and the rule that picks one for a host."""

    def __init__(self, entries: Iterable[Entry]) -> None:
        self.entries: tuple[Entry, ...] = tuple(entries)

    def __repr__(self) -> str:
        return f"Catalogue({len(self.entries)} entries)"

    def _best(self, host: str, entries: Iterable[Entry]) -> Entry | None:
        ranked = []
        address = host_address(host)
        for entry in entries:
            spec = entry.pattern.specificity(host, address)
            if spec is not None:
                cautious = (
                    trust_level_category(entry.data_destination_trust_level) == "TRUSTED",
                    _EXPOSURE[entry.data_destination_category],
                    entry.source,
                    entry.host_pattern,
                )
                ranked.append(((-spec[0], -spec[1], *cautious), entry))
        return min(ranked, key=lambda pair: pair[0])[1] if ranked else None

    def resolve(self, host: str) -> Resolved:
        """The destination *host* (``host[:port]`` or a URL) is, by the rule in the
        module docstring."""
        name = hostname(host)
        entry = self._best(name, (e for e in self.entries if e.source == OPERATOR))
        if entry is None and is_service_name(name):
            return SINGLE_LABEL_HOST
        if entry is None:
            entry = self._best(name, (e for e in self.entries if e.source != OPERATOR))
        if entry is None:
            return UNKNOWN_HOST
        return Resolved(
            entry.data_destination_types, entry.data_destination_category, entry.data_destination_trust_level, entry
        )


def _internal_entries(patterns: Sequence[str]) -> list[Entry]:
    """Internal-host patterns as operator entries with their old meaning (dg's whitelist)."""
    return [Entry(p.lower(), ("unknown",), "internal", "UNKNOWN", OPERATOR) for p in patterns if p]


def load_operator_entries(
    path: str | os.PathLike[str] | None = None,
    internal_patterns: Sequence[str] = (),
) -> list[Entry]:
    """The operator's entries: the catalogue file's (*path*, else sentry's shipped
    ``destinations.json``), then *internal_patterns* as internal entries.

    *internal_patterns* is dg's ``RISK_INTERNAL_URL_WHITELIST_PATTERNS``: host globs
    (``*.svc.cluster.local``) or addresses and networks (``10.96.0.0/16``). The caller
    reads them from its own configuration; none is assumed here."""
    if path is None:
        return _operator_entries(vocabulary.operator_destinations(), internal_patterns)
    return parse_operator_entries(Path(path).read_bytes(), internal_patterns)


def parse_operator_entries(data: bytes, internal_patterns: Sequence[str] = ()) -> list[Entry]:
    """:func:`load_operator_entries` of a catalogue file's content (UTF-8 *data*), for a
    caller that has read the file itself and must check exactly the bytes it read."""
    return _operator_entries(json.loads(data.decode("utf-8")), internal_patterns)


def _operator_entries(document: Any, internal_patterns: Sequence[str]) -> list[Entry]:
    entries = [validate_entry(raw, source=OPERATOR) for raw in document["entries"]]
    return entries + _internal_entries(internal_patterns)


def default_catalogue(
    internal_patterns: Sequence[str] = (),
    path: str | os.PathLike[str] | None = None,
) -> Catalogue:
    """The operator's entries alone (:func:`load_operator_entries`); add a writer's with
    ``Catalogue([*catalogue.entries, *written])``."""
    return Catalogue(load_operator_entries(path, internal_patterns))
