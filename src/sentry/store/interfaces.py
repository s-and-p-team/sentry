"""The two stores' interfaces, and the checks every implementation shares.

A **rule store** keeps the written rules: the organisation's write and each agent's,
one per scope. Replacing a scope's write is all or none: the write is checked
(:func:`sentry.data_rules.written.check_write`), the whole policy is composed with it
and compiled (:func:`sentry.data_rules.written.compose_policy`), and only then stored.
Any error refuses it whole (:class:`~sentry.data_rules.written.WriteRefused`) and
nothing changes; a write the check refuses is refused with the compile stage's reasons too,
for the rules that pass the check (:func:`sentry.data_rules.written.write_refusals`, which
both stores' ``refusals`` return without writing). A *before_commit* callback runs with the compiled policy before the
write is kept, inside the store's transaction: if it raises (OPA did not take the
policy), the write is not kept either; unless it raised a clear refusal
(:func:`clear_refusal`: OPA answered 4xx, it serves what it had), it may have reached OPA
all the same (a timeout, a transport error), so *before_commit* is called once more with
the policy composed from what is stored, under the store's write lock, best effort, and
its error is raised. If keeping the write fails after *before_commit* returned
(Postgres's COMMIT), the same put-back is made and the failure raised. *publish_composed*
publishes what is stored under that same lock (:func:`sentry.store.publish_stored`). That is how
:mod:`sentry.store.publish` makes "store, then publish" one step, as dg's
``written.write`` does.

A **destination store** keeps the destination catalogue's written entries, one per
(source, host pattern). A source replaces its entries all or none, each checked by
:func:`sentry.data_rules.destinations.validate_entry`, no pattern twice, and never as
the operator (the operator's entries are its file).
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from sentry.data_rules.destinations import OPERATOR, Entry, EntryRefused, check_source, validate_entry
from sentry.data_rules.written import ComposedPolicy, Write

__all__ = [
    "BeforeCommit",
    "DestinationStore",
    "MayReplace",
    "RuleStore",
    "check_entries",
    "check_writer",
    "clear_refusal",
    "put_back",
]

#: Called with the policy a write composes to, before the write is kept; raising keeps
#: nothing. Called a second time, with the policy stored then, when keeping the write
#: fails after it returned, or when it raised anything but a clear refusal
#: (:func:`clear_refusal`).
BeforeCommit = Callable[[ComposedPolicy], None]


def clear_refusal(exc: BaseException) -> bool:
    """Whether *exc*, raised by a *before_commit*, says the policy was not published at all
    (its ``refused`` attribute is ``True``: :class:`sentry.store.PublishFailed` for a 4xx),
    so nothing needs putting back. Any other failure may have reached OPA."""
    return getattr(exc, "refused", False) is True


def put_back(log: logging.Logger, what: str, exc: BaseException, publish: Callable[[], None]) -> None:
    """The stores' put-back, logged on the store's *log*: *what* failed with *exc* (its type
    only) after the policy may have reached OPA, so *publish* (what is stored, composed and
    passed to *before_commit*, under the store's write lock) is called. Best effort: its
    failure is logged, by type only, never raised over *exc*."""
    log.warning(
        "written rules: %s (%s) after the policy may have reached OPA; publishing the stored policy again",
        what,
        type(exc).__name__,
    )
    try:
        publish()
    except Exception as again:
        log.error(
            "written rules: publishing the stored policy again failed (%s); "
            "OPA may serve a policy that is not stored until it is published again",
            type(again).__name__,
        )


#: Called with the stored writer of the scope a write replaces (``None``: none stored);
#: raises to refuse the write (:meth:`RuleStore.replace`).
MayReplace = Callable[[str | None], None]


@runtime_checkable
class RuleStore(Protocol):
    """The organisation's write and every agent's (module docstring)."""

    def composed(self) -> ComposedPolicy:
        """What is stored, composed and compiled: the shipped catalogue's rules for the
        organisation while none is written, and every agent's."""
        ...

    def stored(self, scope_kind: str, agent_name: str = "") -> Write | None:
        """One scope's stored write, or ``None``. A scope
        :func:`~sentry.data_rules.written.check_scope` refuses raises its
        :class:`~sentry.data_rules.written.WriteRefused`."""
        ...

    def replace(
        self,
        body: Any,
        *,
        scope_kind: str,
        agent_name: str = "",
        before_commit: BeforeCommit | None = None,
        may_replace: MayReplace | None = None,
    ) -> ComposedPolicy:
        """Check *body* as the write of its scope, compose and compile the whole policy
        with it, run *before_commit*, and keep it. Returns the policy it composed to
        (its ``stored(scope_kind, agent_name)`` is the new write). Raises
        :class:`~sentry.data_rules.written.WriteRefused`, or whatever *before_commit*
        raised, and then nothing has changed.

        *may_replace*, when given, is called under the store's write lock, before anything
        is composed, with the writer of the scope's stored write as stored (``None`` when
        none is): whatever it raises refuses the write, and nothing has changed. A caller
        that lets only a scope's first writer replace it checks that here, serialised with
        every other writer, on the store's own connection (dg's write ownership)."""
        ...

    def publish_composed(self, publish: BeforeCommit) -> ComposedPolicy:
        """Compose what is stored and call *publish* with it, under the store's write lock (the
        one :meth:`replace` holds), so a write kept in between is never overwritten in OPA by
        the policy stored before it. Returns the policy published; raises what *publish*
        raised. The caller must not hold the store's lock itself (on Postgres,
        :data:`~sentry.store.postgres.LOCK_KEY` on another connection): the store takes it on
        a connection of its own, and would wait forever."""
        ...


@runtime_checkable
class DestinationStore(Protocol):
    """The destination catalogue's written entries (module docstring)."""

    def written_entries(self) -> list[Entry]:
        """Every written entry, by source, then host pattern."""
        ...

    def replace_written(self, source: str, raw_entries: Any) -> list[Entry]:
        """Replace every entry of *source* with *raw_entries*, all or none; the entries
        kept, or :class:`~sentry.data_rules.destinations.EntryRefused`."""
        ...

    def remove_written(self, source: str) -> int:
        """Remove every entry of *source*; how many there were."""
        ...


def check_writer(source: str) -> str:
    """*source* if a writer may use it: a source's name, not the operator."""
    check_source(source)
    if source == OPERATOR:
        raise EntryRefused("the operator's entries are the catalogue file, not written through a store")
    return source


def check_entries(source: str, raw_entries: Any) -> list[Entry]:
    """*raw_entries* as *source*'s entries, or :class:`EntryRefused` with every reason
    (dg's ``replace_written`` checks)."""
    check_writer(source)
    if not isinstance(raw_entries, list):
        raise EntryRefused("entries is a list")
    entries, errors = [], []
    for i, raw in enumerate(raw_entries):
        try:
            entries.append(validate_entry(raw, source=source))
        except EntryRefused as exc:
            errors.append(f"entries[{i}]: {exc}")
    patterns = Counter(e.host_pattern for e in entries)
    dupes = sorted(p for p, n in patterns.items() if n > 1)
    if dupes:
        errors.append(f"host_pattern(s) given twice: {', '.join(dupes)}")
    if errors:
        raise EntryRefused("; ".join(errors))
    return entries
