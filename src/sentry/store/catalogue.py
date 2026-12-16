"""The live destination catalogue: the operator's entries and every writer's, as stored.

:func:`live_catalogue` reads both now. :class:`CachedCatalogue` reads and checks the
operator's entries once, on its first :meth:`~CachedCatalogue.get` (or, with
``reread_operator``, again at a refresh after the file changed), and re-reads the
store's written entries at most every *ttl* seconds, as dg's ``destinations.current()``
does (dg's ``RISK_DESTINATIONS_TTL_SECONDS``, 5 by default): a writer's change reaches
another process within that time. The cache is the caller's, never the store's: a caller
that writes through its own store can :meth:`CachedCatalogue.clear` it.

A read that fails is remembered for *failure_ttl* seconds (1 by default): every caller
that waited for it, and every caller in that time, is given its error at once rather
than repeat a read that may take as long to fail, so :func:`sentry.decide.decide`
answers undecided fast while the store is down. Each caller is raised a fresh
:class:`CatalogueUnavailable` from the remembered cause, whose traceback is cleared: one
exception raised again would grow its traceback on every call and keep every caller's
frames alive, with the data in them.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Sequence

from sentry.data_rules.destinations import Catalogue, Entry, load_operator_entries
from sentry.store.interfaces import DestinationStore

__all__ = [
    "DEFAULT_FAILURE_TTL_SECONDS",
    "DEFAULT_TTL_SECONDS",
    "CachedCatalogue",
    "CatalogueUnavailable",
    "live_catalogue",
]

#: dg's default ``RISK_DESTINATIONS_TTL_SECONDS``.
DEFAULT_TTL_SECONDS = 5.0
#: How long a failed read is given to every caller before the store is read again.
DEFAULT_FAILURE_TTL_SECONDS = 1.0


class CatalogueUnavailable(Exception):
    """The store could not be read, now or within the failure TTL; ``__cause__`` is why."""


def _unavailable(cause: BaseException) -> CatalogueUnavailable:
    return CatalogueUnavailable(f"the destination catalogue could not be read ({type(cause).__name__})")


def _without_frames(exc: BaseException) -> BaseException:
    """*exc*, its traceback and those of its chain cleared, so that, remembered, it keeps
    no frame (nor any caller's frame that one links to) alive."""
    seen: set[int] = set()
    pending: list[BaseException | None] = [exc]
    while pending:
        link = pending.pop()
        if link is None or id(link) in seen:
            continue
        seen.add(id(link))
        link.__traceback__ = None
        pending += [link.__cause__, link.__context__]
    return exc


def live_catalogue(
    store: DestinationStore,
    *,
    path: str | os.PathLike[str] | None = None,
    internal_patterns: Sequence[str] = (),
) -> Catalogue:
    """The operator's entries (*path*, else sentry's shipped ``destinations.json``, and
    *internal_patterns*; :func:`~sentry.data_rules.destinations.load_operator_entries`)
    and *store*'s written ones."""
    return Catalogue([*load_operator_entries(path, internal_patterns), *store.written_entries()])


class CachedCatalogue:
    """:func:`live_catalogue`, its written entries re-read at most every *ttl* seconds.

    The operator's entries (*path*, *internal_patterns*) are read and checked once, on
    the first :meth:`get` that succeeds; a change to the operator's file takes a new
    ``CachedCatalogue``, unless *reread_operator*: then each refresh (every *ttl* seconds)
    reads the file at *path* again when it changed (its size, modification or change time,
    or inode; a ConfigMap update swaps the file, and an in-place edit that keeps the size
    and restores the modification time still moves the change time), as dg's catalogue
    did before sentry held it, so an operator's edit reaches every process within the TTL.
    A file that can no longer be read or checked fails the refresh, as a store that cannot
    be read does. With no *path* (sentry's shipped ``destinations.json``, part of the
    installed package, not an operator's file) the entries are read once whatever
    *reread_operator*: a live edit takes an explicit *path*.

    A refresh is single-flight: when the catalogue held has expired, one caller reads the
    store and the others wait for its result. When that read fails, it and every caller
    for the next *failure_ttl* seconds are raised :class:`CatalogueUnavailable` at once, a
    fresh one each, from the read's error (with no traceback), with no read of their own;
    then the store is read again. The caller whose read failed gets the read's traceback
    on its own exception."""

    def __init__(
        self,
        store: DestinationStore,
        *,
        ttl: float = DEFAULT_TTL_SECONDS,
        failure_ttl: float = DEFAULT_FAILURE_TTL_SECONDS,
        path: str | os.PathLike[str] | None = None,
        internal_patterns: Sequence[str] = (),
        clock: Callable[[], float] = time.monotonic,
        reread_operator: bool = False,
    ) -> None:
        self._store = store
        self._ttl = ttl
        self._failure_ttl = failure_ttl
        self._path = path
        self._internal_patterns = tuple(internal_patterns)
        self._clock = clock
        self._lock = threading.Lock()  # guards _value, _failure and _generation; never held across a read
        self._refresh = threading.Lock()  # one refresh at a time
        self._reread_operator = reread_operator and path is not None
        self._operator: tuple[Entry, ...] | None = None
        # The operator's file as last read (_file_signature), when *reread_operator*.
        self._operator_signature: tuple[int, ...] | None = None
        self._value: tuple[float, Catalogue] | None = None
        # The last read's failure, and when: given to every caller until failure_ttl passes.
        self._failure: tuple[float, BaseException] | None = None
        # Bumped by clear(): a read that started before it is not kept.
        self._generation = 0

    def clear(self) -> None:
        """Forget the catalogue held: the next :meth:`get` reads the store. A read already
        under way when it is called is not kept: it may have started before the write the
        caller clears for. The operator's entries are kept."""
        with self._lock:
            self._value = None
            self._failure = None
            self._generation += 1

    def _file_signature(self) -> tuple[int, ...] | None:
        """The operator's file's identity, size, and modification and change times (the
        change time moves on every write, even one that restores the modification time), taken before it is
        read (a change after is seen on the next refresh); ``None`` when it cannot be
        stat'ed, so the file is read again and its read gives the error."""
        try:
            st = os.stat(self._path)  # type: ignore[arg-type]
        except OSError:
            return None
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def _held(self) -> Catalogue | None:
        if self._value is not None and self._clock() - self._value[0] < self._ttl:
            return self._value[1]
        return None

    def _failed(self) -> BaseException | None:
        if self._failure is not None and self._clock() - self._failure[0] < self._failure_ttl:
            return self._failure[1]
        return None

    def _cached(self) -> Catalogue | None:
        """The catalogue held, or the recent failure raised; ``None`` when neither."""
        if (held := self._held()) is not None:
            return held
        if (failure := self._failed()) is not None:
            raise _unavailable(failure) from failure
        return None

    def get(self) -> Catalogue:
        with self._lock:
            if (held := self._cached()) is not None:
                return held
        with self._refresh:
            with self._lock:
                # Another caller may have refreshed, or failed to, while this one waited.
                if (held := self._cached()) is not None:
                    return held
                generation = self._generation
            try:
                signature = self._file_signature() if self._reread_operator else None
                changed = self._reread_operator and (signature is None or signature != self._operator_signature)
                if self._operator is None or changed:
                    self._operator = tuple(load_operator_entries(self._path, self._internal_patterns))
                    self._operator_signature = signature
                catalogue = Catalogue([*self._operator, *self._store.written_entries()])
            except Exception as exc:
                traceback = exc.__traceback__
                cause = _without_frames(exc)
                with self._lock:
                    if self._generation == generation:
                        self._failure = (self._clock(), cause)
                try:
                    raise _unavailable(cause).with_traceback(traceback) from cause
                finally:
                    del traceback, cause
            with self._lock:
                if self._generation == generation:
                    self._value = (self._clock(), catalogue)
                    self._failure = None
            return catalogue
