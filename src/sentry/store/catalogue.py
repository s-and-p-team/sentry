"""The live destination catalogue: the operator's entries and every writer's, as stored.

:func:`live_catalogue` reads both now. :class:`CachedCatalogue` reads and checks the
operator's entries once, on its first :meth:`~CachedCatalogue.get`, and re-reads the
store's written entries at most every *ttl* seconds, as dg's ``destinations.current()``
does (dg's ``RISK_DESTINATIONS_TTL_SECONDS``, 5 by default): a writer's change reaches
another process within that time. The cache is the caller's, never the store's: a caller
that writes through its own store can :meth:`CachedCatalogue.clear` it.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Sequence

from sentry.data_rules.destinations import Catalogue, Entry, load_operator_entries
from sentry.store.interfaces import DestinationStore

__all__ = ["DEFAULT_TTL_SECONDS", "CachedCatalogue", "live_catalogue"]

#: dg's default ``RISK_DESTINATIONS_TTL_SECONDS``.
DEFAULT_TTL_SECONDS = 5.0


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
    ``CachedCatalogue``. A refresh is single-flight: when the catalogue held has expired,
    one caller reads the store and the others wait for its result."""

    def __init__(
        self,
        store: DestinationStore,
        *,
        ttl: float = DEFAULT_TTL_SECONDS,
        path: str | os.PathLike[str] | None = None,
        internal_patterns: Sequence[str] = (),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._ttl = ttl
        self._path = path
        self._internal_patterns = tuple(internal_patterns)
        self._clock = clock
        self._lock = threading.Lock()  # guards _value and _generation; never held across a read
        self._refresh = threading.Lock()  # one refresh at a time
        self._operator: tuple[Entry, ...] | None = None
        self._value: tuple[float, Catalogue] | None = None
        # Bumped by clear(): a read that started before it is not kept.
        self._generation = 0

    def clear(self) -> None:
        """Forget the catalogue held: the next :meth:`get` reads the store. A read already
        under way when it is called is not kept: it may have started before the write the
        caller clears for. The operator's entries are kept."""
        with self._lock:
            self._value = None
            self._generation += 1

    def _held(self) -> Catalogue | None:
        if self._value is not None and self._clock() - self._value[0] < self._ttl:
            return self._value[1]
        return None

    def get(self) -> Catalogue:
        with self._lock:
            if (held := self._held()) is not None:
                return held
        with self._refresh:
            with self._lock:
                # Another caller may have refreshed while this one waited.
                if (held := self._held()) is not None:
                    return held
                generation = self._generation
            if self._operator is None:
                self._operator = tuple(load_operator_entries(self._path, self._internal_patterns))
            catalogue = Catalogue([*self._operator, *self._store.written_entries()])
            with self._lock:
                if self._generation == generation:
                    self._value = (self._clock(), catalogue)
            return catalogue
