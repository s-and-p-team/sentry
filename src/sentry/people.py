"""The people a call is made for, and the one principal they make together.

A tool call may be made for several people at once (DAM's gate names each person behind
it). dg's rules see one ``accessing_user``, so the people are combined here, the same
way for every integration (the DAM data check's ``principal()``, moved):

- the **username** is every person's, distinct, sorted and joined with ``,``
  (``alice,bob``);
- the **roles** are the realm roles **every** person holds (the intersection): a rule's
  exception for a role (``unless.accessing_user_roles``) is met only when each person
  holds it, never because one of them does;
- **nobody** (no people) is no principal: no username and no roles, so the flow states
  no ``accessing_user``.

Standard library only.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Mapping
from typing import Any

__all__ = ["Person", "Principal", "principal"]


@dataclasses.dataclass(frozen=True)
class Person:
    """One person a call is made for: a username and the realm roles they hold."""

    username: str
    roles: tuple[str, ...] = ()

    @classmethod
    def of(cls, person: Person | Mapping[str, Any]) -> Person:
        """*person* as a :class:`Person`; a mapping gives ``username`` and ``roles``
        (DAM's question names each person ``{"username", "roles"}``)."""
        if isinstance(person, Person):
            return person
        return cls(str(person.get("username") or ""), tuple(str(r) for r in person.get("roles") or ()))


@dataclasses.dataclass(frozen=True)
class Principal:
    """The people combined: ``sub`` the usernames joined, ``roles`` the ones all hold, sorted."""

    sub: str
    roles: tuple[str, ...]


def principal(people: Iterable[Person | Mapping[str, Any]] | None) -> Principal | None:
    """The principal *people* make together (the module docstring), or ``None`` for nobody.

    A person with no username adds no name; people none of whom has a username are
    nobody, as a span whose ``lineage.principal.sub`` is blank is to dg."""
    persons = [Person.of(p) for p in people or ()]
    sub = ",".join(sorted({p.username for p in persons if p.username}))
    if not sub:
        return None
    roles = set(persons[0].roles)
    for person in persons[1:]:
        roles &= set(person.roles)
    return Principal(sub, tuple(sorted(roles)))
