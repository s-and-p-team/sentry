"""The people a call is made for: each of them for the flow, and one principal for the span.

A tool call may be made for several people at once (DAM's gate names each person behind
it). The same people are named the same way in every integration:

- **every person** goes into the flow (:func:`persons`): the flow's ``accessing_users``
  when there are several, its ``accessing_user`` when there is one. Each condition on the
  people is read whichever way is stricter for what the rule asks for, so each fails
  closed. For a restrictive rule (block, mask, ..., or an unknown outcome), the rule's own
  ``accessing_user`` condition holds when **any** person matches it, and its exception for
  a role (``unless.accessing_user_roles``) is met when **every** person holds at least one
  of the listed roles (dg's contract, as DAM's access-control grants treat several people).
  For a permissive rule (allow, log_only, ...) it is the other way round: the condition
  holds when **every** person matches, the exception is met when **any** person holds a
  listed role;
- **one principal** (:func:`principal`) names them together where one name is all there is
  room for: the audit span's ``lineage.principal`` and a several-person flow's
  ``accessing_user``. Its **username** is every person's, distinct, sorted and joined with
  ``,`` (``alice,bob``; a username given twice is in it once); its **roles** are the realm
  roles **every** person holds (the intersection), the only roles that can be said of all
  of them at once. A person with no username is a person all the same (``""``, left out
  of the joined username, never out of the roles), so a nameless contractor still fires
  "block when contractor", and the span still carries their roles;
- **nobody** (no entries at all) is no person and no principal: the flow states no
  ``accessing_user``. No ``accessing_user`` condition holds, and no exception for
  a role of a restrictive rule is met (the rule applies), while that of a permissive rule
  is (the permission does not apply).

Standard library only.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Mapping
from typing import Any

__all__ = ["People", "Person", "Persons", "Principal", "persons", "principal"]


@dataclasses.dataclass(frozen=True)
class Person:
    """One person a call is made for: a username and the realm roles they hold."""

    username: str
    roles: tuple[str, ...] = ()

    @classmethod
    def of(cls, person: Person | Mapping[str, Any]) -> Person:
        """*person* as a :class:`Person`; a mapping gives ``username`` and ``roles``
        (DAM's question names each person ``{"username", "roles"}``).

        ``roles`` must be a list or a tuple of strings (or absent): a string such as
        ``"admin"`` is refused with a :class:`TypeError`, never read as the roles ``a``,
        ``d``, ``m``, ``i``, ``n``. So is a person that is neither a :class:`Person` nor a
        mapping.

        ``username`` is a string, or a scalar read as its string (``0`` is ``"0"``, never
        the nameless person); absent or ``None`` is the nameless person ``""``. One that is
        not a scalar (a mapping, a list, bytes) is malformed, refused with a
        :class:`TypeError`. :func:`sentry.decide.decide` answers such people undecided."""
        if isinstance(person, Person):
            username = _username(person.username)
            roles = _roles(person.roles, username)
            return person if roles is person.roles and username is person.username else cls(username, roles)
        if not isinstance(person, Mapping):
            raise TypeError(f"a person is a Person or a {{'username', 'roles'}} mapping, not {type(person).__name__}")
        username = _username(person.get("username"))
        return cls(username, _roles(person.get("roles"), username))


def _username(value: Any) -> str:
    """A person's username: a string as it is, ``None`` as ``""`` (the nameless person),
    another scalar (a number, a bool) as its string, so a falsy one (``0``, ``False``) is
    still that name. Anything else is refused: it is no name."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return str(value)
    raise TypeError(f"the username of a person is a string or a scalar, not {type(value).__name__}")


def _roles(roles: Any, username: Any) -> tuple[str, ...]:
    """A person's *roles*, checked: a list or a tuple of strings; ``None`` for none."""
    if roles is None:
        return ()
    if not isinstance(roles, (list, tuple)):
        raise TypeError(
            f"the roles of person {username!r} are a list or a tuple of strings, not {type(roles).__name__}"
        )
    for role in roles:
        if not isinstance(role, str):
            raise TypeError(f"a role of person {username!r} is a string, not {type(role).__name__}")
    return roles if isinstance(roles, tuple) else tuple(roles)


@dataclasses.dataclass(frozen=True)
class Principal:
    """The people combined: ``sub`` the usernames joined, ``roles`` the ones all hold, sorted."""

    sub: str
    roles: tuple[str, ...]


#: The people a call is made for, as a caller gives them: each a :class:`Person` or a
#: ``{"username", "roles"}`` mapping. The one alias every module uses.
People = Iterable[Person | Mapping[str, Any]]


class Persons(tuple[Person, ...]):
    """What :func:`persons` returns: the people already read, so a second :func:`persons`
    (or :func:`principal`) of it takes it as it is, with no second pass."""

    __slots__ = ()


def persons(people: People | None) -> Persons:
    """Every person of *people*, their roles distinct and sorted, sorted by username then
    roles: what the flow names. Empty for nobody. *people* that are already this
    function's result are returned as they are: a decision reads its people once and
    passes the result down.

    Entries are never merged by username: a username given twice with different roles is
    two persons, so each reading of an exception (every person for a restrictive rule,
    any one for a permissive rule) applies to each entry and stays the stricter one.
    (Merging them into one person holding the roles both hold met "allow unless
    contractor" less often: an employee entry and a contractor entry made a person who
    was neither.) An exact duplicate (the same username and roles) is one person, which
    changes neither reading. A person with no username is kept (as ``""``), alone or
    beside others: the roles they hold still fire a rule's condition on roles, and the
    roles they lack still count against an exception. Nobody is no entries at all.

    People of the wrong shape are refused with a :class:`TypeError`: a single
    :class:`Person` or mapping, a string, anything that is not an iterable of persons
    (each checked by :meth:`Person.of`). :func:`sentry.decide.decide` answers them
    undecided."""
    if isinstance(people, Persons):
        return people
    if people is None:
        people = ()
    if isinstance(people, (str, bytes, Mapping, Person)) or not isinstance(people, Iterable):
        raise TypeError(
            f"people are a list of persons (each a Person or a {{'username', 'roles'}} mapping), "
            f"not a single {type(people).__name__}"
        )
    given = [Person.of(p) for p in people]
    distinct = {Person(p.username, tuple(sorted(set(p.roles)))) for p in given}
    return Persons(sorted(distinct, key=lambda p: (p.username, p.roles)))


def principal(people: People | None) -> Principal | None:
    """The principal *people* make together (the module docstring), or ``None`` for nobody."""
    everyone = persons(people)
    if not everyone:
        return None
    sub = ",".join(sorted({p.username for p in everyone if p.username}))
    roles = set(everyone[0].roles)
    for person in everyone[1:]:
        roles &= set(person.roles)
    return Principal(sub, tuple(sorted(roles)))
