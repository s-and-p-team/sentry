"""The people a call is made for: each of them, and the one principal they make together (``sentry.people``)."""

from __future__ import annotations

from sentry.people import Person, Principal, persons, principal


def test_one_person():
    assert principal([{"username": "bob", "roles": ["tester", "default-roles-platform"]}]) == Principal(
        "bob", ("default-roles-platform", "tester")
    )


def test_several_people_hold_only_the_roles_each_holds():
    assert principal(
        [
            {"username": "bob", "roles": ["tester", "default-roles-platform"]},
            Person("alice", ("developer", "default-roles-platform")),
        ]
    ) == Principal("alice,bob", ("default-roles-platform",))


def test_several_people_with_no_role_in_common_hold_none():
    assert principal([Person("bob", ("tester",)), Person("alice", ("developer",))]) == Principal("alice,bob", ())


def test_each_name_once():
    assert principal([Person("bob", ("a",)), Person("bob", ("a", "b"))]) == Principal("bob", ("a",))


def test_nobody_is_no_principal():
    assert principal([]) is None
    assert principal(None) is None
    assert principal([{"username": "", "roles": ["tester"]}]) is None


def test_every_person_is_named_once_sorted_with_their_own_roles():
    assert persons(
        [
            {"username": "bob", "roles": ["tester", "default-roles-platform", "tester"]},
            Person("alice", ("developer",)),
        ]
    ) == (Person("alice", ("developer",)), Person("bob", ("default-roles-platform", "tester")))


def test_a_name_given_twice_is_one_person_holding_the_roles_both_hold():
    assert persons([Person("bob", ("a",)), Person("bob", ("a", "b"))]) == (Person("bob", ("a",)),)


def test_a_person_with_no_name_still_counts_beside_one_with_a_name():
    assert persons([Person("bob", ("tester",)), Person("", ())]) == (Person("", ()), Person("bob", ("tester",)))
    assert principal([Person("bob", ("tester",)), Person("", ())]) == Principal("bob", ())


def test_nobody_is_no_person():
    assert persons([]) == () and persons(None) == ()
    assert persons([{"username": "", "roles": ["tester"]}]) == ()
