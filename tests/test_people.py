"""The people a call is made for, combined into one principal (``sentry.people``)."""

from __future__ import annotations

from sentry.people import Person, Principal, principal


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
