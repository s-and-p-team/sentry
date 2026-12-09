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


def test_persons_of_persons_is_the_same_tuple_not_a_second_pass():
    everyone = persons([{"username": "bob", "roles": ["tester"]}, {"username": "alice", "roles": []}])
    assert persons(everyone) is everyone
    assert persons(persons([])) == ()
    # A plain tuple of Person is still normalised: only persons()'s own result is taken as is.
    plain = (Person("bob", ("tester",)), Person("bob", ("admin",)))
    assert persons(plain) == (Person("bob", ()),)


def test_one_people_alias():
    from sentry import decide, people
    from sentry.data_rules import opa_input

    assert decide.People is people.People and opa_input.People is people.People


def test_a_decision_reads_its_people_once(monkeypatch):
    from sentry.decide import decide_classified
    from tests.decide import _probes
    from tests.decide._fake_opa import FakeOpa
    from tests.decide.test_audit import _sender
    from tests.decide.test_decide import POLICY

    seen = []
    real = Person.of.__func__

    def counted(cls, person):
        seen.append(person)
        return real(cls, person)

    monkeypatch.setattr(Person, "of", classmethod(counted))
    given = [{"username": "bob", "roles": ["tester"]}, {"username": "alice", "roles": ["tester"]}]
    decide_classified(
        _verdict(),
        host="api.github.com",
        agent="qa-signoff",
        people=given,
        policy=POLICY,
        catalogue=_probes.CATALOGUE,
        opa=FakeOpa().client,
        audit=_sender(),
    )
    assert seen == given  # each person read once, for the flow and the audit span both


def _verdict():
    from sentry.classification import NullDetector, classify

    return classify("h", {"body": "nothing"}, NullDetector())
