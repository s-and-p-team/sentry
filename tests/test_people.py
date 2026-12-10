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


def test_every_person_is_named_once_sorted_with_their_own_roles():
    assert persons(
        [
            {"username": "bob", "roles": ["tester", "default-roles-platform", "tester"]},
            Person("alice", ("developer",)),
        ]
    ) == (Person("alice", ("developer",)), Person("bob", ("default-roles-platform", "tester")))


def test_a_name_given_twice_is_two_entries_each_with_its_own_roles():
    # Review round 3: merging them by intersecting their roles was less strict for a
    # permissive rule's exception, which any one entry meets.
    assert persons([Person("bob", ("a", "b")), Person("bob", ("a",))]) == (
        Person("bob", ("a",)),
        Person("bob", ("a", "b")),
    )
    assert principal([Person("bob", ("a", "b")), Person("bob", ("a",))]) == Principal("bob", ("a",))


def test_an_exact_duplicate_is_one_entry():
    assert persons([Person("bob", ("b", "a")), {"username": "bob", "roles": ["a", "b", "a"]}]) == (
        Person("bob", ("a", "b")),
    )


def test_entries_are_sorted_by_username_then_roles_whatever_the_order_given():
    given = [Person("bob", ("z",)), Person("alice", ("b",)), Person("bob", ("a",)), Person("alice", ("a", "c"))]
    expected = (Person("alice", ("a", "c")), Person("alice", ("b",)), Person("bob", ("a",)), Person("bob", ("z",)))
    assert persons(given) == persons(list(reversed(given))) == expected


def test_a_person_with_no_name_still_counts_beside_one_with_a_name():
    assert persons([Person("bob", ("tester",)), Person("", ())]) == (Person("", ()), Person("bob", ("tester",)))
    assert principal([Person("bob", ("tester",)), Person("", ())]) == Principal("bob", ())


def test_nobody_is_no_person():
    assert persons([]) == () and persons(None) == ()


def test_a_person_with_no_name_alone_is_a_person_with_their_roles():
    # Review round 6, finding 4: people none of whom had a username were nobody, so a
    # nameless contractor's roles were dropped and "block when contractor" never fired.
    assert persons([{"username": "", "roles": ["contractor"]}]) == (Person("", ("contractor",)),)
    assert persons([{"roles": ["contractor"]}, Person("", ())]) == (Person("", ()), Person("", ("contractor",)))
    assert persons([{"username": None}]) == (Person("", ()),)
    assert principal([{"username": "", "roles": ["contractor", "a"]}]) == Principal("", ("a", "contractor"))
    assert principal([Person("", ("x", "y")), Person("", ("y",))]) == Principal("", ("y",))


def test_persons_of_persons_is_the_same_tuple_not_a_second_pass():
    everyone = persons([{"username": "bob", "roles": ["tester"]}, {"username": "alice", "roles": []}])
    assert persons(everyone) is everyone
    assert persons(persons([])) == ()
    # A plain tuple of Person is still normalised: only persons()'s own result is taken as is.
    plain = (Person("bob", ("tester",)), Person("bob", ("tester",)))
    assert persons(plain) == (Person("bob", ("tester",)),)


def test_one_people_alias():
    from sentry import decide, people
    from sentry.data_rules import opa_input

    assert decide.People is people.People and opa_input.People is people.People


def test_a_decision_reads_its_people_once(monkeypatch):
    from sentry.decide import decide_classified
    from tests.decide import _probes
    from tests.decide._fake_opa import FakeOpa
    from tests.decide.test_audit import _sender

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
        catalogue=_probes.CATALOGUE,
        opa=FakeOpa().client,
        audit=_sender(),
    )
    assert seen == given  # each person read once, for the flow and the audit span both


def _verdict():
    from sentry.classification import NullDetector, classify

    return classify("h", {"body": "nothing"}, NullDetector())


def test_roles_given_as_one_string_are_refused_not_read_letter_by_letter():
    import pytest

    with pytest.raises(TypeError, match="roles of person 'bob' are a list or a tuple of strings, not str"):
        Person.of({"username": "bob", "roles": "admin"})
    with pytest.raises(TypeError, match="roles of person 'bob'"):
        persons([Person("bob", "admin")])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="roles of person 'bob'"):
        Person.of({"username": "bob", "roles": {"admin"}})


def test_a_role_that_is_not_a_string_is_refused():
    import pytest

    with pytest.raises(TypeError, match="a role of person 'bob' is a string, not int"):
        Person.of({"username": "bob", "roles": ["admin", 7]})


def test_a_person_that_is_neither_a_person_nor_a_mapping_is_refused():
    import pytest

    with pytest.raises(TypeError, match="a person is a Person or a"):
        Person.of("bob")  # type: ignore[arg-type]


def test_roles_as_a_list_or_absent_are_read():
    assert Person.of({"username": "bob", "roles": ["b", "a"]}) == Person("bob", ("b", "a"))
    assert Person.of({"username": "bob"}) == Person("bob", ())
    assert Person.of({"username": "bob", "roles": None}) == Person("bob", ())
    given = Person("bob", ("a",))
    assert Person.of(given) is given


# --- review round 11, finding 5: a falsy username is a name, a non-scalar one is refused ----


def test_a_falsy_but_present_username_is_that_name_not_the_nameless_person():
    # `str(v or "")` made 0 and False the nameless person "".
    assert Person.of({"username": 0, "roles": ["contractor"]}) == Person("0", ("contractor",))
    assert Person.of({"username": False}) == Person("False", ())
    assert Person.of({"username": 0.0}) == Person("0.0", ())
    assert Person.of({"username": ""}) == Person("", ())
    assert Person.of({"username": None}) == Person("", ())
    assert Person.of({"roles": ["a"]}) == Person("", ("a",))
    assert principal([{"username": 0, "roles": ["a"]}]) == Principal("0", ("a",))


def test_a_username_that_is_not_a_scalar_is_refused():
    import pytest

    for bad in ({"name": "bob"}, ["bob"], ("bob",), {"bob"}, b"bob"):
        with pytest.raises(TypeError, match="the username of a person is a string"):
            Person.of({"username": bad, "roles": ["tester"]})
        with pytest.raises(TypeError, match="the username of a person is a string"):
            persons([Person(bad, ("tester",))])  # type: ignore[arg-type]


def test_decide_answers_a_non_scalar_username_undecided():
    from sentry.decide import UNDECIDED
    from tests.decide._fake_opa import FakeOpa
    from tests.decide.test_decide import _decide

    fake = FakeOpa()
    decision = _decide(fake, people=[{"username": {"name": "bob"}, "roles": ["tester"]}])
    assert decision.outcome == UNDECIDED and decision.reason == "the people could not be read (TypeError)"
    assert fake.inputs == []
