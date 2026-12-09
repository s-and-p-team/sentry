"""``sentry.models``: the core access-control models.

Copied from aiac's tests and adjusted to the core models only:
``test/unit/policy/model/test_models.py`` (without the ``ServicePolicyModel`` and
``PolicyModel`` tests, which stay with those models in aiac),
``test/unit/idp/configuration/test_models.py`` (the ``Role`` and ``Scope`` classes and the
Keycloak payloads for them) and ``TestAiacManagedMarker`` from
``test/unit/idp/configuration/test_configuration.py``.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentry.models import AIAC_MANAGED_ATTRIBUTE, PolicyRule, Role, RoleKind, RuleEffect, Scope


def _role(id: str = "role-1", name: str = "admin") -> Role:
    return Role(id=id, name=name, composite=False)


def _scope(id: str = "scope-1", name: str = "read") -> Scope:
    return Scope(id=id, name=name)


# --- RoleKind enum + Role.kind / Role.actorIds ---


def test_role_kind_values_are_capitalized_strings():
    assert RoleKind.USER == "User"
    assert RoleKind.AGENT == "Agent"


def test_role_kind_defaults_to_user_with_no_actors():
    role = _role()
    assert role.kind == RoleKind.USER
    assert role.actorIds == []


def test_role_accepts_kind_and_actor_ids():
    role = Role(
        id="r1",
        name="weather-reader",
        composite=False,
        kind=RoleKind.AGENT,
        actorIds=["weather-agent"],
    )
    assert role.kind == RoleKind.AGENT
    assert role.actorIds == ["weather-agent"]


def test_role_kind_and_actor_ids_round_trip():
    role = Role(
        id="r1",
        name="reader",
        composite=False,
        kind=RoleKind.USER,
        actorIds=["alice", "bob"],
    )
    restored = Role.model_validate(role.model_dump(mode="json"))
    assert restored.kind == RoleKind.USER
    assert restored.actorIds == ["alice", "bob"]


def test_role_rejects_malformed_kind():
    with pytest.raises(ValidationError):
        Role(id="r1", name="reader", composite=False, kind="Bogus")


def test_role_rejects_non_list_actor_ids():
    with pytest.raises(ValidationError):
        Role(
            id="r1",
            name="reader",
            composite=False,
            kind=RoleKind.USER,
            actorIds="alice",
        )


# --- RuleEffect enum (ALLOW/DENY) ---


def test_rule_effect_values_are_capitalized_strings():
    assert RuleEffect.ALLOW == "Allow"
    assert RuleEffect.DENY == "Deny"


def test_rule_effect_serializes_as_string():
    rule = PolicyRule(role=_role(), scope=_scope(), effect=RuleEffect.DENY)
    assert rule.model_dump(mode="json")["effect"] == "Deny"


# --- Scope.serviceId (routing key) ---


def test_scope_service_id_defaults_to_empty():
    assert _scope().serviceId == ""


def test_scope_accepts_service_id():
    scope = Scope(id="s1", name="read", serviceId="github-tool")
    assert scope.serviceId == "github-tool"


def test_scope_service_id_round_trip():
    scope = Scope(id="s1", name="read", serviceId="github-tool")
    restored = Scope.model_validate(scope.model_dump(mode="json"))
    assert restored.serviceId == "github-tool"


# --- PolicyRule construction ---


def test_policy_rule_with_typed_role_and_scope():
    role = _role()
    scope = _scope()
    rule = PolicyRule(role=role, scope=scope)
    assert rule.role == role
    assert rule.scope == scope


def test_policy_rule_rejects_plain_str_role():
    with pytest.raises(ValidationError):
        PolicyRule(role="admin", scope=_scope())


def test_policy_rule_rejects_plain_str_scope():
    with pytest.raises(ValidationError):
        PolicyRule(role=_role(), scope="read")


def test_policy_rule_effect_defaults_to_allow():
    rule = PolicyRule(role=_role(), scope=_scope())
    assert rule.effect == RuleEffect.ALLOW


def test_policy_rule_accepts_explicit_deny():
    rule = PolicyRule(role=_role(), scope=_scope(), effect=RuleEffect.DENY)
    assert rule.effect == RuleEffect.DENY


def test_same_role_scope_coexists_as_allow_and_deny():
    role = _role()
    scope = _scope()
    allow = PolicyRule(role=role, scope=scope, effect=RuleEffect.ALLOW)
    deny = PolicyRule(role=role, scope=scope, effect=RuleEffect.DENY)
    # Dedup identity is (role.id, scope.id, effect): differing only in effect keeps them distinct,
    # so both survive side by side in a rule list.
    assert allow != deny
    rules = [allow, deny]
    assert rules == [allow, deny]


def test_policy_rule_ignores_extra_fields():
    role = _role()
    scope = _scope()
    rule = PolicyRule.model_validate({"role": role.model_dump(), "scope": scope.model_dump(), "unknown": "x"})
    assert not hasattr(rule, "unknown")


def test_policy_rule_provenance_is_kept_but_not_serialized():
    rule = PolicyRule(
        role=_role(), scope=_scope(), effect=RuleEffect.DENY, basis="never shares", basis_source="quoted", limit=True
    )
    assert (rule.basis, rule.basis_source, rule.limit) == ("never shares", "quoted", True)
    assert {"basis", "basis_source", "limit"} & set(rule.model_dump(mode="json")) == set()


def test_policy_rule_provenance_defaults():
    rule = PolicyRule(role=_role(), scope=_scope())
    assert (rule.basis, rule.basis_source, rule.limit) == (None, None, False)


def test_policy_rule_rejects_an_unknown_basis_source():
    with pytest.raises(ValidationError):
        PolicyRule(role=_role(), scope=_scope(), basis_source="paraphrase")


def test_policy_rule_round_trips_through_json():
    rule = PolicyRule(role=_role(), scope=Scope(id="s1", name="read", serviceId="github-tool"), effect="Deny")
    assert PolicyRule.model_validate(rule.model_dump(mode="json")) == rule


# --- aiac.managed marker on Role / Scope ---


class TestAiacManagedMarker:
    def test_marker_attribute_name(self):
        assert AIAC_MANAGED_ATTRIBUTE == "aiac.managed"

    def test_role_with_marker_is_managed(self):
        role = Role.model_validate(
            {"id": "r1", "name": "source-helper", "composite": False, "attributes": {"aiac.managed": ["true"]}}
        )
        assert role.aiac_managed is True

    def test_role_without_marker_is_not_managed(self):
        role = Role.model_validate({"id": "r1", "name": "default-roles-realm", "composite": False})
        assert role.aiac_managed is False

    def test_scope_with_marker_is_managed(self):
        scope = Scope.model_validate({"id": "s1", "name": "source-access", "attributes": {"aiac.managed": "true"}})
        assert scope.aiac_managed is True

    def test_scope_without_marker_is_not_managed(self):
        scope = Scope.model_validate({"id": "s1", "name": "profile"})
        assert scope.aiac_managed is False

    def test_scope_with_false_marker_is_not_managed(self):
        scope = Scope.model_validate({"id": "s1", "name": "profile", "attributes": {"aiac.managed": "false"}})
        assert scope.aiac_managed is False


# --- Role (Keycloak payloads) ---


class TestRole:
    def test_full_payload(self):
        r = Role.model_validate(
            {
                "id": "r1",
                "name": "admin",
                "description": "Administrator role",
                "composite": False,
            }
        )
        assert r.id == "r1"
        assert r.name == "admin"
        assert r.description == "Administrator role"
        assert r.composite is False

    def test_optional_description_absent(self):
        r = Role.model_validate({"id": "r2", "name": "viewer", "composite": True})
        assert r.description is None

    def test_child_roles_populated(self):
        r = Role.model_validate(
            {
                "id": "r1",
                "name": "admin",
                "composite": True,
                "childRoles": [{"id": "r2", "name": "viewer", "composite": False}],
            }
        )
        assert len(r.childRoles) == 1
        assert r.childRoles[0].name == "viewer"

    def test_child_roles_default_empty(self):
        r = Role.model_validate({"id": "r1", "name": "admin", "composite": False})
        assert r.childRoles == []

    def test_attributes_default_empty(self):
        r = Role.model_validate({"id": "r1", "name": "admin", "composite": False})
        assert r.attributes == {}

    def test_attributes_populated(self):
        r = Role.model_validate({"id": "r1", "name": "admin", "composite": False, "attributes": {"k": ["v"]}})
        assert r.attributes == {"k": ["v"]}

    def test_mappedScopes_field_does_not_exist(self):
        r = Role.model_validate({"id": "r1", "name": "admin", "composite": False})
        assert not hasattr(r, "mappedScopes")

    def test_mappedScopes_payload_ignored_silently(self):
        r = Role.model_validate(
            {
                "id": "r1",
                "name": "admin",
                "composite": False,
                "mappedScopes": [{"id": "s1", "name": "email"}],
            }
        )
        assert not hasattr(r, "mappedScopes")

    def test_no_clientRole_field(self):
        r = Role.model_validate({"id": "r1", "name": "admin", "composite": False, "clientRole": True})
        assert not hasattr(r, "clientRole")

    def test_extra_fields_ignored(self):
        r = Role.model_validate(
            {
                "id": "r3",
                "name": "editor",
                "composite": False,
                "containerId": "master",
            }
        )
        assert not hasattr(r, "containerId")

    def test_keycloak_composite_with_child_and_scope(self):
        r = Role.model_validate(
            {
                "id": "r-dev-lead-uuid",
                "name": "dev-lead",
                "description": "Developer lead with admin and viewer permissions",
                "composite": True,
                "clientRole": False,
                "containerId": "rossoctl",
                "childRoles": [
                    {
                        "id": "r-dev-uuid",
                        "name": "developer",
                        "composite": False,
                        "clientRole": False,
                    }
                ],
                "mappedScopes": [
                    {"id": "sc-read-uuid", "name": "read"},
                ],
            }
        )
        assert r.id == "r-dev-lead-uuid"
        assert r.name == "dev-lead"
        assert r.description == "Developer lead with admin and viewer permissions"
        assert r.composite is True
        assert len(r.childRoles) == 1
        assert r.childRoles[0].id == "r-dev-uuid"
        assert r.childRoles[0].name == "developer"
        assert r.childRoles[0].composite is False
        assert not hasattr(r, "mappedScopes")


# --- Scope (Keycloak payloads) ---


class TestScope:
    def test_full_payload(self):
        s = Scope.model_validate({"id": "s1", "name": "email", "description": "Email scope"})
        assert s.id == "s1"
        assert s.name == "email"
        assert s.description == "Email scope"

    def test_optional_description_absent(self):
        s = Scope.model_validate({"id": "s2", "name": "profile"})
        assert s.description is None

    def test_no_protocol_field(self):
        s = Scope.model_validate({"id": "s1", "name": "email", "protocol": "openid-connect"})
        assert not hasattr(s, "protocol")

    def test_extra_fields_ignored(self):
        s = Scope.model_validate({"id": "s3", "name": "roles", "unknownAttr": "dropped"})
        assert not hasattr(s, "unknownAttr")

    def test_keycloak_email_scope(self):
        """Standard OpenID Connect 'email' client scope as Keycloak returns it."""
        s = Scope.model_validate(
            {
                "id": "sc-email-uuid",
                "name": "email",
                "description": "OpenID Connect built-in scope: email",
                "protocol": "openid-connect",
                "attributes": {
                    "consent.screen.text": "${emailScopeConsentText}",
                    "display.on.consent.screen": "true",
                    "include.in.token.scope": "true",
                },
            }
        )
        assert s.id == "sc-email-uuid"
        assert s.name == "email"
        assert s.description == "OpenID Connect built-in scope: email"
        assert s.attributes["include.in.token.scope"] == "true"


def test_platform_models_stay_in_aiac():
    import sentry.models

    for name in ("Subject", "Service", "ServiceType", "ServicePolicyModel", "PolicyModel"):
        assert not hasattr(sentry.models, name), name
