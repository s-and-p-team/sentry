"""The core access-control models: roles, scopes and the rules between them.

Copied from aiac's ``aiac/idp/configuration/models.py`` (``RoleKind``, ``Role``,
``Scope`` and the ``aiac.managed`` marker) and ``aiac/policy/model/models.py``
(``RuleEffect``, ``PolicyRule``). aiac's platform models (``Subject``, ``Service``,
``ServiceType``, ``ServicePolicyModel``, ``PolicyModel``) stay in aiac.

Field names and defaults are aiac's, unchanged, so aiac's code reads them as before
(``Role.attributes``, ``Role.kind``, ``Role.actorIds``, ``Scope.serviceId``, ...).
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = [
    "AIAC_MANAGED_ATTRIBUTE",
    "PolicyRule",
    "Role",
    "RoleKind",
    "RuleEffect",
    "Scope",
]


class RoleKind(str, Enum):
    """Whether a role is held by users or by agent service accounts. A ``str`` enum, so
    ``RoleKind.USER == "User"`` holds.

    - ``USER`` ⇔ a Keycloak **realm** role; ``Role.actorIds`` are the holder usernames.
    - ``AGENT`` ⇔ a Keycloak **client** role on an agent's client; ``Role.actorIds`` are the
      owning agent ``serviceId``(s) (usually one).

    The client/realm ⇔ agent/user invariant and the cross-kind invariant are enforced
    upstream, where the roles are read from the IdP, not by the local ``Role`` validator."""

    USER = "User"
    AGENT = "Agent"


# aiac's naming convention: every role and client scope aiac provisions carries the Keycloak
# attribute ``aiac.managed`` with value ``true``. Keycloak's own built-ins (default client
# scopes, ``default-roles-<realm>``) never carry it, so consumers filter on this marker to
# tell aiac-provisioned entities apart. Realm-role attribute values are lists of strings
# (``{"aiac.managed": ["true"]}``); client-scope attribute values are plain strings
# (``{"aiac.managed": "true"}``). The helper below tolerates both shapes.
AIAC_MANAGED_ATTRIBUTE = "aiac.managed"


def _is_aiac_managed(attributes: dict[str, Any]) -> bool:
    value = attributes.get(AIAC_MANAGED_ATTRIBUTE)
    if isinstance(value, list):
        return "true" in value
    return value == "true"


class Role(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    composite: bool
    childRoles: list[Role] = []
    attributes: dict[str, Any] = {}
    # Routing metadata. ``kind`` distinguishes a user-held realm role from an agent-held
    # client role; ``actorIds`` are the holder usernames (USER) or owning agent serviceId(s)
    # (AGENT). Filled where the roles are read from the IdP; defaulted here so a role built
    # without them stays valid.
    kind: RoleKind = RoleKind.USER
    actorIds: list[str] = []

    @property
    def aiac_managed(self) -> bool:
        """True when this role carries the ``aiac.managed`` provisioning marker."""
        return _is_aiac_managed(self.attributes)

    @model_validator(mode="after")
    def _validate_kind_and_actor_ids(self) -> Role:
        """Enforce the invariants visible locally: ``kind`` is a valid ``RoleKind`` and
        ``actorIds`` is a ``list[str]``. The cross-kind and client/realm ⇔ agent/user
        invariants need the raw IdP facts and are enforced where the roles are read."""
        if not isinstance(self.kind, RoleKind):
            raise ValueError("Role.kind must be a RoleKind")
        if not isinstance(self.actorIds, list) or not all(isinstance(a, str) for a in self.actorIds):
            raise ValueError("Role.actorIds must be a list[str]")
        return self


class Scope(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    attributes: dict[str, Any] = {}
    # The serviceId of the owner of this copy, the routing key: a rule ``(role, scope)``
    # routes to the policy of ``scope.serviceId``. A shared scope has one copy for each
    # owner (the same ``id``, another ``serviceId``), and each copy routes to its owner.
    # Filled where the scopes are read from the IdP; defaulted here so a scope built
    # without it stays valid.
    serviceId: str = ""

    @property
    def aiac_managed(self) -> bool:
        """True when this scope carries the ``aiac.managed`` provisioning marker."""
        return _is_aiac_managed(self.attributes)


class RuleEffect(str, Enum):
    """Tags a :class:`PolicyRule` as a grant (``Allow``) or a prohibition (``Deny``).

    A ``str`` enum, so ``RuleEffect.ALLOW == "Allow"`` holds and it serializes as the
    string ``"Allow"`` / ``"Deny"``. A ``Deny`` rule is a durable prohibition that
    subtracts from what the ``Allow`` rules grant (deny-overrides)."""

    ALLOW = "Allow"
    DENY = "Deny"


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="ignore")

    role: Role
    scope: Scope
    # ``effect`` participates in dedup identity ``(role.id, scope.id, effect)`` so the same
    # ``(role, scope)`` can coexist once as ``Allow`` and once as ``Deny``. Defaulting to
    # ``Allow`` keeps allow-only producers working unchanged.
    effect: RuleEffect = RuleEffect.ALLOW
    # Decision provenance, set by the rules builder's role-focal pass (``build_role_rules``)
    # when the model returns it; ``None`` / ``False`` for every other producer. Excluded from
    # serialization, so a stored policy model is unchanged: these explain one decision to the
    # caller that asked for it, they are not part of the policy model.
    # - ``basis``: the focal role's description words the rule rests on, verbatim (whitespace
    #   collapsed): one or more of its sentences, a substring of the description.
    # - ``basis_source``: how ``basis`` was found -- ``"quoted"`` (the model's quote, checked
    #   verbatim), ``"sentence"`` (the quote was not verbatim, so the description sentences the
    #   model numbered), ``"description"`` (neither held, so the whole description). Never a
    #   paraphrase.
    # - ``limit``: the description itself explicitly forbids this action ("never", "doesn't"),
    #   as opposed to a rule that only grants, or a deny the scenario policy states. Only a
    #   DENY is ever a limit.
    basis: str | None = Field(default=None, exclude=True)
    basis_source: Literal["quoted", "sentence", "description"] | None = Field(default=None, exclude=True)
    limit: bool = Field(default=False, exclude=True)
