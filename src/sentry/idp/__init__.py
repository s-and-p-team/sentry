"""The realm roles a person can hold, as an identity provider lists them.

``RealmRoles`` is the seam: anything with ``role_names()`` gives the role names a policy may require
of a person (the company-policy split matches its sentences onto them). The core depends only on
this protocol. ``sentry.idp.keycloak`` holds the Keycloak adapter; it is an optional module (the
``keycloak`` extra), and no core module imports it.

``SecretValue`` is what an adapter needs of a secret: ``value()``. Any secret holder that keeps its
value out of ``repr`` and ``str`` fits (for example ``aiac.shared.secrets.Secret``), so the adapter
depends on no particular secrets module.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

__all__ = ["RealmRoles", "SecretValue"]


@runtime_checkable
class RealmRoles(Protocol):
    """A provider of a realm's role names."""

    def role_names(self) -> list[str]:
        """The realm's role names a person can hold, sorted, the provider's built-ins left out."""
        ...


@runtime_checkable
class SecretValue(Protocol):
    """A secret read when needed. Its ``repr`` and ``str`` must not show the value."""

    def value(self) -> str:
        """The secret, stripped of surrounding whitespace."""
        ...
