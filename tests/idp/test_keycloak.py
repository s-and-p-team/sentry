"""The Keycloak adapter: the realm roles read with a client's service account, from a fake
Keycloak on 127.0.0.1. Moved from aiac's ``test/unit/idp/test_realm_roles.py``."""

from __future__ import annotations

import json
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from sentry.idp import RealmRoles, SecretValue
from sentry.idp.keycloak import KeycloakRealmRoles, built_in_roles

SECRET = "test-client-secret-5e1b"


@dataclass(frozen=True, repr=False)
class _FileSecret:
    """A secret read from a file on every ``value()``, as a mounted Secret is."""

    path: Path

    def __repr__(self) -> str:
        return f"_FileSecret(file {self.path})"

    def value(self) -> str:
        return self.path.read_text(encoding="utf-8").strip()


@dataclass(frozen=True, repr=False)
class _LiteralSecret:
    _literal: str

    def __repr__(self) -> str:
        return "_LiteralSecret(env KEYCLOAK_CLIENT_SECRET)"

    def value(self) -> str:
        return self._literal.strip()


@pytest.fixture
def keycloak():
    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, status: int, body) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):  # noqa: N802
            form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
            requests.append({"path": self.path, "form": form})
            if form.get("client_secret") != [SECRET]:
                return self._answer(401, {"error": "unauthorized_client"})
            self._answer(200, {"access_token": "tok-1"})

        def do_GET(self):  # noqa: N802
            requests.append({"path": self.path, "auth": self.headers.get("authorization")})
            if self.headers.get("authorization") != "Bearer tok-1":
                return self._answer(401, {"error": "unauthorized"})
            # Keycloak names the default role with the realm's name lowercased.
            default = f"default-roles-{self.path.split('/')[3].lower()}"
            names = ("tester", "offline_access", "developer", "uma_authorization", default)
            self._answer(200, [{"name": n} for n in names])

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", requests
    server.shutdown()
    server.server_close()


def test_the_realm_roles_are_read_with_client_credentials_and_built_ins_left_out(keycloak, tmp_path):
    url, requests = keycloak
    secret_file = tmp_path / "secret"
    secret_file.write_text(SECRET + "\n")
    roles = KeycloakRealmRoles(url + "/", "platform", "sentry-policy", _FileSecret(secret_file))
    assert isinstance(roles, RealmRoles)
    assert roles.role_names() == ["developer", "tester"]
    token, listing = requests
    assert token["path"] == "/realms/platform/protocol/openid-connect/token"
    assert token["form"]["grant_type"] == ["client_credentials"]
    assert token["form"]["client_id"] == ["sentry-policy"]
    assert listing["path"] == "/admin/realms/platform/roles"


def test_the_client_secret_never_shows():
    roles = KeycloakRealmRoles("http://kc", "platform", "c", _LiteralSecret(SECRET))
    assert SECRET not in repr(roles) and SECRET not in str(roles.__dict__)


def test_the_built_ins_are_per_realm():
    assert built_in_roles("dam") == {"offline_access", "uma_authorization", "default-roles-dam"}


def test_a_realm_named_in_capitals_has_its_default_role_in_lower_case(keycloak):
    """Review of the aiac and dg PRs, B3: Keycloak lowercases the realm's name in its default role."""
    url, requests = keycloak
    roles = KeycloakRealmRoles(url, "Kagenti", "sentry-policy", _LiteralSecret(SECRET))
    assert roles.role_names() == ["developer", "tester"]
    assert requests[1]["path"] == "/admin/realms/Kagenti/roles"
    assert "default-roles-kagenti" in built_in_roles("Kagenti")


def test_a_secret_holder_fits_the_protocol(tmp_path):
    assert isinstance(_FileSecret(tmp_path / "s"), SecretValue)
