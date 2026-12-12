"""A bearer token's header, sent only over TLS.

``bearer_header(url, token)`` is the ``Authorization`` header for a request to ``url``: none when
there is no token, and a refusal (``PlainHttpToken``) when ``url`` is not ``https://``, so a token
never crosses the network in the clear. Plain ``http://`` is let through only to this machine
(``localhost``, ``127.0.0.1``), where a test's fake server listens.
"""

from __future__ import annotations

from urllib.parse import urlsplit

#: The hosts a token may be sent to over plain ``http://``: this machine only.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1"})


class PlainHttpToken(ValueError):
    """A bearer token was to be sent to a URL that is not ``https://`` (nor ``http://`` to this
    machine). The message names the URL's scheme and host, never the token."""


def bearer_header(url: str, token: str | None) -> dict[str, str]:
    """``{"Authorization": "Bearer <token>"}`` for a request to ``url``; ``{}`` when ``token`` is
    empty or None. Raises :class:`PlainHttpToken` when ``url`` is not ``https://`` and not
    ``http://`` to ``localhost`` or ``127.0.0.1``: the token is never sent in the clear."""
    if not token:
        return {}
    parts = urlsplit(url.strip())
    scheme, host = parts.scheme.lower(), parts.hostname or ""
    if scheme != "https" and not (scheme == "http" and host in LOOPBACK_HOSTS):
        raise PlainHttpToken(
            f"a bearer token is sent only over https://, not to {scheme or 'no scheme'}://{host or '?'}"
        )
    return {"Authorization": f"Bearer {token}"}
