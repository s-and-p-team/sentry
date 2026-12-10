"""Containers for the marked lanes (``opa``, ``postgres``) and the env of the ``llm`` lane.

This module imports only the standard library at import time, so ``conftest.py`` can
import it without pulling testcontainers (or a database driver) into the offline lane.
testcontainers is imported inside the context managers, when a marked test first
asks for a container.

Containers run on podman, as dg's do, or on docker: an existing ``DOCKER_HOST`` is
honoured (CI), then docker's default socket, then podman's socket (rootless Linux, or
the podman machine on macOS).
"""

from __future__ import annotations

import contextlib
import functools
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from importlib.util import find_spec
from pathlib import Path

# The OPA image dg deploys (lab-data-governance deploy/k8s/95-opa.yaml), so the lane
# tests the OPA version that ships.
OPA_IMAGE = "docker.io/openpolicyagent/opa:1.19.0"
OPA_PORT = 8181
# The Postgres image dg's suite uses. Fully qualified, as podman wants.
POSTGRES_IMAGE = "docker.io/library/postgres:16-alpine"

LLM_ENV = ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY")


def missing_llm_env() -> list[str]:
    """The ``LLM_*`` variables the ``llm`` lane needs that are unset or empty."""
    return [name for name in LLM_ENV if not os.environ.get(name)]


def _unix_socket_answers(path: str) -> bool:
    if not Path(path).exists():
        return False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        try:
            sock.connect(path)
        except OSError:
            return False
    return True


def _podman_sockets() -> Iterator[str]:
    yield f"/run/user/{os.getuid()}/podman/podman.sock"
    if shutil.which("podman"):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            out = subprocess.run(
                ["podman", "machine", "inspect", "--format", "{{.ConnectionInfo.PodmanSocket.Path}}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if out.returncode == 0 and out.stdout.strip():
                yield out.stdout.strip().splitlines()[0]


@functools.cache
def container_runtime_unavailable() -> str | None:
    """Why the container lanes cannot run here, or ``None`` when they can.

    On success it leaves ``DOCKER_HOST`` pointing at a reachable socket, which is
    where testcontainers looks.
    """
    if find_spec("testcontainers") is None:
        return "testcontainers is not installed (install sentry[test])"
    docker_host = os.environ.get("DOCKER_HOST")
    if docker_host:
        if docker_host.startswith("unix://") and not _unix_socket_answers(docker_host.removeprefix("unix://")):
            return f"DOCKER_HOST={docker_host} does not answer"
        return None
    if _unix_socket_answers("/var/run/docker.sock"):
        return None
    for path in _podman_sockets():
        if _unix_socket_answers(path):
            os.environ["DOCKER_HOST"] = f"unix://{path}"
            # Ryuk, testcontainers' reaper, needs privileged containers; rootless
            # podman tends to refuse them (dg does the same).
            os.environ.setdefault("TESTCONTAINERS_RYUK_DISABLED", "true")
            return None
    return "no container runtime: set DOCKER_HOST, or start docker or podman"


@contextlib.contextmanager
def opa_server(image: str = OPA_IMAGE) -> Iterator[str]:
    """Run OPA's REST server in a container; yield its base URL (``http://host:port``)."""
    from testcontainers.core.container import DockerContainer
    from testcontainers.core.wait_strategies import LogMessageWaitStrategy

    container = (
        DockerContainer(image)
        .with_command(f"run --server --addr :{OPA_PORT} --skip-version-check")
        .with_exposed_ports(OPA_PORT)
        .waiting_for(LogMessageWaitStrategy("Initializing server").with_startup_timeout(60))
    )
    with container:
        base_url = f"http://{container.get_container_host_ip()}:{container.get_exposed_port(OPA_PORT)}"
        # The log line can precede the listener; poll /health before the first test.
        deadline = time.monotonic() + 15
        while True:
            try:
                with urllib.request.urlopen(f"{base_url}/health", timeout=1):
                    break
            except (urllib.error.URLError, OSError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        yield base_url


@contextlib.contextmanager
def postgres_server(image: str = POSTGRES_IMAGE) -> Iterator[str]:
    """Run Postgres in a container; yield a libpq URL to its default database."""
    from testcontainers.community.postgres import PostgresContainer

    with PostgresContainer(image, driver=None) as pg:
        yield pg.get_connection_url()


def fresh_database(admin_dsn: str) -> Iterator[str]:
    """Create a database on the server at *admin_dsn*, yield its libpq URL, then drop it
    (closing any connection a test left open). psycopg is imported here, when a
    ``postgres`` test first asks."""
    import psycopg

    name = f"t_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    try:
        head, _, _ = admin_dsn.rpartition("/")
        yield f"{head}/{name}"
    finally:
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (name,),
            )
            conn.execute(f'DROP DATABASE IF EXISTS "{name}"')
