"""The weights' pin and the fetch command, offline: files come from a local HTTP server."""

from __future__ import annotations

import hashlib
import http.server
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from sentry.classification import ClassifierPin, PinnedFile, pin
from sentry.classification.fetch import FetchError, fetch, main
from sentry.classification.weights import parse_pin

CONFIG_SHA = "3f399d054b7317eb7f6d511430983871a6be23a2410c05db20f8910ee86f187e"
MODEL_SHA = "cbe2bfe2e71012e65bc9178a2e92d456473c3dbe0c360e96f2a9e5a997f7f489"
RELEASE = "https://github.com/s-and-p-team/sentry/releases/download/classifier-20260304"


def test_shipped_pin() -> None:
    p = pin()
    assert p.version == "20260304"
    assert p.tag == "classifier-20260304"
    assert p.files == (
        PinnedFile("config.json", f"{RELEASE}/config.json", CONFIG_SHA),
        PinnedFile("model.safetensors", f"{RELEASE}/model.safetensors", MODEL_SHA),
    )


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("version=1\ntag=t\nconfig-url=u\nconfig-sha256=" + "a" * 64 + "\nmodel-url=u\n", "missing model-sha256"),
        ("version=1\nnot a pair\n", "line 2"),
        ("version=1\ntag=t\nconfig-url=u\nconfig-sha256=xyz\nmodel-url=u\nmodel-sha256=" + "a" * 64, "not a SHA-256"),
    ],
)
def test_bad_pin(text: str, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        parse_pin(text)


# --- a local release: two small files served over HTTP, behind a redirect -------------

CONTENT = {
    "config.json": b'{"architectures": ["RobertaForTokenClassification"]}\n',
    "model.safetensors": b"\x00" * 4096,
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        # /download/<name> redirects to /assets/<name>, as a GitHub release asset does.
        if self.path.startswith("/download/"):
            self.send_response(302)
            self.send_header("Location", "/assets/" + self.path.removeprefix("/download/"))
            self.end_headers()
            return
        if self.path.startswith("/assets/"):
            self.path = "/" + self.path.removeprefix("/assets/")
            return super().do_GET()
        self.send_error(404)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def release(tmp_path: Path) -> Iterator[str]:
    root = tmp_path / "release"
    root.mkdir()
    for name, data in CONTENT.items():
        (root / name).write_bytes(data)
    handler = lambda *a, **k: _Handler(*a, directory=str(root), **k)  # noqa: E731
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/download"
    server.shutdown()
    server.server_close()


def _pin(base: str, **digests: str) -> ClassifierPin:
    return ClassifierPin(
        version="test",
        tag="classifier-test",
        files=tuple(
            PinnedFile(name, f"{base}/{name}", digests.get(name.split(".")[0], _sha(data)))
            for name, data in CONTENT.items()
        ),
    )


def _pin_file(tmp_path: Path, p: ClassifierPin) -> Path:
    config, model = p.files
    path = tmp_path / "test.pin"
    path.write_text(
        f"version={p.version}\ntag={p.tag}\n"
        f"config-url={config.url}\nconfig-sha256={config.sha256}\n"
        f"model-url={model.url}\nmodel-sha256={model.sha256}\n"
    )
    return path


def _assert_landed(dest: Path) -> None:
    assert sorted(p.name for p in dest.iterdir()) == sorted(CONTENT)
    for name, data in CONTENT.items():
        assert (dest / name).read_bytes() == data


def test_fetch_downloads_through_the_redirect(release: str, tmp_path: Path) -> None:
    dest = tmp_path / "model"
    written = fetch(dest, classifier_pin=_pin(release))
    assert written == [dest / name for name in CONTENT]
    _assert_landed(dest)
    # Readable by the user an image runs as, not only by the one that fetched.
    assert all(p.stat().st_mode & 0o777 == 0o644 for p in dest.iterdir())


def test_fetch_is_idempotent(release: str, tmp_path: Path) -> None:
    dest = tmp_path / "model"
    fetch(dest, classifier_pin=_pin(release))
    before = {p.name: p.stat().st_mtime_ns for p in dest.iterdir()}
    # A server that is gone shows nothing is fetched again.
    assert fetch(dest, classifier_pin=_pin("http://127.0.0.1:9/nowhere")) == []
    assert {p.name: p.stat().st_mtime_ns for p in dest.iterdir()} == before


def test_fetch_replaces_a_file_with_the_wrong_digest(release: str, tmp_path: Path) -> None:
    dest = tmp_path / "model"
    dest.mkdir()
    (dest / "model.safetensors").write_bytes(b"a git-LFS pointer")
    fetch(dest, classifier_pin=_pin(release))
    _assert_landed(dest)


def test_fetch_refuses_a_digest_mismatch(release: str, tmp_path: Path) -> None:
    dest = tmp_path / "model"
    with pytest.raises(FetchError, match="model.safetensors: SHA-256 is .* the pin says 0{64}; refused"):
        fetch(dest, classifier_pin=_pin(release, model="0" * 64))
    # config.json matched and landed; the refused file left nothing behind, no temp file either.
    assert sorted(p.name for p in dest.iterdir()) == ["config.json"]


def test_fetch_reports_http_errors(release: str, tmp_path: Path) -> None:
    with pytest.raises(FetchError, match="HTTP 404"):
        fetch(tmp_path / "model", classifier_pin=_pin(release.removesuffix("/download") + "/missing"))


def test_fetch_from_a_local_directory(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    for name, data in CONTENT.items():
        (src / name).write_bytes(data)
    dest = tmp_path / "model"
    # The URLs are never used with source=.
    fetch(dest, source=src, classifier_pin=_pin("http://127.0.0.1:9/nowhere"))
    _assert_landed(dest)


def test_fetch_from_refuses_a_digest_mismatch(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    for name, data in CONTENT.items():
        (src / name).write_bytes(data)
    (src / "config.json").write_bytes(b"{}")
    dest = tmp_path / "model"
    with pytest.raises(FetchError, match="config.json: SHA-256 is .*; refused"):
        fetch(dest, source=src, classifier_pin=_pin("http://127.0.0.1:9/nowhere"))
    assert list(dest.iterdir()) == []


def test_fetch_from_a_missing_file(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(FetchError, match="cannot read"):
        fetch(tmp_path / "model", source=src, classifier_pin=_pin("http://127.0.0.1:9/nowhere"))


def test_main(release: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dest = tmp_path / "model"
    pin_path = _pin_file(tmp_path, _pin(release))
    assert main([str(dest), "--pin", str(pin_path), "--timeout", "5"]) == 0
    _assert_landed(dest)
    assert "fetched" in capsys.readouterr().err
    assert main([str(dest), "--pin", str(pin_path)]) == 0
    assert "already there" in capsys.readouterr().err


def test_main_from_and_mismatch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    src = tmp_path / "src"
    src.mkdir()
    for name, data in CONTENT.items():
        (src / name).write_bytes(data)
    good = _pin_file(tmp_path, _pin("http://127.0.0.1:9/nowhere"))
    assert main([str(tmp_path / "a"), "--from", str(src), "--pin", str(good)]) == 0
    _assert_landed(tmp_path / "a")

    bad = _pin_file(tmp_path, _pin("http://127.0.0.1:9/nowhere", config="1" * 64))
    assert main([str(tmp_path / "b"), "--from", str(src), "--pin", str(bad)]) == 1
    assert "refused" in capsys.readouterr().err
    assert main([str(tmp_path / "c"), "--from", str(tmp_path / "absent"), "--pin", str(good)]) == 1
    assert "not a directory" in capsys.readouterr().err
