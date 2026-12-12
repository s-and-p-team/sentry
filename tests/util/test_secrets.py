"""Unit tests for sentry.util.secrets: a secret from a file or the environment, never shown."""

from sentry.util.secrets import secret_from_env

VALUE = "test-secret-value-3a9d"


def test_the_file_wins_over_the_env_and_is_read_again(monkeypatch, tmp_path):
    path = tmp_path / "token"
    path.write_text(VALUE + "\n")
    monkeypatch.setenv("SENTRY_TEST_TOKEN", "from-env")
    monkeypatch.setenv("SENTRY_TEST_TOKEN_FILE", str(path))
    secret = secret_from_env("SENTRY_TEST_TOKEN")
    assert secret.value() == VALUE and secret.is_set
    path.write_text("rotated")
    assert secret.value() == "rotated"
    assert secret.source == f"file {path}"


def test_the_env_value_is_used_without_a_file_and_never_shown(monkeypatch):
    monkeypatch.delenv("SENTRY_TEST_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SENTRY_TEST_TOKEN", VALUE)
    secret = secret_from_env("SENTRY_TEST_TOKEN")
    assert secret.value() == VALUE
    assert VALUE not in repr(secret) and VALUE not in str(secret) and VALUE not in secret.source


def test_unset_is_empty(monkeypatch):
    monkeypatch.delenv("SENTRY_TEST_TOKEN_FILE", raising=False)
    monkeypatch.delenv("SENTRY_TEST_TOKEN", raising=False)
    secret = secret_from_env("SENTRY_TEST_TOKEN")
    assert not secret.is_set and secret.value() == "" and secret.source == "unset"


def test_the_value_is_no_dataclass_field_so_asdict_cannot_expose_it(monkeypatch):
    import dataclasses
    import pickle

    import pytest

    monkeypatch.delenv("SENTRY_TEST_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SENTRY_TEST_TOKEN", VALUE)
    secret = secret_from_env("SENTRY_TEST_TOKEN")
    assert not dataclasses.is_dataclass(secret)
    with pytest.raises(TypeError):
        dataclasses.asdict(secret)
    assert not hasattr(secret, "__dict__"), "vars() would show it"
    with pytest.raises(AttributeError):
        secret._literal = "changed"  # immutable, as the frozen dataclass was
    assert secret == secret_from_env("SENTRY_TEST_TOKEN") and len({secret, secret_from_env("SENTRY_TEST_TOKEN")}) == 1
    assert pickle.loads(pickle.dumps(secret)) == secret
