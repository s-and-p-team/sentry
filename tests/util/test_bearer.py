"""Unit tests for sentry.util.bearer: a bearer token is sent only over https://, or to this machine."""

import pytest

from sentry.util.bearer import PlainHttpToken, bearer_header


def test_no_token_is_no_header_whatever_the_url():
    assert bearer_header("http://dg.example:8080", None) == {}
    assert bearer_header("http://dg.example:8080", "") == {}


@pytest.mark.parametrize(
    "url", ["https://dg.example/risk/rules", "HTTPS://dg.example", "http://localhost:8080/x", "http://127.0.0.1:5/x"]
)
def test_a_token_is_sent_over_https_or_to_this_machine(url):
    assert bearer_header(url, "t0ken") == {"Authorization": "Bearer t0ken"}


@pytest.mark.parametrize(
    "url",
    [
        "http://data-governance-ui.data-governance:8080",
        "http://localhost.example.com/x",
        "http://127.0.0.2/x",
        "ftp://dg.example/x",
        "dg.example/x",
    ],
)
def test_a_token_is_refused_in_the_clear_and_never_named(url):
    with pytest.raises(PlainHttpToken) as refused:
        bearer_header(url, "t0ken")
    assert "t0ken" not in str(refused.value)
