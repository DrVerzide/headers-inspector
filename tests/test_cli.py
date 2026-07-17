from unittest.mock import patch

import requests

from headers_inspector.cli import run

HARDENED = {
    "Strict-Transport-Security": "max-age=63072000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


@patch("headers_inspector.cli.fetch_headers", return_value=HARDENED)
def test_hardened_site_exits_zero(mock_fetch, capsys):
    assert run(["https://example.com"]) == 0
    output = capsys.readouterr().out
    assert "Grade: A" in output
    mock_fetch.assert_called_once_with("https://example.com")


@patch("headers_inspector.cli.fetch_headers", return_value={})
def test_weak_site_exits_one(mock_fetch, capsys):
    assert run(["https://example.com"]) == 1
    assert "Grade: F" in capsys.readouterr().out


@patch("headers_inspector.cli.fetch_headers", return_value={})
def test_scheme_added_when_missing(mock_fetch, capsys):
    run(["example.com"])
    mock_fetch.assert_called_once_with("https://example.com")


@patch(
    "headers_inspector.cli.fetch_headers",
    side_effect=requests.ConnectionError("no route"),
)
def test_network_error_exits_two(mock_fetch, capsys):
    assert run(["https://unreachable.example"]) == 2
    assert "Could not fetch" in capsys.readouterr().err
