"""Command-line interface for headers-inspector."""

from __future__ import annotations

import argparse
import sys

import requests

from .checks import audit_headers

TIMEOUT_SECONDS = 15


def fetch_headers(url: str) -> dict[str, str]:
    response = requests.get(
        url,
        timeout=TIMEOUT_SECONDS,
        allow_redirects=True,
        headers={"User-Agent": "headers-inspector/1.0"},
    )
    return dict(response.headers)


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="headers-inspector",
        description=(
            "Audit a website's HTTP security headers (HSTS, CSP, "
            "X-Frame-Options...) and grade it A-F. Only audit sites you "
            "own or have permission to test."
        ),
    )
    parser.add_argument("url", help="site to audit, e.g. https://example.com")
    args = parser.parse_args(argv)

    url = args.url if "://" in args.url else f"https://{args.url}"

    try:
        headers = fetch_headers(url)
    except requests.RequestException as exc:
        print(f"Could not fetch {url}: {exc}", file=sys.stderr)
        return 2

    audit = audit_headers(url, headers)

    print(f"\n  {url}")
    print(f"  Grade: {audit.grade}  (score {audit.score}/100)\n")
    for result in audit.results:
        mark = "PASS" if result.passed else "FAIL"
        print(f"  [{mark}] {result.name:<28} {result.message}")
    print()
    return 0 if audit.grade in ("A", "B") else 1


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
