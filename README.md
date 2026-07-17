# headers-inspector

[![CI](https://github.com/DrVerzide/headers-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/DrVerzide/headers-inspector/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A CLI that audits a website's **HTTP security headers** and grades it **A–F**, in the spirit of [securityheaders.com](https://securityheaders.com) and Mozilla Observatory. Useful for hardening your own sites and for quick checks in CI.

## What it checks

| Check | Why it matters | Weight |
|-------|----------------|--------|
| `Content-Security-Policy` | Browser-side mitigation for XSS/injection (flags `unsafe-inline`/`unsafe-eval`) | 25 |
| `Strict-Transport-Security` | Forces HTTPS; prevents SSL-stripping (validates `max-age`) | 20 |
| `X-Frame-Options` / CSP `frame-ancestors` | Blocks clickjacking | 15 |
| `X-Content-Type-Options: nosniff` | Stops MIME-sniffing attacks | 10 |
| `Referrer-Policy` | Prevents URL leakage to third parties | 10 |
| `Permissions-Policy` | Restricts powerful APIs (camera, mic, geolocation) | 10 |
| Version disclosure (`Server`, `X-Powered-By`…) | Software/version leaks help attackers pick exploits | 10 |

## Usage

```bash
pip install .
headers-inspector https://your-site.example
```

```
  https://your-site.example
  Grade: C  (score 65/100)

  [PASS] Strict-Transport-Security     OK: max-age=31536000
  [FAIL] Content-Security-Policy       Missing: no browser-side mitigation against XSS/injection.
  [PASS] X-Content-Type-Options        OK: nosniff
  [PASS] X-Frame-Options               OK: DENY
  [FAIL] Referrer-Policy               Missing: full URLs may leak to third parties via Referer.
  [PASS] Permissions-Policy            OK
  [FAIL] Version disclosure            Headers reveal software/versions: Server: nginx/1.18.0
```

Exit codes: `0` for grades A–B, `1` for C–F (handy as a CI quality gate for your own deployments), `2` on network errors.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The network layer is mocked in tests, so the suite runs offline.

## Ethical note

Reading response headers is passive and harmless, but as with any auditing tool: point it at **sites you own or are authorized to assess**.

## License

MIT
