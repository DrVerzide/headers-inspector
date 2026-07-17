"""Security header checks and grading.

Each check inspects the response headers and returns a CheckResult.
Grading follows the spirit of Mozilla Observatory / securityheaders.com:
start from 100 and subtract the weight of every failed check.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

Headers = dict[str, str]


@dataclass
class CheckResult:
    name: str
    passed: bool
    weight: int
    message: str


def _get(headers: Headers, name: str) -> str | None:
    """Case-insensitive header lookup."""
    lowered = {key.lower(): value for key, value in headers.items()}
    return lowered.get(name.lower())


def check_hsts(headers: Headers) -> CheckResult:
    value = _get(headers, "Strict-Transport-Security")
    if value is None:
        return CheckResult(
            "Strict-Transport-Security", False, 20,
            "Missing: browsers may connect over plain HTTP (SSL-strip risk).",
        )
    if "max-age" not in value.lower():
        return CheckResult(
            "Strict-Transport-Security", False, 10,
            "Present but has no max-age directive.",
        )
    return CheckResult("Strict-Transport-Security", True, 20, f"OK: {value}")


def check_csp(headers: Headers) -> CheckResult:
    value = _get(headers, "Content-Security-Policy")
    if value is None:
        return CheckResult(
            "Content-Security-Policy", False, 25,
            "Missing: no browser-side mitigation against XSS/injection.",
        )
    if "unsafe-inline" in value or "unsafe-eval" in value:
        return CheckResult(
            "Content-Security-Policy", False, 10,
            "Present but weakened by unsafe-inline/unsafe-eval.",
        )
    return CheckResult("Content-Security-Policy", True, 25, "OK")


def check_content_type_options(headers: Headers) -> CheckResult:
    value = _get(headers, "X-Content-Type-Options")
    if value is None or value.strip().lower() != "nosniff":
        return CheckResult(
            "X-Content-Type-Options", False, 10,
            "Missing 'nosniff': browsers may MIME-sniff responses.",
        )
    return CheckResult("X-Content-Type-Options", True, 10, "OK: nosniff")


def check_frame_options(headers: Headers) -> CheckResult:
    value = _get(headers, "X-Frame-Options")
    csp = _get(headers, "Content-Security-Policy") or ""
    if value is None and "frame-ancestors" not in csp:
        return CheckResult(
            "X-Frame-Options", False, 15,
            "Missing (and no CSP frame-ancestors): clickjacking possible.",
        )
    return CheckResult(
        "X-Frame-Options", True, 15,
        f"OK: {value or 'covered by CSP frame-ancestors'}",
    )


def check_referrer_policy(headers: Headers) -> CheckResult:
    value = _get(headers, "Referrer-Policy")
    if value is None:
        return CheckResult(
            "Referrer-Policy", False, 10,
            "Missing: full URLs may leak to third parties via Referer.",
        )
    return CheckResult("Referrer-Policy", True, 10, f"OK: {value}")


def check_permissions_policy(headers: Headers) -> CheckResult:
    value = _get(headers, "Permissions-Policy")
    if value is None:
        return CheckResult(
            "Permissions-Policy", False, 10,
            "Missing: no restriction on powerful APIs (camera, mic, geo).",
        )
    return CheckResult("Permissions-Policy", True, 10, "OK")


def check_server_leak(headers: Headers) -> CheckResult:
    leaks = [
        f"{name}: {_get(headers, name)}"
        for name in ("Server", "X-Powered-By", "X-AspNet-Version")
        if _get(headers, name)
    ]
    if leaks:
        return CheckResult(
            "Version disclosure", False, 10,
            "Headers reveal software/versions: " + "; ".join(leaks),
        )
    return CheckResult("Version disclosure", True, 10, "OK: nothing leaked")


ALL_CHECKS: list[Callable[[Headers], CheckResult]] = [
    check_hsts,
    check_csp,
    check_content_type_options,
    check_frame_options,
    check_referrer_policy,
    check_permissions_policy,
    check_server_leak,
]


@dataclass
class Audit:
    url: str
    results: list[CheckResult]
    score: int
    grade: str


def grade_from_score(score: int) -> str:
    for threshold, grade in ((90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= threshold:
            return grade
    return "F"


def audit_headers(url: str, headers: Headers) -> Audit:
    results = [check(headers) for check in ALL_CHECKS]
    score = 100
    for result in results:
        if not result.passed:
            score -= result.weight
    score = max(0, score)
    return Audit(url=url, results=results, score=score, grade=grade_from_score(score))
