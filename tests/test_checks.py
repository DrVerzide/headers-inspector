from headers_inspector.checks import (
    audit_headers,
    check_csp,
    check_frame_options,
    check_hsts,
    check_server_leak,
    grade_from_score,
)

HARDENED = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=()",
}


class TestIndividualChecks:
    def test_hsts_missing_fails(self):
        assert not check_hsts({}).passed

    def test_hsts_without_max_age_fails(self):
        result = check_hsts({"Strict-Transport-Security": "includeSubDomains"})
        assert not result.passed

    def test_hsts_valid_passes(self):
        assert check_hsts({"Strict-Transport-Security": "max-age=31536000"}).passed

    def test_header_lookup_is_case_insensitive(self):
        assert check_hsts({"strict-transport-security": "max-age=1"}).passed

    def test_csp_with_unsafe_inline_fails(self):
        result = check_csp(
            {"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}
        )
        assert not result.passed

    def test_frame_options_covered_by_csp(self):
        result = check_frame_options(
            {"Content-Security-Policy": "frame-ancestors 'none'"}
        )
        assert result.passed

    def test_server_leak_detected(self):
        result = check_server_leak({"Server": "Apache/2.4.41 (Ubuntu)"})
        assert not result.passed
        assert "Apache" in result.message


class TestAudit:
    def test_hardened_site_gets_a(self):
        audit = audit_headers("https://example.com", HARDENED)
        assert audit.grade == "A"
        assert audit.score == 100

    def test_bare_site_gets_f(self):
        audit = audit_headers("https://example.com", {})
        assert audit.grade == "F"
        assert audit.score <= 10

    def test_partial_site_gets_middle_grade(self):
        partial = {
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
        audit = audit_headers("https://example.com", partial)
        assert audit.grade in ("B", "C", "D")

    def test_score_never_negative(self):
        audit = audit_headers("https://example.com", {"Server": "IIS/6.0"})
        assert audit.score >= 0


def test_grade_boundaries():
    assert grade_from_score(100) == "A"
    assert grade_from_score(90) == "A"
    assert grade_from_score(89) == "B"
    assert grade_from_score(60) == "C"
    assert grade_from_score(0) == "F"
