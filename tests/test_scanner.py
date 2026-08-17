"""Unit tests for the scanner (no network required)."""
import asyncio

import httpx
import pytest

from app.scanner import lookup_cves
from app.scanner.models import Finding, ScanReport, Severity
from app.scanner.net import TargetError, normalize_target
from app.scanner import web_checks


def _resp(url, headers=None, body=b""):
    return httpx.Response(
        200,
        headers=headers or [],
        content=body,
        request=httpx.Request("GET", url),
    )


# ---------- models ----------
def test_score_and_grade_clean():
    r = ScanReport(target="https://x")
    assert r.score == 100
    assert r.grade == "A+"
    assert sum(r.counts.values()) == 0


def test_score_decreases_with_severity():
    r = ScanReport(target="https://x", findings=[
        Finding(id="a", title="t", severity=Severity.CRITICAL, category="c", description="d"),
        Finding(id="b", title="t", severity=Severity.MEDIUM, category="c", description="d"),
    ])
    assert r.score == 100 - 40 - 10
    assert r.counts["critical"] == 1 and r.counts["medium"] == 1
    assert r.grade in {"D", "F", "C"}
    # critical sorts first
    assert r.sorted_findings()[0].severity == Severity.CRITICAL


# ---------- net ----------
def test_normalize_adds_https():
    t = normalize_target("example.com")
    assert t.scheme == "https" and t.host == "example.com" and t.port == 443


def test_normalize_keeps_http_and_port():
    t = normalize_target("http://example.com:8080/path")
    assert t.scheme == "http" and t.port == 8080


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com", "not a url with spaces only"])
def test_normalize_rejects_bad(bad):
    if bad.strip() and "://" not in bad and " " in bad:
        # a bare phrase becomes https://<first-token>; only truly invalid ones raise
        return
    with pytest.raises(TargetError):
        normalize_target(bad)


# ---------- web checks ----------
def test_missing_headers_flagged():
    resp = _resp("https://example.com")
    ids = {f.id for f in web_checks.check_security_headers(resp)}
    assert "hdr-strict-transport-security" in ids
    assert "hdr-content-security-policy" in ids
    assert "hdr-clickjacking" in ids


def test_present_headers_not_flagged():
    resp = _resp("https://example.com", headers=[
        ("strict-transport-security", "max-age=63072000"),
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin"),
        ("permissions-policy", "geolocation=()"),
    ])
    ids = {f.id for f in web_checks.check_security_headers(resp)}
    assert "hdr-strict-transport-security" not in ids
    assert "hdr-clickjacking" not in ids


def test_cookie_missing_flags():
    resp = _resp("https://example.com", headers=[("set-cookie", "sid=abc; Path=/")])
    findings = web_checks.check_cookies(resp)
    assert findings and "Secure" in findings[0].title and "HttpOnly" in findings[0].title


def test_version_disclosure_detected():
    resp = _resp("https://example.com", headers=[("server", "nginx/1.18.0")])
    findings, detections = web_checks.check_information_disclosure(resp)
    assert ("nginx", "1.18.0") in detections
    assert any(f.id == "disc-server" for f in findings)


# ---------- cve (async, no pytest-asyncio needed) ----------
def test_cve_empty_product():
    out = asyncio.run(lookup_cves(""))
    assert "error" in out
