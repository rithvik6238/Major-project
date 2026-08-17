"""Unit tests for brute-force analysis + AI tool plumbing (no network)."""
from app.ai.tools import TOOLS_SCHEMA, summarize_result
from app.bruteforce import analyze_log
from app.phishing_model import predict_phishing_url
from app.secutils import analyze_phishing_link, analyze_phishing_link_deep


def test_analyze_bundled_log():
    out = analyze_log("auth.log")
    assert "summary" in out
    assert out["summary"]["unique_ips"] > 0
    assert out["summary"]["attacks"] >= 1
    # results sorted by attempts desc
    attempts = [r["attempts"] for r in out["results"]]
    assert attempts == sorted(attempts, reverse=True)
    # captures targeted usernames
    assert any(r["targeted_usernames"] for r in out["results"])


def test_analyze_missing_file():
    out = analyze_log("does-not-exist.log")
    assert "error" in out


def test_tools_schema_shape():
    names = {t["function"]["name"] for t in TOOLS_SCHEMA}
    assert names == {"analyze_phishing_link", "scan_website", "lookup_cves", "analyze_auth_log",
                     "search_research", "generate_blocklist", "send_alert",
                     "check_password_strength", "generate_password", "hash_text",
                     "decode_jwt", "lookup_ip", "get_defense_status",
                     "list_security_tools", "run_security_tool",
                     "search_resources", "get_resource_page", "list_resources"}
    for t in TOOLS_SCHEMA:
        assert t["type"] == "function"
        assert "parameters" in t["function"]


def test_summarize_result_variants():
    assert "Grade" in summarize_result("scan_website", {"grade": "B", "score": 80, "findings": [1, 2]})
    assert "risk" in summarize_result("analyze_phishing_link", {"verdict": "suspicious", "risk_score": 45})
    assert "CVE" in summarize_result("lookup_cves", {"count": 3, "product": "nginx"})
    assert "attacking" in summarize_result(
        "analyze_auth_log", {"summary": {"attacks": 2, "suspicious": 1}})
    assert summarize_result("scan_website", {"error": "boom"}) == "boom"


def test_phishing_link_high_risk():
    out = analyze_phishing_link("https://paypa1-login.verify-account.example.tk/secure")
    assert out["is_safe"] is False
    assert out["risk_score"] >= 30
    assert out["verdict"] in {"suspicious", "likely phishing"}
    assert out["small_model"]["available"] is True
    assert out["small_model"]["prediction"] == "phishing"
    assert out["reasons"]


def test_phishing_link_minimal_risk():
    out = analyze_phishing_link("https://example.com/docs")
    assert out["is_safe"] is True
    assert out["risk_score"] < 30
    assert out["verdict"] in {"looks safe", "probably safe"}
    assert out["small_model"]["available"] is True


def test_phishing_link_brand_impersonation_domain():
    out = analyze_phishing_link("https://paypal-login-security.com/session")
    assert out["is_safe"] is False
    assert out["risk_score"] >= 30
    assert any("paypal" in r.lower() for r in out["reasons"])


def test_phishing_link_shortener_is_suspicious():
    out = analyze_phishing_link("https://bit.ly/urgent-account-verify")
    assert out["is_safe"] is False
    assert out["risk_score"] >= 30
    assert any("shortener" in r.lower() for r in out["reasons"])


def test_phishing_link_risky_download():
    out = analyze_phishing_link("http://example.com/invoice.exe?email=user@example.com")
    assert out["is_safe"] is False
    assert out["risk_score"] >= 30
    assert any(".exe" in r.lower() or "file type" in r.lower() for r in out["reasons"])


def test_phishing_link_deep_skips_private_host():
    out = __import__("asyncio").run(analyze_phishing_link_deep("http://127.0.0.1/login"))
    assert out["live_checks"]["attempted"] is False
    assert "private" in out["live_checks"]["skipped"].lower()


def test_tiny_phishing_model_predicts_patterns():
    phish = predict_phishing_url("https://paypal-login-security.com/session")
    benign = predict_phishing_url("https://example.com/docs")
    assert phish["available"] is True
    assert phish["phishing_probability"] > benign["phishing_probability"]
    assert phish["prediction"] == "phishing"


def test_defense_detects_and_blocks():
    from app import defense
    # exploitation signature from a non-trusted IP -> detected + auto-blocked
    hit = defense.check_request("203.0.113.50", "/.git/config", "", "curl")
    assert hit and hit["type"] == "sensitive-file probe"
    assert defense.is_blocked("203.0.113.50")
    # loopback is never blocked (the app can't lock itself out)
    assert defense.check_request("127.0.0.1", "/.git/config", "", "x") is None
    # brute force: the 5th failed login trips it
    for _ in range(4):
        assert not defense.record_login("203.0.113.51", "admin", False)["attack"]
    assert defense.record_login("203.0.113.51", "admin", False)["attack"]
    assert defense.is_blocked("203.0.113.51")
    # a successful login is never an attack
    assert defense.record_login("203.0.113.52", "user", True)["attack"] is False
    defense.unblock("203.0.113.50")
    defense.unblock("203.0.113.51")
