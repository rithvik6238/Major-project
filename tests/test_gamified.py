"""Tests for the gamified features — password roast + internet weather (no network)."""
import asyncio

import app.secutils as secutils
from app.main import _fallback_roast, api_intel_weather


def test_password_strength_fields(monkeypatch):
    monkeypatch.setattr(secutils, "_pwned_count", lambda pw: 0)  # keep it offline
    weak = secutils.check_password_strength("abc")
    strong = secutils.check_password_strength("Tr0ub4dour&3xtr4-L0ng-Phr4se!")
    assert weak["strength"] in ("very weak", "weak")
    assert strong["entropy_bits"] > weak["entropy_bits"]
    for k in ("length", "entropy_bits", "score", "strength", "char_classes", "issues"):
        assert k in weak


def test_fallback_roast_tiers():
    weak = _fallback_roast({"entropy_bits": 10, "pwned_count": 0})
    strong = _fallback_roast({"entropy_bits": 120, "pwned_count": 0})
    breached = _fallback_roast({"entropy_bits": 50, "pwned_count": 42000})
    assert weak and strong and breached
    assert weak != strong
    assert "breach" in breached.lower()


def test_intel_weather_shape(monkeypatch):
    # Avoid the network: feed a fake KEV catalog into the threat-feeds module.
    from app.scanner import threatfeeds

    async def fake_kev():
        return {
            "CVE-2024-0001": {"vendor": "ACME", "product": "Widget", "name": "RCE",
                              "date_added": "2024-05-01", "ransomware": "Known"},
            "CVE-2024-0002": {"vendor": "ACME", "product": "Gadget", "name": "LPE",
                              "date_added": "2024-04-01", "ransomware": "Unknown"},
        }
    monkeypatch.setattr(threatfeeds, "kev_catalog", fake_kev)
    out = asyncio.run(api_intel_weather())
    assert out["kev_total"] == 2
    assert out["ransomware_linked"] == 1            # only the "Known" one counts
    assert out["level"] in ("clear", "cloudy", "stormy")
    assert out["recent"][0]["cve"] == "CVE-2024-0001"   # sorted by date desc
    assert out["forecast"]
