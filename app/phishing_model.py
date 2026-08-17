"""Small local phishing URL classifier.

This is intentionally tiny: it trains a logistic-regression model on embedded
example URLs and URL-shape features at process startup. It never calls external
services and never fetches the target.
"""
from __future__ import annotations

import ipaddress
import math
import re
from functools import lru_cache
from urllib.parse import parse_qsl, unquote, urlsplit

BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "google": {"google.com", "gmail.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
}
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
    "rebrand.ly", "lnkd.in", "buff.ly", "rb.gy", "shorturl.at", "tiny.cc",
}
SUSPICIOUS_TLDS = {"tk", "top", "xyz", "click", "loan", "gq", "cf", "ml", "work", "zip", "mov"}
RISKY_EXTS = {".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".msi", ".apk", ".hta", ".ps1"}
CRED_WORDS = {
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "password", "wallet", "billing", "recovery", "otp", "session",
}
FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "dot_count", "hyphen_count", "digit_count",
    "subdomain_depth", "query_param_count", "has_at", "uses_http", "host_is_ip",
    "is_shortener", "suspicious_tld", "risky_extension", "encoded_chars",
    "credential_word_count", "brand_impersonation", "host_entropy",
]


def _registrable_domain(host: str) -> str:
    labels = [x for x in (host or "").strip(".").lower().split(".") if x]
    if len(labels) < 2:
        return host.lower()
    if len(labels) >= 3 and labels[-2] in {"co", "com", "net", "org", "gov", "ac"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return round(-sum((text.count(ch) / total) * math.log2(text.count(ch) / total)
                      for ch in set(text)), 3)


def _brand_impersonation(host: str) -> int:
    reg = _registrable_domain(host)
    root = reg.split(".", 1)[0]
    compact_host = re.sub(r"[^a-z0-9]+", "", host.lower())
    compact_root = re.sub(r"[^a-z0-9]+", "", root.lower())
    for brand, official in BRANDS.items():
        if reg in official:
            continue
        if brand in compact_host:
            return 1
        if len(compact_root) >= 4 and _levenshtein(compact_root, brand, 2) <= 2:
            return 1
    return 0


def _levenshtein(a: str, b: str, cap: int = 2) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        row = [i]
        best = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost)
            row.append(val)
            best = min(best, val)
        if best > cap:
            return cap + 1
        prev = row
    return prev[-1]


def extract_features(url: str) -> dict:
    raw = (url or "").strip()
    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower().strip(".")
    reg = _registrable_domain(host)
    labels = [x for x in host.split(".") if x]
    try:
        ipaddress.ip_address(host)
        host_is_ip = 1
    except ValueError:
        host_is_ip = 0
    path = parsed.path or ""
    query = parsed.query or ""
    text_blob = f"{host} {path} {query}".lower()
    tld = labels[-1] if len(labels) >= 2 and not host_is_ip else ""
    path_lower = path.lower()
    feats = {
        "url_len": min(len(raw), 500),
        "host_len": min(len(host), 253),
        "path_len": min(len(path), 300),
        "dot_count": raw.count("."),
        "hyphen_count": host.count("-"),
        "digit_count": sum(ch.isdigit() for ch in raw),
        "subdomain_depth": max(0, len(labels) - 2) if not host_is_ip else 0,
        "query_param_count": len(parse_qsl(query, keep_blank_values=True)),
        "has_at": int("@" in raw.split("?", 1)[0]),
        "uses_http": int(parsed.scheme != "https"),
        "host_is_ip": host_is_ip,
        "is_shortener": int(host in SHORTENERS or reg in SHORTENERS),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "risky_extension": int(any(path_lower.endswith(ext) for ext in RISKY_EXTS)),
        "encoded_chars": int(unquote(raw) != raw or raw.count("%") >= 2),
        "credential_word_count": sum(1 for word in CRED_WORDS if word in text_blob),
        "brand_impersonation": _brand_impersonation(host),
        "host_entropy": _entropy(host),
    }
    return feats


def _vector(url: str) -> list[float]:
    feats = extract_features(url)
    return [float(feats[name]) for name in FEATURE_NAMES]


@lru_cache(maxsize=1)
def _model():
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    benign = [
        "https://example.com/docs",
        "https://paypal.com/signin",
        "https://www.paypal.com/myaccount/security",
        "https://apple.com/support",
        "https://login.microsoftonline.com/",
        "https://accounts.google.com/signin",
        "https://amazon.com/gp/css/homepage.html",
        "https://netflix.com/login",
        "https://github.com/login",
        "https://bankofamerica.com/",
        "https://chase.com/personal/for-you-login",
        "https://coinbase.com/signin",
        "https://binance.com/en/login",
        "https://www.instagram.com/accounts/login/",
        "https://outlook.live.com/mail/",
        "https://docs.python.org/3/",
        "https://www.wikipedia.org/",
        "https://cloudflare.com/learning/",
        "https://openai.com/",
        "https://www.microsoft.com/en-us/security",
    ]
    phishing = [
        "http://198.51.100.23/paypal/login",
        "https://paypa1-login.verify-account.example.tk/secure",
        "https://paypal-login-security.com/session",
        "https://appleid-verify-login.top/account",
        "https://microsoft-office365-secure-login.xyz/verify",
        "https://google-account-recovery.com/password",
        "https://amazon-billing-update.click/login",
        "https://netflix-payment-confirm.gq/update",
        "https://facebook-security-alert.ml/signin",
        "https://instagram-verification-badge.cf/account",
        "https://coinbase-wallet-restore.work/seed",
        "https://binance-secure-wallet.zip/login",
        "https://bit.ly/urgent-account-verify",
        "http://example.com/invoice.exe?email=user@example.com",
        "https://example.com/redirect?url=https%3A%2F%2Fpaypal-login-security.com",
        "https://secure-login-paypal.com@evil.example/login",
        "https://icloud-support-verify.com/recovery",
        "https://whatsapp-web-confirmation.top/otp",
        "https://office365-password-reset.example.xyz/session",
        "http://update-account-security.com/download.apk",
    ]
    x = [_vector(u) for u in benign + phishing]
    y = [0] * len(benign) + [1] * len(phishing)
    return make_pipeline(
        StandardScaler(),
        LogisticRegression(max_iter=500, random_state=7, solver="liblinear"),
    ).fit(x, y)


def predict_phishing_url(url: str) -> dict:
    feats = extract_features(url)
    try:
        model = _model()
        probability = float(model.predict_proba([[float(feats[n]) for n in FEATURE_NAMES]])[0][1])
        prediction = "phishing" if probability >= 0.65 else "benign"
        return {
            "model": "tiny-url-logreg-v1",
            "available": True,
            "phishing_probability": round(probability, 4),
            "prediction": prediction,
            "features": feats,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "model": "tiny-url-logreg-v1",
            "available": False,
            "error": f"{type(exc).__name__}: {exc}",
            "features": feats,
        }
