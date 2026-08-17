"""Self-contained security utilities, exposed to the AI as tools.

All defensive / non-destructive: password analysis (with breach check via the
HaveIBeenPwned k-anonymity API — only a SHA-1 prefix leaves the machine), a strong
password generator, hashing, JWT decoding, and IP reputation/geolocation.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import math
import re
import secrets
import string
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit

import httpx

COMMON = {
    "password", "123456", "12345678", "qwerty", "admin", "letmein", "welcome",
    "iloveyou", "111111", "123123", "abc123", "000000", "root", "toor", "passw0rd",
}

PHISHING_BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com"},
    "google": {"google.com", "gmail.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "icloud": {"icloud.com", "apple.com"},
}
SHORTENER_DOMAINS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
    "rebrand.ly", "lnkd.in", "buff.ly", "s.id", "rb.gy", "shorturl.at",
    "tiny.cc", "bitly.com", "trib.al", "x.co",
}
RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js", ".jse",
    ".wsf", ".msi", ".apk", ".iso", ".img", ".hta", ".lnk", ".ps1",
}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}
CREDENTIAL_WORDS = {
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "password", "wallet", "billing", "invoice", "support", "recovery", "otp",
    "session",
}
_HOMOGLYPH_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "$": "s", "@": "a",
})


def _humantime(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    for unit, sec in (("years", 31536000), ("days", 86400),
                      ("hours", 3600), ("minutes", 60)):
        if seconds >= sec:
            return f"~{round(seconds / sec):,} {unit}"
    return f"~{round(seconds)} seconds"


def _pwned_count(pw: str) -> int:
    """How many breaches this password appears in (-1 = couldn't check)."""
    if not pw:
        return 0
    sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = httpx.get(f"https://api.pwnedpasswords.com/range/{prefix}",
                      timeout=8, headers={"User-Agent": "Talos-Security"})
        for line in r.text.splitlines():
            h, _, count = line.partition(":")
            if h.strip() == suffix:
                return int(count)
        return 0
    except Exception:  # noqa: BLE001
        return -1


def check_password_strength(password: str) -> dict:
    pw = password or ""
    n = len(pw)
    pool = ((26 if re.search(r"[a-z]", pw) else 0) +
            (26 if re.search(r"[A-Z]", pw) else 0) +
            (10 if re.search(r"\d", pw) else 0) +
            (33 if re.search(r"[^\w]", pw) else 0))
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]"))
    entropy = round(n * math.log2(pool), 1) if pool else 0.0

    try:
        guesses = pool ** min(n, 80) if pool else 0
        crack = _humantime(guesses / 1e10) if pool else "instantly"
    except OverflowError:
        crack = "longer than the age of the universe"

    issues = []
    if n < 12:
        issues.append("Too short — use at least 12 characters.")
    if classes < 3:
        issues.append("Mix uppercase, lowercase, digits and symbols.")
    if pw.lower() in COMMON:
        issues.append("This is one of the most common passwords.")
    if re.search(r"(.)\1\1", pw):
        issues.append("Avoid 3+ repeated characters in a row.")
    pwned = _pwned_count(pw)
    if pwned > 0:
        issues.append(f"Found in {pwned:,} known data breaches — do not use it.")

    label = ("very weak" if entropy < 28 else "weak" if entropy < 40
             else "fair" if entropy < 60 else "strong" if entropy < 100 else "very strong")
    return {
        "length": n,
        "entropy_bits": entropy,
        "score": min(100, int(entropy / 1.28)),
        "strength": label,
        "char_classes": classes,
        "crack_time_offline_fast_hardware": crack,
        "pwned_count": pwned,
        "issues": issues or ["Looks solid — strong and not seen in breaches."],
    }


def generate_password(length: int = 20, symbols: bool = True) -> dict:
    length = max(8, min(128, int(length or 20)))
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{}?" if symbols else "")
    pw = "".join(secrets.choice(alphabet) for _ in range(length))
    s = check_password_strength(pw)
    return {"password": pw, "length": length, "entropy_bits": s["entropy_bits"],
            "strength": s["strength"]}


def hash_text(text: str, algo: str = "sha256") -> dict:
    data = (text or "").encode()
    out = {a: hashlib.new(a, data).hexdigest() for a in ("md5", "sha1", "sha256", "sha512")}
    algo = (algo or "sha256").lower()
    return {"input_length": len(text or ""), "algorithm": algo,
            "hash": out.get(algo, out["sha256"]), "all": out}


def decode_jwt(token: str) -> dict:
    parts = (token or "").strip().split(".")
    if len(parts) < 2:
        return {"error": "Not a JWT — expected header.payload.signature."}

    def _dec(seg: str):
        seg += "=" * (-len(seg) % 4)
        try:
            return json.loads(base64.urlsafe_b64decode(seg))
        except Exception:  # noqa: BLE001
            return None

    return {"header": _dec(parts[0]), "payload": _dec(parts[1]),
            "signature_present": len(parts) >= 3 and bool(parts[2]),
            "note": "Signature is NOT verified — this is decode-only."}


def _registrable_domain(host: str) -> str:
    labels = [x for x in (host or "").strip(".").lower().split(".") if x]
    if len(labels) < 2:
        return host.lower()
    if len(labels) >= 3 and labels[-2] in {"co", "com", "net", "org", "gov", "ac"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _root_label(host: str) -> str:
    reg = _registrable_domain(host)
    return reg.split(".", 1)[0]


def _skeleton(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (text or "").lower().translate(_HOMOGLYPH_MAP))


def _edit_distance(a: str, b: str, cap: int = 3) -> int:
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


def _add_signal(reasons: list[str], seen: set[str], reason: str) -> None:
    if reason not in seen:
        reasons.append(reason)
        seen.add(reason)


def _verdict_from_score(score: int) -> tuple[str, str, bool, str]:
    risk_level = "high" if score >= 60 else "medium" if score >= 30 else "low" if score >= 12 else "minimal"
    verdicts = {
        "minimal": (
            "looks safe",
            True,
            "I do not see common phishing indicators in this link.",
        ),
        "low": (
            "probably safe",
            True,
            "Only minor risk signals were found. Still make sure you trust the sender.",
        ),
        "medium": (
            "suspicious",
            False,
            "This link has multiple phishing-style warning signs.",
        ),
        "high": (
            "likely phishing",
            False,
            "This link strongly resembles a phishing or credential-harvesting URL.",
        ),
    }
    verdict, is_safe, explanation = verdicts[risk_level]
    return risk_level, verdict, is_safe, explanation


def _recommendations(is_safe: bool) -> list[str]:
    if not is_safe:
        return [
            "Do not open it from the message.",
            "Do not enter passwords, OTPs, card details, or recovery codes.",
            "Visit the real site by typing its known address manually or using a saved bookmark.",
            "Report the message to your email, SMS, or workplace security team if it was unsolicited.",
        ]
    return [
        "Open it only if you expected it and trust the sender.",
        "Check the browser address bar before entering any personal information.",
        "When in doubt, type the official site address manually instead of using the link.",
    ]


def _finalize_phishing(scored: dict) -> dict:
    score = max(0, min(100, int(scored.get("risk_score") or 0)))
    risk_level, verdict, is_safe, explanation = _verdict_from_score(score)
    return {
        **scored,
        "risk_score": score,
        "risk_level": risk_level,
        "verdict": verdict,
        "is_safe": is_safe,
        "explanation": explanation,
        "recommendations": _recommendations(is_safe),
        "summary": f"{verdict.title()} - {score}/100 risk",
    }


def _add_deep_offline_signals(scored: dict) -> dict:
    from app.phishing_model import predict_phishing_url

    raw = scored.get("url") or ""
    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower().strip(".")
    try:
        ipaddress.ip_address(host)
        host_is_ip = True
    except ValueError:
        host_is_ip = False
    reg_domain = None if host_is_ip else (scored.get("registrable_domain") or _registrable_domain(host))
    root = host if host_is_ip else _root_label(host)
    root_skel = _skeleton(root)
    host_skel = _skeleton(host)
    decoded = unquote(raw)
    reasons = list(scored.get("reasons") or [])
    seen = set(reasons)
    score = int(scored.get("risk_score") or 0)

    def flag(points: int, reason: str) -> None:
        nonlocal score
        if reason not in seen:
            score += points
            _add_signal(reasons, seen, reason)

    if parsed.scheme != "https":
        flag(12, "Link does not use HTTPS, so traffic or the page could be tampered with.")

    if host in SHORTENER_DOMAINS or reg_domain in SHORTENER_DOMAINS:
        flag(30, "URL shortener hides the final destination until you click.")

    path_lower = (parsed.path or "").lower()
    for ext in RISKY_EXTENSIONS:
        if path_lower.endswith(ext):
            flag(28, f"Link points directly to a high-risk file type ({ext}).")
            break
    else:
        for ext in ARCHIVE_EXTENSIONS:
            if path_lower.endswith(ext):
                flag(12, f"Link points to an archive file ({ext}); treat unexpected downloads carefully.")
                break

    if raw.count("%") >= 2 or decoded != raw:
        flag(8, "URL contains percent-encoded characters that can hide the real destination.")
        if re.search(r"https?://", decoded, re.I):
            flag(15, "Decoded URL text contains another URL, a common obfuscation trick.")

    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    query_keys = {k.lower() for k, _ in query_pairs}
    sensitive_keys = query_keys & {"token", "password", "pass", "otp", "code", "session", "login", "email", "redirect", "url", "next", "return"}
    if sensitive_keys:
        flag(10, "Query string contains credential/session/redirect-style parameters.")

    text_blob = f"{host} {parsed.path} {parsed.query}".lower()
    word_hits = sorted(w for w in CREDENTIAL_WORDS if w in text_blob)
    if len(word_hits) >= 3:
        flag(10, "Several credential/urgency words appear in the URL: " + ", ".join(word_hits[:5]) + ".")

    if root.count("-") >= 2:
        flag(8, "Registered domain uses multiple hyphens, often seen in disposable lure domains.")

    if sum(ch.isdigit() for ch in root) >= 2:
        flag(8, "Registered domain contains several digits, which is common in look-alike domains.")

    for brand, official_domains in PHISHING_BRANDS.items():
        official = reg_domain in official_domains
        brand_skel = _skeleton(brand)
        if not official and brand in root_skel and root_skel != brand_skel:
            flag(32, f"Registered domain appears to impersonate '{brand}' but is actually '{reg_domain}'.")
            break
        if not official and 4 <= len(root_skel) <= len(brand_skel) + 6 and _edit_distance(root_skel, brand_skel, cap=2) <= 2:
            flag(22, f"Registered domain is very close to '{brand}' but not an official domain.")
            break
        if not official and brand_skel in host_skel and reg_domain not in official_domains:
            if brand not in root_skel:
                flag(16, f"Brand '{brand}' appears in the host but the real domain is '{reg_domain}'.")
                break

    ml = predict_phishing_url(raw)
    scored["small_model"] = ml
    probability = ml.get("phishing_probability") if ml.get("available") else None
    if isinstance(probability, (float, int)):
        pct = round(float(probability) * 100)
        if probability >= 0.85:
            flag(24, f"Small local model predicts phishing with {pct}% confidence.")
        elif probability >= 0.70:
            flag(16, f"Small local model sees a phishing-like URL pattern ({pct}% confidence).")
        elif probability >= 0.55:
            flag(8, f"Small local model is mildly suspicious ({pct}% phishing probability).")
        elif probability <= 0.18 and score < 20:
            scored["model_reassurance"] = f"Small local model sees a low phishing probability ({pct}%)."

    scored["risk_score"] = max(0, min(100, score))
    if len(reasons) > 1:
        reasons = [r for r in reasons if not r.startswith("No common phishing indicators")]
    scored["reasons"] = reasons or ["No common phishing indicators detected."]
    scored["registrable_domain"] = reg_domain
    scored["analysis_depth"] = "offline"
    return scored


def analyze_phishing_link(url: str) -> dict:
    """Offline phishing-link risk analysis with a user-friendly verdict."""
    from app.sectools.osint import phishing_url_score

    scored = phishing_url_score(url)
    if scored.get("error"):
        return scored
    return _finalize_phishing(_add_deep_offline_signals(scored))


def _clean_target(raw: str) -> str:
    """Pull a bare host/IP out of whatever the user typed — a full URL, host:port,
    user@host, [IPv6], trailing path/query, etc."""
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" in s:                       # full URL -> take the host
        u = urlsplit(s)
        s = u.netloc or u.path
    s = s.split("@")[-1]                  # drop user:pass@
    s = s.split("/")[0].split("?")[0].split("#")[0].strip()
    if s.startswith("["):                # [IPv6] or [IPv6]:port
        return s[1:].split("]")[0].strip()
    if s.count(":") == 1 and s.rsplit(":", 1)[1].isdigit():   # host:port (not IPv6)
        s = s.rsplit(":", 1)[0]
    return s.strip().rstrip(".")


async def _resolve(host: str) -> str | None:
    """Resolve a hostname to an IP without blocking the event loop."""
    try:
        infos = await asyncio.get_event_loop().getaddrinfo(host, None)
        return infos[0][4][0]
    except Exception:  # noqa: BLE001
        return None


def _is_private_or_reserved_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
        return (addr.is_private or addr.is_loopback or addr.is_reserved
                or addr.is_link_local or addr.is_multicast or addr.is_unspecified)
    except ValueError:
        return False


def _extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    if not m:
        return ""
    title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(1))).strip()
    return title[:160]


def _host_from_url(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").lower().strip(".")
    except Exception:  # noqa: BLE001
        return ""


async def analyze_phishing_link_deep(url: str) -> dict:
    """Phishing-link analysis with offline scoring plus safe live inspection."""
    result = analyze_phishing_link(url)
    if result.get("error"):
        return result

    raw = result.get("url") or ""
    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return result

    host = parsed.hostname.lower().strip(".")
    resolved_ip = host if _is_private_or_reserved_ip(host) else await _resolve(host)
    live = {
        "attempted": False,
        "reachable": False,
        "skipped": None,
        "resolved_ip": resolved_ip,
    }
    if host in {"localhost"} or host.endswith(".local") or (resolved_ip and _is_private_or_reserved_ip(resolved_ip)):
        live["skipped"] = "Skipped live fetch for a private, local, or reserved host."
        result["live_checks"] = live
        result["analysis_depth"] = "offline-private-host"
        return result

    fetch_url = raw if "://" in raw else "http://" + raw
    live["attempted"] = True
    added_reasons = set(result.get("reasons") or [])
    score = int(result.get("risk_score") or 0)

    def flag(points: int, reason: str) -> None:
        nonlocal score
        if reason not in added_reasons:
            score += points
            _add_signal(result["reasons"], added_reasons, reason)

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(8.0, connect=5.0),
            follow_redirects=True,
            max_redirects=6,
            verify=False,
            headers={
                "User-Agent": "Talos-Phishing-Link-Analyzer/1.0",
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            },
        ) as client:
            resp = await client.get(fetch_url)
    except Exception as exc:  # noqa: BLE001
        live["error"] = f"{type(exc).__name__}: {exc}"
        live["note"] = "Live fetch failed; verdict is based on offline URL heuristics."
        result["live_checks"] = live
        result["analysis_depth"] = "offline-live-unreachable"
        return _finalize_phishing(result)

    final_url = str(resp.url)
    final_host = _host_from_url(final_url)
    redirects = [str(r.url) for r in resp.history]
    ctype = (resp.headers.get("content-type") or "").split(";", 1)[0].lower()
    html = resp.text[:200000] if "html" in ctype or "text/" in ctype else ""
    title = _extract_title(html)
    form_count = len(re.findall(r"<form\b", html, re.I))
    password_inputs = len(re.findall(r"<input\b[^>]*type=[\"']?password", html, re.I))
    has_credential_form = password_inputs > 0
    cross_host_forms = 0
    for action in re.findall(r"<form\b[^>]*\baction=[\"']([^\"']+)", html, re.I):
        action_host = _host_from_url(urljoin(final_url, action))
        if action_host and final_host and action_host != final_host:
            cross_host_forms += 1

    live.update({
        "reachable": True,
        "status_code": resp.status_code,
        "final_url": final_url,
        "final_host": final_host,
        "redirect_count": len(redirects),
        "redirect_chain": redirects[-6:],
        "content_type": ctype,
        "title": title,
        "form_count": form_count,
        "password_inputs": password_inputs,
        "cross_host_forms": cross_host_forms,
    })

    if final_host and final_host != host:
        points = 20 if host in SHORTENER_DOMAINS or _registrable_domain(host) in SHORTENER_DOMAINS else 10
        flag(points, f"Live check redirects from '{host}' to '{final_host}'.")
    if str(resp.url).lower().startswith("http://"):
        flag(12, "Final page is served over HTTP instead of HTTPS.")
    if has_credential_form:
        flag(25, "Live page contains a password field, so it can collect credentials.")
    if cross_host_forms:
        flag(16, "A form submits to a different host than the page shown in the address bar.")
    if ctype in {"application/octet-stream", "application/x-msdownload"}:
        flag(20, f"Live response is a download-like content type ({ctype}).")

    lower_page = f"{title} {html[:50000]}".lower()
    reg_domain = result.get("registrable_domain") or _registrable_domain(final_host or host)
    for brand, official_domains in PHISHING_BRANDS.items():
        if reg_domain not in official_domains and brand in lower_page:
            flag(12, f"Live page mentions '{brand}' while the real domain is '{reg_domain}'.")
            break

    result["risk_score"] = max(0, min(100, score))
    result["live_checks"] = live
    result["analysis_depth"] = "offline-plus-live"
    result["note"] = "Heuristic scoring plus non-destructive live inspection; not a definitive verdict."
    return _finalize_phishing(result)


async def lookup_ip(ip: str) -> dict:
    target = _clean_target(ip)
    if not target:
        return {"error": "Enter an IP address or domain — e.g. 8.8.8.8 or example.com."}
    if " " in target or len(target) > 253 or not re.match(r"^[A-Za-z0-9.:_-]+$", target):
        return {"error": f"'{(ip or '').strip()}' isn't a valid IP or domain.", "ip": target}
    # Private / loopback / reserved addresses have no public geolocation — answer locally.
    is_ip = True
    try:
        addr = ipaddress.ip_address(target)
        if (addr.is_private or addr.is_loopback or addr.is_reserved
                or addr.is_link_local or addr.is_multicast or addr.is_unspecified):
            return {"ip": target,
                    "note": "Private / loopback / reserved address — public geolocation "
                            "isn't available (it only works for routable public IPs)."}
    except ValueError:
        is_ip = False  # a hostname

    errors = []
    async with httpx.AsyncClient(timeout=10, headers={"User-Agent": "Talos-Security/1.0"}) as c:
        ipx = target if is_ip else (await _resolve(target) or "")   # the IP-only providers need an IP

        async def via_ipapi_com():   # richest: proxy/VPN + datacenter + reverse DNS; resolves domains itself
            d = (await c.get("http://ip-api.com/json/" + quote(target, safe="") +
                 "?fields=status,message,country,regionName,city,isp,org,as,reverse,proxy,hosting,query")).json()
            if d.get("status") != "success":
                return None
            return {"ip": d.get("query"), "country": d.get("country"), "region": d.get("regionName"),
                    "city": d.get("city"), "isp": d.get("isp"), "org": d.get("org"), "asn": d.get("as"),
                    "reverse_dns": d.get("reverse"), "is_proxy_or_vpn": d.get("proxy"),
                    "is_hosting_datacenter": d.get("hosting"), "source": "ip-api.com"}

        async def via_ipwhois():     # HTTPS, rich geo + isp/org/asn
            d = (await c.get("https://ipwhois.app/json/" + quote(ipx, safe=""))).json()
            if not d.get("success"):
                return None
            return {"ip": d.get("ip"), "country": d.get("country"), "region": d.get("region"),
                    "city": d.get("city"), "isp": d.get("isp") or d.get("org"), "org": d.get("org"),
                    "asn": d.get("asn"), "reverse_dns": None, "is_proxy_or_vpn": None,
                    "is_hosting_datacenter": None, "source": "ipwhois.app"}

        async def via_ipapi_co():    # HTTPS, geo + org + ASN
            d = (await c.get("https://ipapi.co/" + quote(ipx, safe="") + "/json/")).json()
            if d.get("error"):
                return None
            return {"ip": d.get("ip") or ipx, "country": d.get("country_name"), "region": d.get("region"),
                    "city": d.get("city"), "isp": d.get("org"), "org": d.get("org"), "asn": d.get("asn"),
                    "reverse_dns": None, "is_proxy_or_vpn": None, "is_hosting_datacenter": None,
                    "source": "ipapi.co"}

        async def via_ipinfo():      # HTTPS, geo + reverse DNS (hostname); org = "AS#### Name"
            d = (await c.get("https://ipinfo.io/" + quote(ipx, safe="") + "/json")).json()
            if d.get("error") or not d.get("ip"):
                return None
            m = re.match(r"^(AS\d+)\s+(.*)$", d.get("org") or "")
            return {"ip": d.get("ip"), "country": d.get("country"), "region": d.get("region"),
                    "city": d.get("city"), "isp": (m.group(2) if m else (d.get("org") or None)),
                    "org": (m.group(2) if m else d.get("org")), "asn": (m.group(1) if m else None),
                    "reverse_dns": d.get("hostname"), "is_proxy_or_vpn": None,
                    "is_hosting_datacenter": None, "source": "ipinfo.io"}

        providers = [("ip-api.com", via_ipapi_com)]
        if ipx:
            providers += [("ipwhois.app", via_ipwhois), ("ipapi.co", via_ipapi_co), ("ipinfo.io", via_ipinfo)]
        for name, fn in providers:
            try:
                res = await fn()
                if res:
                    return res
                errors.append(name + ": no data")
            except Exception as e:  # noqa: BLE001
                errors.append(name + ": " + type(e).__name__)
    return {"error": f"Couldn't geolocate '{target}' — all lookup providers failed ({'; '.join(errors)}).",
            "ip": target}
