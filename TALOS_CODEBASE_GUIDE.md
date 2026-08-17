# Talos — AI Security Assistant: Complete Codebase Guide

> A study-and-present reference for the entire project. Version `1.0.0`.
> Read top-to-bottom to learn it; jump via the Table of Contents to present it.

---

## Table of Contents

1. [What Talos is (the elevator pitch)](#1-what-talos-is)
2. [High-level architecture](#2-high-level-architecture)
3. [Repository map](#3-repository-map)
4. [Configuration & secrets](#4-configuration--secrets)
5. [The web layer (FastAPI)](#5-the-web-layer-fastapi)
6. [The AI brain (multi-provider + agent loop + tools)](#6-the-ai-brain)
7. [Interactive generative widgets (the standout feature)](#7-interactive-generative-widgets)
8. [The website security scanner](#8-the-website-security-scanner)
9. [Vulnerability intelligence (NVD + KEV + EPSS + OSV)](#9-vulnerability-intelligence)
10. [The 89-tool security toolkit](#10-the-89-tool-security-toolkit)
11. [The self-defense engine](#11-the-self-defense-engine)
12. [The ML brute-force detector](#12-the-ml-brute-force-detector)
13. [Authentication & persistence (Firebase)](#13-authentication--persistence)
14. [Academic research module](#14-academic-research-module)
15. [The frontend UI](#15-the-frontend-ui)
16. [End-to-end walkthroughs](#16-end-to-end-walkthroughs)
17. [Setup & running](#17-setup--running)
18. [Security & safety posture](#18-security--safety-posture)
19. [Tech stack & dependencies](#19-tech-stack--dependencies)
20. [Glossary](#20-glossary)
21. [Presentation cheat-sheet](#21-presentation-cheat-sheet)

---

## 1. What Talos is

**Talos is a friendly AI security assistant** that helps everyday people — not just experts — understand and improve the security of their websites and servers. You chat with it in plain language; behind the scenes it can:

- **Scan a website** (non-destructively) and explain the findings with a letter grade and concrete fixes.
- **Look up real vulnerabilities (CVEs)** and rank them by real-world exploit risk.
- **Analyze server login logs** for brute-force attacks using machine learning.
- **Run 89 built-in security tools** (encoders, recon, web tests, OSINT, forensics, blue-team).
- **Teach** security and computer-science concepts — and, in "Learn" mode, **build live interactive visualizations on the fly** (Gemini-style playable widgets).
- **Defend itself** — a middleware layer detects and blocks attacks against the app in real time.

It is built to be **safe by design**: every action is read-only / non-destructive, it only assesses systems the user owns, and all secrets live in environment variables.

**Three pillars to remember for a presentation:**
1. **Conversational** — an AI agent that calls real tools, not a static dashboard.
2. **Comprehensive** — scanner + 89 tools + vuln intel + ML detector + research, all reachable by the AI.
3. **Self-aware & self-defending** — it watches its own traffic and blocks attackers live.

---

## 2. High-level architecture

```
                          ┌─────────────────────────────────────────────┐
                          │            BROWSER (web/ SPA)                 │
                          │  index.html · app.js · style.css · login.html │
                          │  Chat UI · Tools page · Research · Sidebar    │
                          └───────────────┬───────────────────────────────┘
                                          │  HTTPS (SSE for chat)
                                          ▼
        ┌──────────────────────────────────────────────────────────────────────┐
        │                        FastAPI app (app/main.py)                       │
        │  ┌────────────────────────────────────────────────────────────────┐  │
        │  │  defense_middleware  → blocks bad IPs & attack-shaped requests   │  │
        │  └────────────────────────────────────────────────────────────────┘  │
        │   Routes: /api/chat (SSE) · /api/scan · /api/tools · /api/research …   │
        └───────┬───────────────┬──────────────┬───────────────┬───────────────┘
                │               │              │               │
                ▼               ▼              ▼               ▼
        ┌──────────────┐ ┌────────────┐ ┌──────────────┐ ┌─────────────────┐
        │  AI agent    │ │  Scanner   │ │  sectools    │ │  defense /      │
        │  (app/ai/)   │ │ (scanner/) │ │  (89 tools)  │ │  bruteforce /   │
        │  loop+tools  │ │  grade A–F │ │  10 modules  │ │  alerts /       │
        └──────┬───────┘ └─────┬──────┘ └──────────────┘ │  mitigation     │
               │               │                          └─────────────────┘
        ┌──────▼───────┐ ┌─────▼─────────────────┐   ┌──────────────────────┐
        │ Cerebras →   │ │ NVD · CISA KEV · EPSS  │   │ Firebase Auth +      │
        │ Groq (LLMs)  │ │ OSV.dev (vuln intel)   │   │ Firestore (history)  │
        └──────────────┘ └───────────────────────┘   └──────────────────────┘
```

**Tech stack at a glance:**

| Layer | Technology |
|---|---|
| Web framework | FastAPI + Uvicorn (ASGI) |
| AI models | Cerebras `gpt-oss-120b` (primary) → Groq `openai/gpt-oss-120b` (failover), OpenAI-style function calling |
| Streaming | Server-Sent Events (SSE) |
| Auth & DB | Firebase Authentication + Cloud Firestore |
| HTTP client | `httpx` (async) |
| ML | scikit-learn (RandomForest + IsolationForest) via `joblib` |
| Crypto | `cryptography`, `passlib`, `bcrypt`, `argon2` |
| Frontend | Vanilla JS + `marked` + `DOMPurify` + `highlight.js` + Firebase web SDK |

**The request lifecycle (every request):**
1. Hits `defense_middleware` first → if the IP is blocked or the request looks like an attack (SQLi, XSS, path traversal, Log4Shell, scanner UA, flooding…), it's rejected with `403`.
2. Otherwise routed to the matching endpoint.
3. Chat requests stream back as SSE events; everything else returns JSON.

---

## 3. Repository map

```
AI_BruteForce_Detector/
├── run.py                      # dev entrypoint: uvicorn app.main:app (reload)
├── setup.ps1                   # one-shot Windows setup (venv + deps)
├── requirements.txt            # pinned Python dependencies
├── .env / .env.example         # secrets & tuning (gitignored)
├── key.json                    # Firebase service-account (Admin SDK)
├── firebase_web_config.json    # Firebase web config (public, for the browser)
│
├── app/                        # ── BACKEND ──
│   ├── __init__.py             # __version__ = "1.0.0"
│   ├── main.py                 # FastAPI app: all routes, middleware, admin auth
│   ├── config.py               # Settings (pydantic-settings, from .env)
│   ├── defense.py              # live self-defense engine (middleware brain)
│   ├── bruteforce.py           # ML auth-log analyzer (RandomForest + IsolationForest)
│   ├── alerts.py               # email (SMTP) + Slack alert channels
│   ├── mitigation.py           # firewall-rule (blocklist) generator
│   ├── secutils.py             # password/hash/JWT/IP helpers
│   ├── research.py             # OpenAlex / Semantic Scholar / CORE paper search
│   ├── auth.py                 # Firebase Admin: verify ID token → uid
│   ├── store.py                # Firestore: chats, messages, scan history
│   │
│   ├── ai/                     # the AI agent
│   │   ├── client.py           # multi-provider LLM client (Cerebras → Groq failover)
│   │   ├── agent.py            # the tool-calling loop, yields live events
│   │   ├── tools.py            # 14 model tools (schemas + dispatch + keyword search)
│   │   └── prompts.py          # system prompts (assistant + study) + widget guides
│   │
│   ├── scanner/                # website security scanner
│   │   ├── engine.py           # scan() orchestrator (concurrent checks)
│   │   ├── models.py           # ScanReport / Finding / Severity + scoring
│   │   ├── net.py              # URL normalization, IP resolve, httpx client
│   │   ├── tls_check.py        # TLS/cert inspection
│   │   ├── dns_check.py        # SPF / DMARC / CAA checks
│   │   ├── web_checks.py       # headers, cookies, exposed files, fingerprint
│   │   ├── cve.py              # NVD CVE lookup
│   │   └── threatfeeds.py      # CISA KEV + EPSS enrichment
│   │
│   └── sectools/               # 89-tool toolkit (10 category modules)
│       ├── __init__.py         # registry + catalog() + run() dispatcher
│       ├── encoding.py         # ciphers, encoders, hashing, TOTP
│       ├── network.py          # ports, DNS, WHOIS, ASN, TLS
│       ├── webapp.py           # headers, cookies, CORS, WAF, tech detect
│       ├── osint.py            # cert transparency, wayback, dorks, username enum
│       ├── forensics.py        # hash ID, entropy, strings, email headers, logs
│       ├── defensive.py        # ATT&CK, Sigma, firewall rules, incident reports
│       ├── binary.py           # real CLIs: nmap, traceroute, ping, openssl, yara…
│       ├── extra.py            # library-backed: codext, zxcvbn, wafw00f, dnstwist…
│       ├── vulnintel.py        # CVE / KEV / EPSS tools
│       └── osvdev.py           # OSV.dev dependency auditing
│
└── web/                        # ── FRONTEND ──
    ├── index.html              # the single-page app shell
    ├── app.js                  # all client logic (~2000 lines)
    ├── style.css               # the premium dark theme
    └── login.html              # Firebase sign-in / sign-up / guest
```

---

## 4. Configuration & secrets

All configuration lives in **`app/config.py`** as a `pydantic-settings` `Settings` class, loaded from **`.env`** (never hardcoded). `get_settings()` is `@lru_cache`d, so it's read once.

**Key settings groups:**

| Group | Settings | Notes |
|---|---|---|
| Cerebras AI | `cerebras_api_key`, `cerebras_api_key_secondary`, `default_model` (`gpt-oss-120b`), `fallback_model` (`zai-glm-4.7`) | primary LLM provider |
| Groq AI | `groq_api_keys` (comma-separated), `groq_model` (`openai/gpt-oss-120b`), `groq_fallback_model` (`openai/gpt-oss-20b`) | failover provider |
| Alerts | `alert_email`, `alert_email_password`, `smtp_host/port`, `slack_webhook_url`, `security_alert_email` | email + Slack |
| Self-defense | `defense_enabled`, `defense_rate_max` (100/10s), `defense_login_max_fails` (5), `defense_distinct_users` (5), `defense_block_minutes` (15) | all tunable |
| Admin | `admin_username`, `admin_password` | gate for `/admin` |
| Scanner | `scan_timeout` (12s), `scan_max_concurrency` (8), `user_agent` | |
| Brute-force | `auth_log_path` (`auth.log`), `attempt_threshold` (5) | |
| Research | `openalex_api_key`, `core_api_key`, `semantic_scholar_api_key` | optional keys |
| Firebase | `firebase_credentials` (`key.json`), `firebase_project_id`, `auth_required` (False) | |
| Server | `host` (127.0.0.1), `port` (8000) | |

**Useful derived helpers:**
- `ai_enabled` → true if *either* a Cerebras key or any Groq key is set.
- `api_keys()` → Cerebras keys (primary first) for failover.
- `groq_keys()` → all Groq keys, in order.
- `email_enabled` → true if SMTP sender configured.

> **Security note:** `auth_required=False` means the *backend* `/api/chat` works without a token (guest-friendly); the *frontend* still gates the UI behind login or an explicit "continue as guest" choice.

---

## 5. The web layer (FastAPI)

Everything is in **`app/main.py`**. The app is created with CORS open (`allow_origins=["*"]`) and a single global middleware.

### 5.1 The defense middleware (runs on every request)

```python
@app.middleware("http")
async def defense_middleware(request, call_next):
    ip = _client_ip(request)             # X-Forwarded-For aware
    if defense.is_blocked(ip): return 403
    hit = defense.check_request(ip, path, query, user_agent)
    if hit: (fire alert) → return 403
    return await call_next(request)
```

`_client_ip()` reads the first `X-Forwarded-For` entry (or `request.client.host`).

### 5.2 Route inventory

| Method & Path | Purpose | Auth |
|---|---|---|
| `GET /` | serve the SPA (`index.html`) | — |
| `GET /login` | serve `login.html` | — |
| `GET /static/*` | static assets (mounted `StaticFiles`) | — |
| **`POST /api/chat`** | **SSE stream** of agent events (the main endpoint) | optional* |
| `POST /api/scan` | one-shot website scan (JSON report) | — |
| `GET /api/bruteforce` | analyze the configured auth log | — |
| `POST /api/research/search` | academic paper search | — |
| `POST /api/security/check-password` | password strength + breach check | — |
| `POST /api/security/hash` | MD5/SHA hashes | — |
| `POST /api/security/jwt` | decode a JWT (no verify) | — |
| `POST /api/security/ip` | IP geolocation + reputation | — |
| `POST /api/mitigation` | generate firewall blocklists | — |
| `GET /api/tools` | the 89-tool catalog (for the Tools page) | — |
| `POST /api/tools/run` | run one tool by name + args | — |
| `POST /api/alert` | send an alert (email/Slack) | — |
| `POST /api/security/login-alert` | record a login event (drives brute-force/cred-stuffing detection) | — |
| `GET /admin` | self-defense dashboard (`admin.html`) | **admin** |
| `GET /api/admin/defense` | live defense status JSON | **admin** |
| `POST /api/admin/defense/unblock` | manually unblock an IP | **admin** |
| `GET /api/auth/config` | public Firebase web config + flags | — |
| `GET/POST/DELETE /api/chats…` | chat history CRUD (Firestore) | **user** |
| `GET/POST/DELETE /api/scans…` | saved-scan CRUD (Firestore) | **user** |
| `GET /api/health` | status/version/flags probe | — |

\* `/api/chat` requires a token only if `auth_required=True`.

### 5.3 SSE chat streaming

`POST /api/chat` returns a `StreamingResponse` of `text/event-stream`. It runs `run_agent()` and writes each event as `data: {json}\n\n`. Headers disable caching and proxy buffering (`X-Accel-Buffering: no`) so tokens flush live. If the user is signed in with an open `chat_id`, the user message and final answer are persisted to Firestore via `asyncio.to_thread`.

### 5.4 Admin auth

`/admin` uses **HTTP Basic** (separate `admin_username`/`admin_password` from user auth). A successful login sets a signed `kadmin` cookie (`sha256(user:pass:talos)`) good for 1 hour, checked by `require_admin()`.

---

## 6. The AI brain

Three files: **`client.py`** (talk to the LLM), **`agent.py`** (the loop), **`tools.py`** (what the LLM can do), **`prompts.py`** (who the LLM is).

### 6.1 Multi-provider client with failover (`app/ai/client.py`)

Both Cerebras and Groq expose an **OpenAI-style** streaming chat API with function calling, so the agent consumes them identically. `_attempts()` builds an ordered list of `(provider, key, model)` triples:

```
Cerebras(key1, gpt-oss-120b) → Cerebras(key1, zai-glm-4.7)
   → Cerebras(key2, …)  →  Groq(keyA, openai/gpt-oss-120b) → Groq(keyA, openai/gpt-oss-20b) → …
```

- `chat_completion()` tries each attempt until one succeeds (non-streaming).
- `stream_completion()` streams; **failover only happens *before the first chunk*** — once tokens flow it commits, so a mid-stream error propagates rather than restarting with garbled output.
- It yields `("model", name)` once, then `("chunk", sdk_chunk)` repeatedly.

**Why two providers?** Reliability + headroom. If Cerebras rate-limits or errors, Groq transparently takes over.

### 6.2 The agent loop (`app/ai/agent.py`)

`run_agent(user_message, history, mode)` is an async generator that drives a **tool-calling conversation** and yields dict events:

| Event `type` | Meaning |
|---|---|
| `status` | "thinking" |
| `reasoning_delta` | a chunk of the model's chain-of-thought |
| `answer_delta` | a chunk of the final markdown answer |
| `tool_call` | the model decided to call a tool (`{name, arguments}`) |
| `tool_result` | a tool returned (`{name, summary, result}`) |
| `message_done` | the full final answer + `model` used |
| `error` / `done` | terminal events |

The loop (max **6 iterations**): stream the model → if it emitted tool calls, execute them (`dispatch`) and feed results back as `role:"tool"` messages → repeat; otherwise the answer is finished. `MAX_ANSWER_TOKENS = 24000` (large, because the gpt-oss models spend reasoning tokens from the same budget and interactive widgets can be big).

The prompt chosen depends on `mode`: **`SYSTEM_PROMPT`** (assistant) or **`STUDY_PROMPT`** (Learn/tutor). Both append a **Widgets guide** and an **Interactive-visuals guide**.

### 6.3 The 14 model tools (`app/ai/tools.py`)

`TOOLS_SCHEMA` is the function-calling menu the model sees:

| Tool | What it does |
|---|---|
| `scan_website` | non-destructive website scan → graded report |
| `lookup_cves` | CVEs for a product/version (NVD + KEV + EPSS) |
| `analyze_auth_log` | ML brute-force analysis of a login log |
| `search_research` | real academic papers (OpenAlex/S2/CORE) |
| `generate_blocklist` | fail2ban/iptables/ufw/Windows firewall rules |
| `send_alert` | email/Slack alert |
| `check_password_strength` | entropy + crack time + HaveIBeenPwned |
| `generate_password` | strong random password |
| `hash_text` | MD5/SHA-1/256/512 |
| `decode_jwt` | decode a JWT header+payload |
| `lookup_ip` | IP geolocation + reputation |
| `get_defense_status` | live self-defense status |
| **`list_security_tools`** | **keyword search** over the 89 tools |
| **`run_security_tool`** | run one of the 89 tools by exact name |

**The context-bloat solution (important design detail):** the model never sees all 89 tool schemas. It sees only these 14. To reach the big toolkit it first calls `list_security_tools` with a **keyword** (e.g. "port scan", "decode base64") — a ranked search (`_list_security_tools`) returns only the **top 12** matching tools (scored: name/label +5, category +3, description +2, input-keys +1, whole-query substring +4). Then it calls `run_security_tool` with the chosen name. With no keyword it returns just a 6-category summary. This keeps the model's context small and focused.

`dispatch(name, args)` routes each tool to the right backend function and **never raises** (errors come back as `{"error": …}`). `summarize_result()` produces the one-line text shown in the UI's live tool-activity feed.

### 6.4 The prompts (`app/ai/prompts.py`)

- **`SYSTEM_PROMPT`** — "Talos", a warm security assistant: lead with the bottom line, order findings by severity, give concrete fixes, only non-destructive checks, remind users to test only what they own.
- **`STUDY_PROMPT`** — "Talos Tutor": teach from scratch, analogies before jargon, end with a recap + small exercise, lean on widgets.
- **`WIDGETS_GUIDE`** — documents the 20 templated chat widgets.
- **`INTERACTIVE_GUIDE`** — documents the `kapp` interactive-widget contract (see next section).

---

## 7. Interactive generative widgets

This is the **standout, Gemini-style feature**: when teaching a dynamic concept, the model **writes a live, playable mini-app** that renders right in the chat. There are two tiers:

### 7.1 Templated widgets (20 types)

The model emits a fenced code block whose language is a widget name containing minified JSON, e.g.:

````
```kchart
{"title":"Severity","data":[{"label":"High","value":3}]}
```
````

`enhanceWidgets()` (in `app.js`) finds `pre>code[class*="language-k"]`, parses the JSON, and replaces it with a rendered DOM node. The 20 widgets:

`kchart` (bars), `kmeter` (0–100 meters), `ksteps` (numbered steps), `kmascot` (animated character + speech), `kquiz` (one-question quiz), `ktimeline`, `kcompare` (side-by-side), `knetwork` (node/link graph), `kcounter` (count-up numbers), `ksequence` (request/response), `kmap` (world threat map), `kgauge` (semicircle gauge), `kheatmap`, `kcallout` (alert box), `kverdict` (PASS/WARN/FAIL stamp), `kcomic` (comic strip), `kbadge` (medal), `kpet` (guardian pet + HP), `kweather` (security forecast), `kvs` (attacker-vs-defender battle).

### 7.2 The `kapp` generative widget (the impressive one)

For "show me / simulate / how does X work" questions the model writes a **```kapp``` block** containing a self-contained HTML fragment (scene + a `window.kdraw` function). This is **model-generated code**, so it must be isolated and reliable. Two design decisions make that work:

**(a) Sandboxed iframe (security).** `buildInteractiveApp()` renders the fragment inside an `<iframe sandbox="allow-scripts allow-pointer-lock">` — deliberately **without `allow-same-origin`**, giving it a *null origin*. The iframe therefore cannot read cookies, the parent DOM, Firebase auth, or `localStorage`. A strict CSP (`default-src 'none'; connect-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'`) blocks all network calls. The iframe reports its height back via `postMessage` so the parent can auto-resize it (a null-origin frame can't be measured directly). **Verified:** the frame runs, is provably isolated, and cannot reach the host page.

**(b) Host-owned animation runtime (reliability).** The fragile parts (the animation loop, Play/Pause/Step/Reset, the speed slider) are **provided by the host**, not the model. The model only writes:
1. the **scene** markup (SVG/HTML with element `id`s and explicit colours), and
2. a top-level `window.kdraw(t, ctx)` that positions the scene for time `t`.

If `window.kdraw` exists, the host injects a control bar (**Play/Pause · Step · Reset · a 0.1×–3× speed slider with a live `×` readout**), owns the `{t, speed, playing}` state, runs **one** delta-time `requestAnimationFrame` loop, and calls `kdraw(t)` ~60×/sec showing any caption it returns. Result: the loop **always** starts and the controls **always** work — a model mistake can't freeze the widget. The host also forces SVG text to a light fill so labels are never invisible.

**Streaming UX:** while the code is still arriving, a "Generating interactive visual…" placeholder shows; the real iframe is built only when the message completes.

> **Field-tested gotcha:** `requestAnimationFrame` is paused by browsers in **hidden/background tabs**. Verify widget animation only in a *foreground* (painting) tab — a backgrounded automation tab makes every rAF animation look "stuck".

---

## 8. The website security scanner

Entry point: `scan(url)` in **`app/scanner/engine.py`**. It runs three phases **concurrently** (`asyncio.gather`):

1. **HTTP phase** (async) — one `httpx` GET (follows redirects), then runs: security-headers, cookies, information-disclosure, fingerprint, https-redirect, mixed-content, and (gathered) exposed-files + security.txt.
2. **TLS check** (`tls_check.py`, in a thread) — protocol version (flags SSLv2/3, TLS 1.0/1.1), certificate validity, expiry (expired = CRITICAL, <15 days = MEDIUM), self-signed.
3. **DNS/email** (`dns_check.py`, in a thread) — SPF, DMARC (and weak `p=none`), CAA.

### 8.1 What `web_checks.py` inspects

- **Security headers:** `Strict-Transport-Security` (HIGH), `Content-Security-Policy` (MEDIUM), `X-Content-Type-Options` (LOW), `Referrer-Policy` (LOW), `Permissions-Policy` (INFO), plus clickjacking (X-Frame-Options *or* CSP `frame-ancestors`, MEDIUM).
- **Cookies:** missing `Secure`/`HttpOnly` (MEDIUM), missing `SameSite` (LOW).
- **Information disclosure:** version strings in `Server`/`X-Powered-By`/etc. (LOW), directory listing (MEDIUM).
- **Exposed files** (10 probed, with soft-404 baselining): `/.env` & `/wp-config.php.bak` (CRITICAL), `/.git/HEAD` & `/.git/config` & `/phpinfo.php` (HIGH), `/.svn/entries` & `/server-status` & `/backup.zip` (MEDIUM), `/.DS_Store` & `/.htaccess` (LOW).
- **Tech fingerprint** (INFO), **mixed content** (LOW), **HTTPS redirect** (MEDIUM), **security.txt** (INFO).

### 8.2 The report model & grading (`models.py`)

- `Severity` weights: **CRITICAL 40 · HIGH 20 · MEDIUM 10 · LOW 4 · INFO 0**.
- `score` = `100 − Σ weights`, floored at 0.
- `grade`: **A+** ≥95 · **A** ≥85 · **B** ≥75 · **C** ≥60 · **D** ≥40 · **F** <40.
- `to_compact_dict()` is the token-efficient view handed to the AI: `target, grade, score, counts, checks_run, findings[{title, severity, category, description, evidence, recommendation}]`.

---

## 9. Vulnerability intelligence

All **free, no API key**, and shared by both `scan_website`/`lookup_cves` and the `vulnintel`/`osvdev` tools.

- **NVD** (`scanner/cve.py`) — keyword CVE search against `services.nvd.nist.gov`; extracts CVSS base score + severity (tries v3.1 → v3.0 → v2). Handles the free-tier rate limit gracefully.
- **CISA KEV** (`scanner/threatfeeds.py`) — the **Known Exploited Vulnerabilities** catalog (cached 6h). Tells you if a CVE is being exploited *right now*, plus `ransomware` and `due_date`.
- **EPSS** (FIRST.org) — the probability (0–1) a CVE will be exploited in the next 30 days, chunked 90 IDs/request.
- **`priority()`** triage label, exploit-reality first: KEV → "CRITICAL — known exploited"; EPSS ≥0.5 → "HIGH — likely exploited"; CVSS ≥9 → "HIGH — critical severity"; else MEDIUM/LOW.
- **`enrich_cves()`** adds KEV/EPSS/priority to a CVE list and **sorts by real exploit risk** (KEV, then EPSS, then CVSS).
- **OSV.dev** (`sectools/osvdev.py`) — vulnerabilities for open-source **packages** (`pkg@version`) across 12+ ecosystems (PyPI, npm, Go, Maven…); can batch-audit a whole `requirements.txt`.

**Teaching point:** this stack answers "is this *actually* dangerous?" — not just "what's the CVSS?" — by combining severity (CVSS) + likelihood (EPSS) + reality (KEV).

---

## 10. The 89-tool security toolkit

Located in **`app/sectools/`**. Each category module exposes tool *functions* plus a module-level `SPECS` list (metadata: `name`, `label`, `category`, `description`, `inputs`). `__init__.py` imports them **defensively** (a broken module won't sink the others), builds a `name → callable` registry, and exposes:
- `catalog()` → all specs (drives the Tools page and the AI's keyword search).
- `run(name, args)` → dispatches a tool by name, awaiting coroutines or threading sync functions; always returns a dict.

**Exact totals (from the live registry): 89 tools across 6 categories:**

| Category | Tools | Source modules |
|---|---:|---|
| Network & Recon | **24** | `network.py`, `binary.py`, `extra.py` |
| Crypto & Encoding | **18** | `encoding.py`, `extra.py` |
| OSINT & Threat Intel | **14** | `osint.py`, `vulnintel.py`, `osvdev.py`, `extra.py` |
| Web App Testing | **13** | `webapp.py`, `extra.py` |
| Forensics & Analysis | **11** | `forensics.py`, `extra.py` |
| Defensive / Blue-team | **9** | `defensive.py`, `extra.py` |

**Representative tools by module:**

- **`encoding.py`** — `multi_encoder`, `multi_decoder`, `caesar_cipher`, `rot_n`, `vigenere_cipher`, `atbash`, `rail_fence`, `xor_cipher`, `xor_bruteforce`, `cipher_identifier`, `frequency_analysis`, `hash_everything`, `crc32_tool`, `hmac_tool`, `aes_demo` (Fernet), `totp_tool`.
- **`network.py`** — `port_scanner`, `banner_grabber`, `dns_enum` (DNS-over-HTTPS), `reverse_dns`, `whois_lookup` (RDAP), `ip_whois`, `asn_lookup` (BGPView), `subdomain_enum` (crt.sh), `ssl_tls_info`, `mac_vendor`, `http_headers_grab`.
- **`webapp.py`** — `security_header_grader`, `cookie_analyzer`, `cors_check`, `http_methods_check`, `waf_detector`, `tech_detector`, `robots_sitemap`, `open_redirect_check`, `graphql_introspection`, `sri_check`, `admin_finder`.
- **`osint.py`** — `cert_transparency`, `wayback_history`, `phishing_url_score`, `google_dork_generator`, `username_enum`, `domain_profiler`, plus key-gated `virustotal_lookup`, `shodan_host`, `abuseipdb_check`, `email_breach`, `greynoise_check` (return `needs_key` if no API key).
- **`forensics.py`** — `hash_identifier`, `magic_bytes_id`, `entropy_analyzer`, `strings_extractor`, `email_header_analyzer`, `log_analyzer`, `jwt_weak_secret_check`, `hash_lookup`, `timeline_builder`.
- **`defensive.py`** — `mitre_attack_mapper`, `sigma_rule_generator`, `firewall_rule_generator`, `incident_report_generator`, `vuln_prioritizer`, `compliance_checker` (OWASP Top 10), `password_policy_generator`.
- **`binary.py`** (real CLIs) — `nmap_scan`, `traceroute`, `ping_host`, `nslookup_dns`, `arp_neighbors`, `openssl_cert`, `yara_scan`, `masscan_scan`, `nikto_scan`, `sslscan_audit`.
- **`extra.py`** (library-backed) — `codext_convert`, `rsa_toolkit` (sympy), `subnet_calc` (netaddr), `domain_whois_full` (python-whois), `ip_rdap_asn` (ipwhois), `waf_detect_pro` (wafw00f), `link_harvester` (bs4/lxml), `phone_intel` (phonenumbers), `typosquat_finder` (dnstwist), `yara_match` (yara-python), `hash_id_pro` (hashID), `password_strength_pro` (zxcvbn), `password_hasher` (bcrypt/argon2/passlib).
- **`vulnintel.py`** — `cve_lookup`, `cve_search`, `kev_check`.
- **`osvdev.py`** — `osv_package`, `osv_dependency_audit`, `osv_vuln`.

**Binary-backed tools** shell out via `subprocess` (no shell, timeouts, validated targets). If the CLI isn't installed they return `{"error": …, "needs_binary": "<name>"}` with install guidance — so the toolkit never crashes, it degrades.

---

## 11. The self-defense engine

**`app/defense.py`** is the brain behind the middleware — an in-memory IDS that detects and blocks attacks against Talos itself. State is held in module-level dicts guarded by a lock (`_reqs`, `_fails`, `_blocked`, `_events`, `_counts`); loopback/`testclient` IPs are trusted and skipped.

### 11.1 What it detects

**Request-shape exploit signatures** (regex over the URL-decoded path + query + User-Agent):

| Signature | Catches |
|---|---|
| Path traversal | `../`, `..\`, `%2e%2e` |
| Sensitive-file probe | `.env`, `.git`, `.aws`, `.ssh`, `.htpasswd`, `.svn` |
| SQL injection | `UNION SELECT`, `OR 1=1`, `';--`, `SLEEP(`, `WAITFOR DELAY`, `DROP TABLE` |
| XSS | `<script`, `onerror=`, `javascript:`, `<svg onload` |
| LFI/RFI | `php://`, `file://`, `data://`, `/proc/self/environ` |
| Log4Shell | `${jndi:` |
| Command injection | `; cat`, `\| wget`, `$(…)`, shell metacharacters |
| SSRF / cloud metadata | `169.254.169.254`, `/latest/meta-data` |
| Vuln-scan paths | `wp-admin`, `phpmyadmin`, `xmlrpc.php`, `etc/passwd`, `cgi-bin` |
| Attack-tool UA | `sqlmap`, `nikto`, `nmap`, `masscan`, `hydra`, `nuclei`, `nessus`, `ffuf`… |

**Behavioral detection:**
- **Flooding / DoS** — more than `defense_rate_max` requests in a 10s sliding window.
- **Login brute-force** — ≥ `defense_login_max_fails` failed logins in 5 min (via `record_login`).
- **Credential stuffing** — ≥ `defense_distinct_users` distinct usernames tried from one IP in 5 min.

### 11.2 What it does

On a hit it **blocks the IP** for `defense_block_minutes` (default 15), records an event (`_events`, capped at 150), increments `_counts[type]`, and — with a 5-minute per-IP cooldown — composes an alert string the middleware emails via `alerts.send_security_alert`. `status()` exposes all of this (blocked IPs, totals, by-type breakdown, recent events, thresholds) to the `/admin` dashboard and the `get_defense_status` AI tool. `unblock(ip)` clears an IP.

---

## 12. The ML brute-force detector

**`app/bruteforce.py`** — `analyze_log(path, threshold)` parses an auth log (regex matches `Failed password [for [invalid user] X] from <ip>`), aggregates per-IP attempt counts and targeted usernames, then scores each IP with **both** a heuristic and an ML model loaded via `joblib`:

- **Features (4):** `failed_attempts`, `unique_users`, `attempts_per_user`, `targets_privileged` (root/admin/oracle/…).
- **Models:** a `RandomForestClassifier` (→ `ai_confidence`, the attack probability as a %) **and** an `IsolationForest` (→ `anomaly` flag for outliers).
- **Status:** `attack` / `suspicious` / `normal`, with the ML able to escalate borderline cases.

Returns a `summary` (totals, attacks, suspicious, anomalies) + per-IP `results` (attempts, status, unique_users, targeted_usernames, ai_confidence, anomaly). The model is trained on synthetic data — advisory, not a replacement for a real IDS.

---

## 13. Authentication & persistence

- **`app/auth.py`** — initializes the Firebase **Admin SDK** from `key.json` (cached). `uid_from(authorization)` parses the `Bearer <idToken>` header, calls `verify_id_token`, and returns the `uid` (or `None` on any failure, so the app stays guest-friendly).
- **`app/store.py`** — Firestore persistence, all scoped by uid:
  ```
  users/{uid}/chats/{chatId}                  {title, created_at, updated_at}
  users/{uid}/chats/{chatId}/messages/{msgId} {role, content, ts}
  users/{uid}/scans/{scanId}                  {target, grade, score, report, created_at}
  ```
  Functions: `list_chats`, `create_chat`, `add_message` (auto-titles a chat from the first user message), `get_messages`, `delete_chat`, `save_scan`, `list_scans`, `delete_scan`. All synchronous (blocking SDK) → callers wrap them in `asyncio.to_thread`.

If Firebase isn't configured, `main.py` catches the import and runs in **guest mode** (`_FIREBASE_OK = False`); history endpoints just return 401 and the chat still works.

---

## 14. Academic research module

**`app/research.py`** searches three real scholarly APIs and normalizes results to one shape:

| Source | Endpoint | Key |
|---|---|---|
| OpenAlex | `api.openalex.org/works` | optional |
| Semantic Scholar | `api.semanticscholar.org/graph/v1/paper/search` | optional (`x-api-key`) |
| CORE | `api.core.ac.uk/v3/search/works/` | required |

`run_search(source, …)` hits one source; `multi_search(…)` queries several concurrently, **deduplicates** by DOI/title, and sorts by citation count. Normalized fields: `title, authors, year, journal, cited_by, is_oa, oa_url, url, doi, abstract, tldr, topics, source`. Used both by the **Research** UI tab and the AI's `search_research` tool (to ground answers in real literature).

---

## 15. The frontend UI

A single-page app: **`index.html`** (shell) + **`app.js`** (~2000 lines) + **`style.css`** (premium dark theme) + **`login.html`**. Loads `marked`, `DOMPurify`, `highlight.js`, and the Firebase web SDK from CDNs.

### 15.1 Layout & modes
- **Sidebar:** brand, new conversation, auth box, history (chats + scans), a built-in **Security Toolkit** (password / hash / JWT / IP lookup mini-tools), quick scan, example prompts.
- **Topbar:** mode switch (**Assistant · Learn · Research · Tools**), voice toggle, model chip (shows the model that answered).
- `selectMode()` / `setMode()` switch views; `body.study-mode` recolours the accent for Learn mode.

### 15.2 Auth & guest gate
`login.html` does Firebase email/password sign-in, sign-up (with a live password-strength bar), forgot-password (`sendPasswordResetEmail`), and a **"continue as guest"** path that sets `sessionStorage['talos-guest']='1'`. The inline guard in `index.html` redirects to `/login` unless a Firebase user exists *or* the guest flag is set. `authHeaders()` attaches `Authorization: Bearer <idToken>` to API calls when signed in.

### 15.3 Chat rendering
`send()` POSTs to `/api/chat` and reads the SSE stream, framing on `\n\n`. `handleEvent()` renders each event: a thinking indicator, **tool-activity cards** (`buildToolCard`/`finishToolCard`, with rich report cards for scans/brute-force/research/mitigation), a collapsible **reasoning** `<details>`, and the streamed markdown answer via `renderMarkdown()` → `marked.parse` → `DOMPurify.sanitize` (adds `target=_blank rel=noopener`) → `enhanceWidgets()` → `highlight.js`. Links open safely; widgets render; code is highlighted.

### 15.4 Tools page
Renders the `/api/tools` catalog as cards with category chips + search. Clicking a tool opens a **workspace modal** (`openToolInfo`) with: a **per-tool animated SVG scene** (`SCENE_BY_NAME` / `pickScene`), an input **form** (`_formSection`), a **Run** button (`runToolModal` → `POST /api/tools/run`), and a **pretty result renderer** (`renderToolResult`: booleans→✓/✗ badges, URLs→links, codey values→mono chips, arrays→chips/cards, plus a raw-JSON toggle).

### 15.5 Extras
- **Text-to-speech** (`speak()` + `cleanForSpeech()`), toggle persisted in `localStorage`.
- **Scan history** persists to Firestore when signed in, else `localStorage` (`talos-scans`, capped 40).
- **PDF export** of scan reports via a styled print window.
- Accessibility: keyboard-navigable cards, `:focus-visible`, `prefers-reduced-motion`, WCAG-AA muted colours.

---

## 16. End-to-end walkthroughs

### A. "Scan example.com and explain what's wrong"
1. UI POSTs to `/api/chat` (SSE) with `mode:"assistant"`.
2. `run_agent` streams the model → it emits a `scan_website` **tool_call**.
3. `dispatch` runs `scanner.scan("example.com")` → 3 concurrent phases → a graded `ScanReport`.
4. `tool_result` streams back (UI shows a tool card "Grade B (78/100) — 4 findings"); the compact report is fed to the model.
5. The model streams a plain-language **answer** ordered by severity with concrete fixes, possibly embedding a `kcallout` or `kgauge` widget.

### B. "Teach me how the TCP handshake works" (Learn mode)
1. `mode:"study"` → `STUDY_PROMPT` + interactive guide.
2. The model writes an explanation **and** a ```kapp``` block (scene + `window.kdraw`).
3. During streaming the UI shows "Generating interactive visual…"; on completion `buildInteractiveApp` renders a **sandboxed iframe**; the **host runtime** adds Play/Step/Reset + a 0.1×–3× speed slider and runs the animation.
4. The learner drags the speed slider to watch SYN → SYN-ACK → ACK in slow motion.

### C. An attacker probes `/.env?x=../../etc/passwd`
1. `defense_middleware` runs first; `check_request` matches the path-traversal + sensitive-file signatures.
2. The IP is **blocked for 15 minutes**, an event is recorded, and (past cooldown) an email alert is sent.
3. The request gets `403`. The block now shows on `/admin` and via the `get_defense_status` tool.

---

## 17. Setup & running

```powershell
# 1. One-shot setup (creates venv, installs requirements.txt)
powershell -ExecutionPolicy Bypass -File setup.ps1

# 2. Configure secrets
copy .env.example .env       # then fill in CEREBRAS_API_KEY / GROQ_API_KEYS etc.

# 3. Run the server (http://127.0.0.1:8000)
.\venv\Scripts\python.exe run.py
```

- **`run.py`** launches `uvicorn app.main:app` with reload.
- **Optional binaries** (nmap, traceroute, openssl, yara, masscan, nikto, sslscan) unlock the `binary.py` tools; without them those tools return a friendly "install it" message.
- **Firebase** is optional — omit `key.json` to run fully in guest mode.
- Tests: `python -m pytest` (the suite covers the detector, defense, and tools).

---

## 18. Security & safety posture

- **Secrets** live only in `.env` (gitignored) and are read through `config.py` — never hardcoded, never logged. *(Any key shared in chat must be rotated.)*
- **Non-destructive by design** — the scanner and tools only observe; nothing exploits, alters, or attacks a target. Prompts and tool docs repeat "only systems you own or are authorized to test."
- **Model-generated code is sandboxed** — `kapp` widgets run in a null-origin iframe with a no-network CSP; they cannot touch the host page, cookies, or auth.
- **The app defends itself** — the middleware blocks attack-shaped traffic and floods before they reach any handler.
- **Auth separation** — user auth (Firebase) is distinct from the admin dashboard (HTTP Basic + signed cookie).
- **Privacy** — Firestore data is scoped per-uid; HaveIBeenPwned uses k-anonymity (only a hash prefix leaves the server).

---

## 19. Tech stack & dependencies

**Core:** fastapi, uvicorn, httpx, pydantic / pydantic-settings, python-dotenv.
**AI:** cerebras_cloud_sdk, groq.
**Auth/DB:** firebase-admin.
**ML:** scikit-learn, joblib, pandas, matplotlib.
**Crypto/security libs:** cryptography, passlib, bcrypt, argon2-cffi, zxcvbn.
**Tooling libs:** codext, netaddr, phonenumbers, dnstwist, python-whois, ipwhois, yara-python, hashID, wafw00f, beautifulsoup4, lxml, sympy, dnspython.
**Tests:** pytest, pytest-asyncio.
**Frontend (CDN):** marked 12, DOMPurify 3, highlight.js 11, Firebase 10.

---

## 20. Glossary

| Term | Meaning |
|---|---|
| **SSE** | Server-Sent Events — one-way streaming of the AI's tokens/events to the browser. |
| **Function calling / tool use** | The LLM returns a structured request to run a named tool; the app executes it and feeds the result back. |
| **CVE** | A public vulnerability identifier (e.g. CVE-2021-44228). |
| **CVSS** | Severity score 0–10 for a CVE. |
| **CISA KEV** | "Known Exploited Vulnerabilities" — CVEs being exploited *in the wild*. |
| **EPSS** | Probability (0–1) a CVE will be exploited in the next 30 days. |
| **OSV** | Open-source vulnerability database (per-package, per-ecosystem). |
| **SPF / DMARC / CAA** | DNS records for email-spoofing defense and certificate-issuance control. |
| **HSTS / CSP** | Security headers (force HTTPS / restrict content sources). |
| **IsolationForest / RandomForest** | The anomaly detector / classifier in the brute-force ML. |
| **k-anonymity** | Privacy technique: send only a hash prefix so the server never sees the full secret. |
| **kapp** | A model-generated interactive widget rendered in a sandboxed iframe. |

---

## 21. Presentation cheat-sheet

**The 30-second pitch:** *"Talos is a chat-based AI security assistant. You ask it anything in plain English; it runs real security tools — a website scanner, 89 built-in tools, live CVE intelligence, an ML brute-force detector — and explains the results simply. In Learn mode it even builds live, playable visualizations on the fly. And it defends itself: a middleware layer blocks attackers in real time."*

**Five things that impress:**
1. **A real AI agent** — multi-provider (Cerebras→Groq) with failover, function-calling, streaming reasoning + answer.
2. **89 tools, zero context bloat** — the model keyword-searches the toolkit instead of seeing all 89 schemas.
3. **Risk-based vuln intel** — CVSS *and* EPSS *and* CISA KEV, so it tells you what's *actually* dangerous.
4. **Gemini-style interactive widgets** — model-generated, sandbox-isolated, with a host-owned runtime so they always work.
5. **Self-defending** — 10+ attack signatures + flood/brute-force/cred-stuffing detection, live on `/admin`.

**Suggested live demo flow:**
1. Assistant mode → *"Scan example.com and explain what's wrong."* (show the tool card + graded answer).
2. Learn mode → *"Show me how a brute-force attack races a lockout, interactive."* (drag the speed slider).
3. Tools page → run a tool (e.g. `subnet_calc` or `cert_transparency`) and show the pretty result.
4. `/admin` → show the self-defense dashboard (and the `get_defense_status` tool answering in chat).

**Likely questions & answers:**
- *"Is it safe to run these tools?"* — Yes: everything is non-destructive/read-only, and binary tools only run on targets you provide; the prompt enforces "only what you own."
- *"How do you stop the AI-generated widgets from being dangerous?"* — They run in a null-origin sandboxed iframe with a no-network CSP; they can't reach the page, cookies, or the network.
- *"What if the AI provider is down?"* — Automatic failover from Cerebras to Groq, across multiple keys and models.
- *"Where do the CVEs come from?"* — Free official feeds: NVD + CISA KEV + EPSS + OSV.dev — no paid API.

---

*Generated as a complete technical reference for the Talos codebase (v1.0.0). For the deepest detail on any subsystem, open the file named in [§3 Repository map](#3-repository-map).*
