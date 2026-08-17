# 🛡️ Talos — AI Security Assistant

Chat with an AI to **scan any website for security vulnerabilities** and **analyze
brute-force attacks** — explained in plain language, with exactly how to fix each
issue. Powered by **Cerebras** (`gpt-oss-120b` / `zai-glm-4.7`) with tool calling.

> Built on top of the original *AI Brute Force Detector* project — the brute-force
> detection lives on as one of the assistant's tools.

---

## ✨ What it does

- **Conversational security scanning** — paste a URL ("is `mysite.com` secure?")
  and the AI runs a safe, non-destructive scan, then explains the findings for
  a non-technical audience.
- **Live tool activity** — watch the assistant scan in real time (SSE streaming),
  with rich result widgets: a scan report card (animated A+→F score gauge,
  severity bar, expandable findings) and a brute-force dashboard (per-IP attempt
  bars, ML confidence meters, attack/anomaly badges). The final answer streams in
  token-by-token as the model writes it.
- **Paste a link in chat** — drop a URL straight into the conversation and the
  assistant scans it; links in answers open safely in a new tab.
- **Brute-force analysis** — point it at an auth log and it reports attacking IPs,
  attempt counts, and targeted usernames — each scored by an ML classifier
  (`ai_confidence`) and an anomaly detector (`anomaly` flag).
- **CVE lookup** — checks disclosed software versions against known CVEs.
- **Research the literature** — searches OpenAlex, Semantic Scholar & CORE for
  real peer-reviewed papers (attacks, defenses, any topic) and cites them, with
  paper-card results rendered in chat.

### Scanner checks (all passive / non-destructive)
| Category | Checks |
|----------|--------|
| Transport | HTTPS enforced, TLS certificate validity/expiry, self-signed, weak protocols |
| Headers | HSTS, CSP, X-Frame-Options/clickjacking, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookies | `Secure`, `HttpOnly`, `SameSite` flags |
| Exposure | `.env`, `.git`, backups, `phpinfo`, server-status, directory listing |
| DNS / email | SPF, DMARC, CAA records |
| Disclosure | Server/X-Powered-By version leakage, tech fingerprint |

Findings are scored into an overall grade with prioritized remediation.

---

## 🚀 Setup

> **Full step-by-step guide** (venv activation per shell, troubleshooting, day-to-day
> commands): **[`RUNNING.md`](RUNNING.md)**.

**One command (Windows):**
```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1     # venv + deps + (optional) tools + launch
```

**Or manually:**
```bash
python -m venv venv                     # 1. create the virtual environment
.\venv\Scripts\Activate.ps1             #    activate it (PowerShell — other shells in RUNNING.md)
pip install -r requirements.txt         # 2. install dependencies
copy .env.example .env                  # 3. configure secrets — then set CEREBRAS_API_KEY=...
python run.py                           # 4. run  ->  http://127.0.0.1:8000
```

The app opens directly in local mode with no user login required. Browse **83
security tools** in the Tools tab; six wrap CLI binaries you can install later
(see [`INSTALL_BINARIES.md`](INSTALL_BINARIES.md)).

> 🔐 **Secrets** live only in `.env` (gitignored). Never commit real keys.
> Rotate any key that has been shared in chat/email.

---

## 🧩 Architecture

```
web/ (premium chat UI)
   │  SSE  ───────────────►  POST /api/chat
app/main.py (FastAPI)
   └─ app/ai/agent.py        # tool-calling loop, streams events
        ├─ app/ai/client.py  # Cerebras (key + model failover)
        └─ app/ai/tools.py   # scan_website · lookup_cves · analyze_auth_log
             ├─ app/scanner/ # engine + headers/tls/dns/cookies/exposure/cve
             └─ app/bruteforce.py
```

### HTTP API
| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/chat` | Chat with the assistant (SSE stream) |
| POST | `/api/scan` | One-shot scan, returns JSON report |
| GET  | `/api/bruteforce` | Brute-force log analysis |
| POST | `/api/research/search` | Search academic literature (OpenAlex/S2/CORE) |
| GET  | `/api/health` | Status + configured models |

---

## 🧪 Tests & diagnostics

```bash
python -m pytest tests/ -q          # unit tests (no network)
python scripts/verify_cerebras.py   # check API keys + models + tool calling
python scripts/try_scan.py acme.com # scan a target from the CLI
python scripts/try_agent.py "Scan example.com"   # full agent loop in the terminal
```

---

## ⚖️ Ethics & safety

Talos performs **only non-destructive, passive checks** — no exploitation,
brute-forcing, or DoS. **Only scan websites you own or are explicitly authorized
to test.** A passive scan complements, but does not replace, a professional
penetration test.

---

## ✅ Recently shipped
- **Token-level streaming** of the assistant's final answer (live SSE deltas).
- **Reworked brute-force ML** — non-circular features (attempt count, distinct
  usernames, attack focus, privileged-account targeting), a RandomForest
  classifier *and* an IsolationForest anomaly detector. Retrain with
  `python generate_dataset.py && python train_model.py`.
- **Local-first use** — no user authentication is required; scan history and
  learning progress stay in the browser.
- **Research tools** — OpenAlex / Semantic Scholar / CORE as a model tool + a
  paper-card widget.
- **Learn mode** 🎓 — a friendly-teacher persona that explains topics step by step
  and cites real papers; toggle in the top bar.
- **AI chat widgets (14 types)** — the assistant embeds animated visuals right in
  its replies: bar charts, meters, gauges, live counters, heatmaps, callouts, step
  cards, interactive quizzes, cartoon mascots, timelines, comparison cards, sequence
  diagrams, network/attack-path diagrams, and world threat maps.
- **One-click mitigation** 🛡️ — after a brute-force analysis, generate ready-to-apply
  block rules (fail2ban, iptables, ufw, Windows firewall) and copy or download them.
- **Scan history + PDF** — past scans are saved in your browser and re-openable
  from the sidebar; export to PDF.
- **Security toolbox** — the assistant can check password strength (with breach
  lookup via HaveIBeenPwned), generate strong passwords, hash text, decode JWTs, and
  look up an IP's geolocation + reputation (handy for investigating attackers).
- **Self-defense** 🛡️ — the app watches its own traffic and auto-detects brute-force,
  credential-stuffing, DDoS/flooding, and exploitation attempts (SQLi, XSS, path
  traversal, command injection, Log4Shell, SSRF, sensitive-file probes, scanner
  tools). It **auto-blocks the attacker's IP** and emails your security address —
  only on real attacks, never on normal logins. An **admin-only dashboard at `/admin`**
  (its own login, separate from user accounts) shows blocked IPs, attacks-by-type,
  and a live attack feed; thresholds are tunable via `DEFENSE_*` in `.env`.
- **Alerts** 🔔 — send brute-force findings to email/Slack on demand.
- **Research view** 🔬 — a dedicated paper browser: pick a source (OpenAlex /
  Semantic Scholar / CORE), filter by year / open-access, and scan the results.
- **Voice mode** 🔊 — toggle to have answers read aloud (browser speech synthesis).

## Admin Login
The main app does not require user authentication. The **`/admin`** defense
dashboard still has its own separate login (`ADMIN_USERNAME` / `ADMIN_PASSWORD`
in `.env`) so block/unblock controls remain protected.

## 🗺️ Roadmap (ideas)
- Optional server-side scan history sync
- Email / Slack alerts (Telegram intentionally excluded)
```
