# Talos Academy — Learning & Student Experience + Gamification

Turns Talos into a gamified cybersecurity learning platform. The sidebar **"Try asking"**
list is replaced by a **LEARN** navigation menu that opens the **Academy** — a full hub
with a skill tree, progress dashboard, flashcards, daily challenges, a cert-exam
simulator, and certificates, all wrapped in XP / levels / streaks / badges.

## Build status (what's now vs. deferred)

| Feature | Status | Why |
|---|---|---|
| LEARN nav (replaces "Try asking") + player widget | ✅ now | frontend |
| Gamification engine — XP, levels, streaks, badges | ✅ now | localStorage (guest), Firestore-ready |
| Skill tree + progress dashboard | ✅ now | frontend, the flagship |
| Spaced-repetition flashcards | ✅ now | SM-2-lite, localStorage |
| Daily challenge ("hack of the day") + hint ladder | ✅ now | date-seeded |
| Cert exam simulator (Security+/CEH/eJPT/OSCP) | ✅ now | seeded *practice* mini-banks + timed engine |
| Certificates of completion (printable) | ✅ now | earned on path mastery, `window.print` |
| Guided walkthrough per tool | ➡️ partial | the Tools page already has per-tool "how it works" modals; hook XP into first use |
| **In-browser sandbox terminal** (real cmds vs vuln targets) | ⏳ deferred | needs container/VM orchestration per user (firecracker/gVisor/WebContainers) — real infra + security isolation |
| **Leaderboards** (global / school / team) | ⏳ deferred | needs multi-user backend + identity + anti-cheat (Firestore collections + ranking) |
| **Team CTF tournaments** + live scoreboard | ⏳ deferred | needs realtime backend, challenge infra, scoring service |
| Large licensed cert question banks | ⏳ content | Security+/OSCP banks are licensed content the user supplies; we ship a small practice set + an import format |

## Architecture
- **`web/academy.js`** (new, self-contained IIFE, loaded after `app.js`): all state, UI, and an
  injected `<style>`. Builds its own full-screen **overlay** (`#academy`) so it's decoupled from
  `app.js`'s top-bar modes. Opened from the sidebar LEARN buttons; closeable back to chat.
- **`web/index.html`**: (1) replace the "Try asking" `.side-section` with a **LEARN** nav
  (buttons `data-academy="dashboard|skilltree|flashcards|daily|exam|certs"`) + a compact
  **player widget** (`#acPlayer`: level ring, XP bar, streak flame); (2) `<script src="/static/academy.js">`.
- **State** `localStorage['talos-academy']` = `{ xp, badges[], skills{nodeId:{study,quiz}}, streak,
  lastActive, cards{id:{ease,interval,due}}, daily{date,solved,hintsUsed}, exams{cert:bestPct} }`.
  Designed to later sync to Firestore `users/{uid}/academy` (the app already has `store.py`).
- **Hooks**: `Academy.award(n, reason)` is the single XP entry point; it recomputes level, fires
  badge checks, bumps the streak, and live-updates the player widget. Other parts of the app
  (a completed scan, a tool's first run) can later call `window.Academy.award(...)`.

## Skill tree (6 domains × 4–5 nodes, sequential unlock)
Domains use the app's category palette. A node = `{id, title, blurb, xp, quiz:[MCQ...]}`.
**Study** a node (+20 XP) → unlocks its **Quiz**; pass the quiz → node **mastered** (+80 XP) →
next node unlocks. Mastering all nodes in a domain → **domain complete** → **certificate**.

- 🔍 **Recon & OSINT** (teal): Footprinting 101 → DNS & Subdomains → Cert Transparency & Wayback → Dorking & People OSINT
- 🐛 **Web App Security** (orange): HTTP & the Web → SQL Injection → XSS → Auth/Sessions/CSRF → SSRF & Advanced
- 🔑 **Cryptography** (violet): Encoding vs Encryption → Hashing & Salts → Symmetric & Modes → Asymmetric & TLS
- 🔬 **Forensics & Analysis** (pink): Files & Metadata → Memory & Disk → Log Analysis → Steganography
- 📡 **Network & Recon** (blue): Ports & Protocols → Scanning with nmap → Packet Analysis → Pivoting & Tunneling
- 🛡️ **Defense / Blue-team** (green): Hardening & Headers → IDS/IPS & SIEM → Brute-force Defense → Incident Response

## Levels (cumulative XP → title)
1 Novice (0) · 2 Initiate (100) · 3 Apprentice (300) · 4 Analyst (600) · 5 Operator (1000) ·
6 Specialist (1500) · 7 Hunter (2200) · 8 Breaker (3000) · 9 Expert (4000) · 10 Elite (5500) ·
11 Master (7500) · 12 Legend (10000). Player widget shows level ring + XP-to-next bar.

## XP economy
study node +20 · pass node quiz +80 · flashcard review +4 (·2 if "Easy") · daily solved +60
(−10 per hint used, min +20) · exam pass (≥70%) +200 · domain complete +150 bonus.

## Badges (~14, with locked previews on the dashboard)
First Steps (master 1 node) · Quiz Whiz (10 quizzes) · On Fire (3-day streak) · Unstoppable
(7-day) · Devoted (30-day) · one **domain badge per domain** (6) · Kilo (1,000 XP) · Mega
(5,000 XP) · Daily Grinder (10 dailies) · Certified (pass an exam) · Polymath (all 6 domains).

## Certificates
On domain completion, a printable certificate (recipient name prompt, domain, date, Talos seal,
verification id = hash of name+domain+date). Rendered in a print window like `exportReportPDF`.
"Learning paths" = the 6 domains; a master "Talos Certified Practitioner" cert when all 6 are done.

## Flashcards (spaced repetition, SM-2-lite)
Seeded deck (~24): ports (22/SSH, 80/HTTP, 443/HTTPS, 53/DNS, 445/SMB, 3389/RDP, 25/SMTP, …),
terms (CIA triad, XSS, CSRF, SQLi, salt vs hash, nonce, TLS handshake, …), payload basics. Each
card: front/back, ease, interval, due. Rate **Again/Hard/Good/Easy** → reschedule; shows due count.

## Daily challenge
Date-seeded pick from a pool (~10): "what port / which header / identify-the-attack-from-a-log /
which tool". A **hint ladder** (3 hints, each reduces the reward), then reveal + XP. One per day.

## Exam simulator
Per cert (Security+, CEH, eJPT, OSCP): a seeded **practice** MCQ mini-bank (clearly labelled — not
official questions), a **timed** run (count-down), score %, pass ≥70%, and a **review** of each
answer with explanations. Designed to load larger banks later via a simple JSON import.

## Deferred — what each needs (for later phases)
- **Sandbox terminal**: per-user isolated container (gVisor/Firecracker or WebContainers) with
  bundled deliberately-vulnerable targets (DVWA/juice-shop), a websocket PTY bridge, time/resource
  caps, network isolation. Big security + ops surface — own project.
- **Leaderboards**: `academy/leaderboard` Firestore collection keyed by uid (+ optional school/team),
  server-validated XP, periodic ranking; privacy opt-in. Needs real accounts (auth already exists).
- **Team CTF tournaments**: challenges + flags + a scoring service, realtime scoreboard (Firestore
  listeners), team membership, start/stop windows, first-blood. A platform in itself.

## Verification
`node --check web/academy.js`; load in real Chrome (cache-bust assets): LEARN buttons open the
Academy; dashboard shows level/XP/streak/badges; study+quiz a node → XP rises, node turns mastered,
domain ring fills; flip/rate a flashcard; solve the daily; run a timed exam; complete a domain →
certificate. No console errors; state persists across reload.

---

# v2 — Expanded learning experience + Firebase (2026-06-03)

## Firebase sync (DONE) — per the user: uploads stay LOCAL (Storage not enabled)
- Academy progress now syncs per-user to **Firestore** `users/{uid}/academy/state` (mirrors chats/scans).
  Backend: `store.get_academy/save_academy`, `GET /api/academy` + `PUT /api/academy` (optional-auth).
  Frontend (`academy.js`): on sign-in, `loadRemote()` adopts the cloud save; every change debounce-pushes
  to the server; **guests stay on `localStorage`**. Firebase token via `firebase.auth().currentUser.getIdToken()`.
- **Resource/book UPLOADS are deliberately unchanged — still local disk under `resources/` (no Firebase Storage).**

## Built this round (DONE, verified in Chrome)
- **Placement test** (day-one): 6 quick Qs → credits the first skill of each domain you get right ("skip what you know").
- **Dashboard 2.0:** skill **ranks** per discipline (Recruit→Analyst→Operator→Elite), a **report card**
  (overall mastery %, quiz **accuracy**, skills, quizzes, badges), an **adaptive study plan** (next-best-lesson +
  **weak-spot focus areas** built from quiz misses), **daily + weekly quests** (progress bars + claim XP), and
  **skill-to-job career fit** (5 roles with a live fit %).
- **Node 2.0:** a **micro-lesson** per skill (25 nodes) with an **ELI5 ↔ Standard ↔ Expert** depth toggle,
  **confidence-based finish** on quizzes, and a **"Stuck? ask the tutor"** button that hands off to the Learn chat.
- **Scenario simulations** (new tab): branching **Incident-Response drill** + **Phishing investigation** with
  instant feedback and an after-action review (more scenarios are easy to add to the `SCENARIOS` array).
- **Milestone confetti** on level-up / badge / domain complete.

## Still deferred — need realtime / multi-user / container infra or licensed content
- **Hands-on cyber range:** in-browser sandboxed vulnerable targets (DVWA/Juice-Shop), reset/snapshot,
  blue-vs-red, BYO-target with an authz gate → needs per-user **containers/VMs** (gVisor/Firecracker/WebContainers)
  + a PTY/websocket bridge + network isolation. A project on its own.
- **Live competition:** global/school/team **leaderboards**, **CTF tournaments + brackets + real-time scoreboard**,
  **head-to-head duels**, **seasons/ladders**, **team XP pools** → need a realtime multi-user backend + anti-cheat
  (build on the existing Firebase auth + Firestore listeners).
- **Community:** reputation/karma + forum + user-written walkthroughs → moderation + social backend.
- **Content depth:** annotated real-CVE timelines (Log4Shell/Heartbleed), clickable interactive diagrams
  (TLS/TCP/OAuth), curated reading/video per topic, full licensed cert banks, shareable LinkedIn credentials
  (needs a hosted verify URL). Smart reminders / weekly-recap email can reuse the existing scheduling.
