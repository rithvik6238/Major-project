# 🛡️ Talos — Security Audit & Cybersecurity Tool Roadmap

*A full audit of the current project plus every tool & feature worth adding to make Talos
a complete learning platform for cybersecurity students and the wider community.*

**Scope:** suggestions only — no code was changed.
**Legend (safety tier for each suggested tool):**

- 🟢 **Passive / safe** — read-only, no permission needed (OSINT, lookups, parsing).
- 🟡 **Active — needs authorization** — touches a target (port scan, dir brute-force). Only run against assets you own or are explicitly allowed to test.
- 🔴 **Intrusive / lab-only** — exploitation or cracking. Restrict to sandboxes / CTF / owned machines.

---

## Part 1 — Audit of the current project

### What's already built (inventory)

Talos is a FastAPI app with a Cerebras-powered tool-calling AI agent and a chat UI. It already ships **~13 AI tools** and a respectable scanner:

| Area | Already present |
|------|-----------------|
| **Web scanner (passive)** | HTTPS/redirect, TLS cert validity & expiry, security headers (HSTS, CSP, X-Frame, etc.), cookie flags, exposed files (`.env`, `.git`, backups), DNS/email (SPF/DMARC/CAA), tech fingerprint, mixed content, `security.txt` |
| **CVE lookup** | Product + version → known CVEs |
| **Brute-force detection** | Auth-log analysis with RandomForest classifier + IsolationForest anomaly detector |
| **AI tools** | scan_website, lookup_cves, analyze_auth_log, search_research, generate_blocklist, send_alert, check_password_strength, generate_password, hash_text, decode_jwt, lookup_ip, get_defense_status |
| **Security utilities** | Password strength + HIBP breach check (k-anonymity), strong-password generator, MD5/SHA hashing, JWT decode, IP geo/reputation |
| **Defense (blue team)** | Self-defense middleware: auto-detects brute-force / credential-stuffing / flooding / SQLi/XSS/path-traversal/Log4Shell probes and auto-blocks IPs; admin dashboard at `/admin` |
| **Research** | OpenAlex / Semantic Scholar / CORE literature search with citations |
| **Mitigation** | Generates fail2ban / iptables / ufw / Windows-firewall block rules |
| **Platform** | Firebase email/password auth, per-user Firestore chat history, scan history + PDF export, alerts (email/Slack), Learn mode, voice mode, 14 chat widgets |
| **Quality** | Modular `app/scanner` + `app/ai` packages, pytest tests, CLI diagnostic scripts |

### Strengths ✅

- Clean, modular architecture (`scanner/`, `ai/`, clear tool dispatch layer) — new tools slot in easily.
- Strong **ethics posture**: passive/non-destructive scanning is the default and is documented.
- **Privacy-preserving** breach check (only a SHA-1 prefix leaves the machine).
- Secrets are properly `.gitignore`d (`.env`, `key.json`, `*.pem`, firebase config).
- Tests + CLI diagnostics already exist.

### Gaps & security findings ⚠️ (worth fixing before adding more)

1. **SSRF risk in the scanner.** `app/scanner/net.py` computes `is_private` / `is_loopback` for the target but `engine.scan()` never *refuses* private/internal targets. A user (or the AI) could point a scan at `127.0.0.1`, `169.254.169.254` (cloud metadata), or internal RFC-1918 hosts. **Recommend:** block private/loopback/link-local/metadata IPs by default, with an explicit opt-in for localhost lab use.
2. **Secrets are live in the working folder.** `.env` holds real API keys (3 populated `*_KEY` lines) and a real `SECURITY_ALERT_EMAIL`; `key.json` is a **Firebase admin service-account** (full project privileges). They're gitignored — good — but rotate any key ever pasted into chat/email, and scope the service account to least privilege.
3. **`AUTH_REQUIRED=false` by default.** The chat + scan APIs are open to anyone who can reach the server. Fine for local dev; risky if deployed.
4. **No per-target authorization gate / rate limiting on `/api/scan`.** Because the app scans arbitrary third-party URLs, an open deployment could be abused as a scanning proxy. **Recommend:** auth + a "I'm authorized to test this target" confirmation + per-IP rate limiting before any active tool ships.
5. **Single shared admin token** (`_admin_token`) for `/admin`. Ensure it's long, random, env-only, and rotated.
6. **`verify=False` on the content client** is intentional (so broken-cert sites can still be analyzed) — keep it, but make sure TLS validity is *only* judged by `tls_check`, which it is. Just documenting it as a deliberate choice.

> 🔑 **Golden rule for everything below:** the moment a tool goes from *reading public info* to *touching a target*, gate it behind an authorization check and log who ran it. That single guardrail keeps the platform legal and teachable.

---

## Part 2 — New tools to add (the complete list)

### A. Network & Recon — *the "nmap" toolkit* 🌐

| Tool | What it does | Tier | Build with |
|------|--------------|------|-----------|
| **Port scanner** | TCP-connect scan of common/well-known/custom port ranges — the core nmap-style feature | 🟡 | `asyncio` sockets, or `python-nmap` / `nmap` binary |
| **Service & version detection** | Banner-grab open ports to identify service + version (feeds straight into existing `lookup_cves`) | 🟡 | socket banner read, `nmap -sV` |
| **OS fingerprinting** | Guess OS from TTL / TCP-stack behaviour | 🟡 | `nmap -O`, `p0f` |
| **Host discovery / ping sweep** | Find live hosts in a subnet (ICMP/ARP/TCP ping) | 🟡 | `scapy`, `nmap -sn` |
| **Traceroute / path map** | Map network hops to a host, visualize with the existing network-diagram widget | 🟢 | `scapy`, system `traceroute` |
| **Subdomain enumeration** | Discover subdomains via wordlist brute + passive sources | 🟢/🟡 | `dnspython`, crt.sh, Subfinder-style |
| **DNS enumeration** | Pull A/AAAA/MX/NS/TXT/SOA/CNAME, test for zone transfer (AXFR) | 🟢 | `dnspython` |
| **Reverse DNS / PTR** | IP → hostname, and reverse-IP "what else is hosted here" | 🟢 | `dnspython`, sameip APIs |
| **WHOIS lookup** | Domain/IP registration, owner, dates, registrar | 🟢 | `python-whois`, RDAP |
| **ASN / IP-range lookup** | Map IP → ASN → owning org and announced ranges | 🟢 | Team Cymru, BGPView API |
| **MAC vendor lookup** | OUI → hardware vendor (useful for LAN recon) | 🟢 | local OUI database |
| **Banner grabber** | Generic TCP banner pull for any host:port | 🟡 | raw sockets |
| **SMB / NetBIOS enum** | List shares, OS, signing status on Windows hosts | 🟡 | `impacket`, `smbprotocol` |
| **SNMP enum** | Walk SNMP for device info with common community strings | 🟡 | `pysnmp` |
| **SSL/TLS deep scan** | Full cipher-suite / protocol / cert-chain audit → SSL-Labs-style grade (extends current TLS check) | 🟢 | `sslyze`, `cryptography` |
| **Network range visualizer** | Turn scan results into a topology map in chat | 🟢 | existing network-diagram widget |

### B. Web Application Testing 🕸️

| Tool | What it does | Tier | Build with |
|------|--------------|------|-----------|
| **Directory / file brute-force** | Discover hidden paths & files with wordlists (gobuster/dirb/ffuf-style) | 🟡 | `httpx` + SecLists wordlists |
| **Virtual-host discovery** | Find vhosts on the same IP via Host-header fuzzing | 🟡 | `httpx` |
| **robots.txt / sitemap parser** | Harvest disallowed paths & sitemap URLs as a recon map | 🟢 | `httpx`, `xml` |
| **CMS / tech detector** | WhatWeb/Wappalyzer-style fingerprint (extends current fingerprint) | 🟢 | `python-Wappalyzer`, signatures |
| **WordPress scanner** | Enumerate version, plugins, themes, users (wpscan-style) | 🟡 | REST API + signatures |
| **WAF detector** | Identify CloudFlare/Akamai/etc. in front of a site (wafw00f-style) | 🟢 | signature responses |
| **HTTP methods check** | Test for risky OPTIONS/PUT/DELETE/TRACE | 🟡 | `httpx` |
| **CORS misconfig check** | Detect overly permissive `Access-Control-Allow-*` | 🟢 | `httpx` |
| **Open-redirect tester** | Safely flag redirect params that bounce off-site | 🟡 | `httpx` |
| **SQL-injection safe probe** | Non-destructive error/time-based indicators only (educational, never data exfil) | 🔴 | controlled payloads, lab targets |
| **Reflected-XSS safe probe** | Detect unescaped reflection of a marker, no payload execution | 🔴 | marker reflection |
| **Security-header deep grader** | Expand current header check into a graded report w/ exact fixes | 🟢 | already have the base |
| **Cookie & session analyzer** | Flag weak/long-lived/predictable session cookies | 🟢 | `httpx` |
| **GraphQL introspection check** | Detect exposed GraphQL schema introspection | 🟢 | `httpx` |
| **API endpoint discovery** | Crawl JS/links for hidden API routes & secrets | 🟢 | `httpx`, regex |
| **Login / admin-panel finder** | Locate common admin URLs | 🟡 | wordlist |
| **Subresource Integrity (SRI) check** | Flag third-party scripts loaded without integrity hashes | 🟢 | HTML parse |
| **Parameter fuzzer** | Discover hidden GET/POST params (Arjun-style) | 🟡 | wordlist |

### C. OSINT & Threat Intelligence 🔎

| Tool | What it does | Tier | Build with |
|------|--------------|------|-----------|
| **Email breach OSINT** | Which breaches an *email* appears in (you already do passwords) | 🟢 | HIBP API, intelx |
| **Username enumeration** | Find a username across 300+ sites (Sherlock-style) | 🟢 | site signatures |
| **Certificate-transparency search** | All certs/subdomains ever issued for a domain | 🟢 | crt.sh, Censys |
| **VirusTotal lookup** | Reputation of a URL/IP/domain/file-hash from 70+ engines | 🟢 | VirusTotal API |
| **AbuseIPDB / GreyNoise** | Is this attacking IP a known abuser / mass scanner? (great with brute-force results) | 🟢 | AbuseIPDB, GreyNoise APIs |
| **Shodan / Censys host lookup** | Internet-wide view of an IP's open ports, services, banners, known CVEs | 🟢 | Shodan, Censys APIs |
| **Wayback / archive history** | Historical snapshots & old endpoints of a site | 🟢 | Wayback Machine API |
| **Google-dork generator** | Build targeted search-engine recon queries | 🟢 | template library |
| **Document-metadata (EXIF) extractor** | Pull author/GPS/software from images & docs | 🟢 | `exiftool`, `Pillow` |
| **Phone-number OSINT** | Carrier, region, line type | 🟢 | `phonenumbers` |
| **Domain / company profiler** | Aggregate WHOIS + DNS + tech + related domains into one report | 🟢 | combines A & B tools |
| **Paste / leak search** | Search public paste sites for a keyword/domain | 🟢 | intelx, psbdmp |
| **IOC enrichment (threat feeds)** | Cross-check IPs/hashes/domains against open threat feeds | 🟢 | AlienVault OTX, MISP, abuse.ch |
| **Phishing-URL analyzer** | Score a suspicious link (lookalike domain, redirects, age, reputation) | 🟢 | URLScan, heuristics |
| **Social-footprint mapper** | Aggregate a target's public social presence | 🟢 | public APIs |

### D. Forensics, Crypto & Reverse Engineering 🔬

| Tool | What it does | Tier | Build with |
|------|--------------|------|-----------|
| **Generic log analyzer** | Parse Apache/Nginx/Windows-event/syslog for anomalies (extends auth-log analysis) | 🟢 | `pandas`, regex |
| **PCAP analyzer** | Read packet captures: top talkers, protocols, suspicious flows, extracted creds | 🟢 | `scapy`, `pyshark` |
| **Hash identifier** | Detect hash type from format (hashid-style) | 🟢 | regex patterns |
| **Hash cracker (dictionary)** | Educational wordlist attack on a hash — *lab/CTF only* | 🔴 | `hashlib`, wordlists |
| **Online hash lookup** | Reverse common hashes via public databases | 🟢 | hash-lookup APIs |
| **File-type / magic-bytes ID** | Identify true file type regardless of extension | 🟢 | `python-magic` |
| **Strings extractor** | Pull printable strings from a binary | 🟢 | builtin |
| **Entropy analyzer** | Detect encryption/packing/embedded secrets via entropy | 🟢 | `math`, `numpy` |
| **Steganography detect/extract** | Find hidden data in images/audio | 🟡 | `stegano`, `zsteg` |
| **EXIF / metadata forensics** | Deep metadata + tamper indicators | 🟢 | `exiftool` |
| **YARA scanner** | Match files against malware-pattern rules | 🟢 | `yara-python` |
| **Malware hash reputation** | Check a file hash against known-malware DBs | 🟢 | VirusTotal, MalwareBazaar |
| **Email-header analyzer** | Trace delivery path, validate SPF/DKIM/DMARC, spot spoofing | 🟢 | header parse |
| **JWT cracker** | Brute weak HMAC secrets on a token (you already *decode*) — lab/CTF | 🔴 | `hashlib`, wordlist |
| **Memory/disk artifact basics** | Teach Volatility/Autopsy workflows with guided steps | 🟡 | `volatility3` |
| **Forensic timeline builder** | Merge log/file timestamps into one timeline | 🟢 | `pandas` |

### E. Crypto & Encoding utilities (CTF/student staples) 🧮

| Tool | What it does | Tier |
|------|--------------|------|
| **Multi-encoder/decoder** | Base32/64/85, hex, URL, HTML, ROT13, binary, Morse — CyberChef-lite | 🟢 |
| **Classical-cipher kit** | Caesar/Vigenère/Atbash/rail-fence/substitution solver + frequency analysis | 🟢 |
| **XOR brute-forcer** | Recover single/multi-byte XOR keys | 🟢 |
| **Cipher identifier** | Guess the cipher/encoding from a sample | 🟢 |
| **Symmetric crypto demo** | AES/Fernet encrypt-decrypt teaching tool | 🟢 |
| **RSA toolkit** | Small-key factoring demo, key parsing, common-modulus teaching | 🟢 |
| **HMAC / signature tool** | Generate & verify HMACs | 🟢 |
| **TOTP / 2FA tool** | Generate & validate authenticator codes | 🟢 |
| **Hash-everything** | Extend current hashing with bcrypt/argon2/CRC/NTLM | 🟢 |

### F. Defensive / Blue-team additions 🛡️

| Tool | What it does | Tier |
|------|--------------|------|
| **MITRE ATT&CK mapper** | Map findings/log events to ATT&CK techniques | 🟢 |
| **Sigma/YARA rule generator** | Turn an attack pattern into a detection rule | 🟢 |
| **Firewall-rule generator+** | Extend current blocklist to Cisco ASA, pf, nftables, cloud SGs | 🟢 |
| **Incident-report generator** | Auto-draft an incident write-up from defense events | 🟢 |
| **Vulnerability prioritizer** | Score findings by CVSS + exploitability (EPSS/KEV) | 🟢 |
| **Compliance checker** | Map a scan to OWASP Top 10 / CIS / PCI checklist items | 🟢 |

---

## Part 3 — Platform & learning features (for students *and* the community) 🎓

These turn Talos from a tool into a **learning platform**:

- **CTF practice mode** — built-in challenges (crypto, web, forensics, OSINT) with flag submission, hints, and a scoreboard.
- **Guided learning paths** — "Recon → Scanning → Web → Forensics" tracks with progress, badges, and XP.
- **Interactive labs** — safe, sandboxed targets to practice each tool against (no external systems touched).
- **Cheat-sheet library** — nmap/curl/hydra/john command references, payload lists, port tables — searchable in chat.
- **Command builder** — fill a form, get the exact `nmap`/`ffuf`/`sqlmap` command + an explanation of every flag.
- **Glossary & flashcards** — terms, quizzes (you already have a quiz widget) for exam/cert prep (Security+, CEH, OSCP).
- **MITRE ATT&CK & OWASP explorers** — interactive, clickable references with real examples.
- **Methodology checklists** — pentest/bug-bounty/IR checklists you can tick through and export.
- **Report generator** — professional pentest/VAPT report templates (exec summary + findings + remediation), export to PDF (you already do PDF).
- **Practice-target directory** — curated links to DVWA, Juice Shop, HackTheBox, TryHackMe, VulnHub, picoCTF.
- **Community library** — share (anonymized) scan templates, wordlists, notes, and write-ups; upvote the best.
- **Wordlist & payload manager** — bundle SecLists/PayloadsAllTheThings, searchable and selectable per tool.
- **"Explain this finding" everywhere** — one click → the AI explains any result at beginner/intermediate/expert depth (leverages Learn mode).
- **Live threat dashboard** — community-wide (anonymized) attack stats feeding the world-threat-map widget.
- **Certification study mode** — question banks + simulated exams mapped to Security+/CEH/OSCP objectives.

---

## Part 4 — Suggested build order (phased roadmap)

**Phase 0 — Harden first (do before any active tool):**
block private/internal scan targets (SSRF fix), add an "authorized to test" gate + rate limiting, turn on `AUTH_REQUIRED` for deployments, rotate/scope secrets.

**Phase 1 — Highest student value, low risk:**
port scanner + service detection, subdomain & DNS enumeration, WHOIS, Shodan/VirusTotal/AbuseIPDB enrichment, multi-encoder/decoder, hash identifier, directory brute-force. *(These cover the "nmap IP scan" request and most CTF/recon needs.)*

**Phase 2 — Web & OSINT depth:**
SSL/TLS deep scan, CMS/WAF/WordPress detection, CORS/methods/GraphQL checks, certificate-transparency search, username enumeration, email-header & document-metadata analysis.

**Phase 3 — Forensics & crypto:**
PCAP & generic log analyzer, EXIF/steganography/YARA, classical-cipher & XOR kit, hash cracking (lab-gated).

**Phase 4 — Learning platform:**
CTF mode, learning paths, command builder, cheat sheets, report generator, community library.

> Every new tool plugs into the existing pattern: add a schema entry in `app/ai/tools.py`, a dispatch branch, a module under `app/scanner/` (or a new `app/recon/` / `app/forensics/`), and reuse the chat widgets for results.

---

## Part 5 — Ethics, legal & safety guardrails (non-negotiable)

- **Authorization gate** on every 🟡/🔴 tool: scope-confirmation checkbox + logged consent before it runs.
- **Default to passive.** Active scanning off until the user affirms ownership/permission.
- **Block internal/private/metadata targets** unless explicitly in a local-lab mode.
- **Rate-limit & log** all active tools to prevent abuse and stay within legal "authorized testing" bounds.
- **Teach the law:** surface a one-liner that unauthorized scanning/exploitation may violate the CFAA (US), the Computer Misuse Act (UK), India's IT Act §43/§66, and equivalents — *only test what you own or are written-authorized to test.*
- **Lab-only banners** on 🔴 tools (SQLi/XSS/hash-cracking/JWT-cracking) pointing users at DVWA/Juice Shop/HTB instead of live sites.

---

## Appendix — external resources to reference (don't reinvent)

- **Wordlists:** SecLists, RockYou, dirb/dirbuster lists, fuzzdb.
- **Payloads:** PayloadsAllTheThings, XSS/SQLi cheat sheets.
- **Practice:** DVWA, OWASP Juice Shop, HackTheBox, TryHackMe, VulnHub, picoCTF, OverTheWire.
- **Data sources/APIs:** Shodan, Censys, VirusTotal, AbuseIPDB, GreyNoise, HIBP, crt.sh, AlienVault OTX, MalwareBazaar, NVD/CVE, EPSS, CISA KEV.
- **Frameworks to mirror:** MITRE ATT&CK, OWASP Top 10 / WSTG, CIS Benchmarks, NIST CSF.
- **Python libs:** `python-nmap`, `scapy`, `dnspython`, `python-whois`, `sslyze`, `impacket`, `pysnmp`, `pyshark`, `yara-python`, `python-magic`, `Pillow`/`exiftool`, `phonenumbers`, `cryptography`, `pwntools`.

---

*Generated as an audit + planning document for the Talos project. No application code was modified.*
