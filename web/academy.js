/* Talos Academy — gamified learning hub (self-contained, localStorage-backed).
   Opened from the sidebar LEARN nav; builds its own overlay. window.Academy API. */
(function () {
  "use strict";

  // ---------------- helpers ----------------
  const $ = (s, r = document) => r.querySelector(s);
  const el = (t, c, h) => { const e = document.createElement(t); if (c) e.className = c; if (h != null) e.innerHTML = h; return e; };
  const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m])));
  const md = (s) => esc(s).replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>");
  const norm = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const todayKey = () => new Date().toISOString().slice(0, 10);
  const yesterKey = () => new Date(Date.now() - 86400000).toISOString().slice(0, 10);
  function hash(str) { let h = 0; for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) | 0; return h; }
  function fmtTime(s) { const m = Math.floor(s / 60), x = s % 60; return m + ":" + String(x).padStart(2, "0"); }

  // ---------------- state ----------------
  const KEY = "talos-academy";
  const S = Object.assign({ xp: 0, badges: [], skills: {}, streak: 0, lastActive: null,
    cards: {}, daily: {}, exams: {}, quizzes: 0, dailies: 0, cardsReviewed: 0, name: "",
    placement: false, depth: "normal", attempts: {}, wrong: {}, quests: {}, scenarios: {}, goal: null },
    (() => { try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch (e) { return {}; } })());

  // Academy progress is local-only.
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(S)); } catch (e) { /* noop */ }
  }

  // ---------------- content: levels ----------------
  const LEVELS = [
    { lvl: 1, xp: 0, title: "Novice" }, { lvl: 2, xp: 100, title: "Initiate" }, { lvl: 3, xp: 300, title: "Apprentice" },
    { lvl: 4, xp: 600, title: "Analyst" }, { lvl: 5, xp: 1000, title: "Operator" }, { lvl: 6, xp: 1500, title: "Specialist" },
    { lvl: 7, xp: 2200, title: "Hunter" }, { lvl: 8, xp: 3000, title: "Breaker" }, { lvl: 9, xp: 4000, title: "Expert" },
    { lvl: 10, xp: 5500, title: "Elite" }, { lvl: 11, xp: 7500, title: "Master" }, { lvl: 12, xp: 10000, title: "Legend" },
  ];
  function levelInfo(xp) {
    let cur = LEVELS[0];
    for (const l of LEVELS) if (xp >= l.xp) cur = l;
    const next = LEVELS.find((l) => l.xp > xp);
    const span = next ? next.xp - cur.xp : 1;
    const into = xp - cur.xp;
    return { lvl: cur.lvl, title: cur.title, next, pct: next ? Math.round((into / span) * 100) : 100, into, span, toNext: next ? next.xp - xp : 0 };
  }

  // ---------------- content: skill tree ----------------
  const Q = (q, opts, a, why) => ({ q, opts, a, why });
  const DOMAINS = [
    { id: "recon", name: "Recon & OSINT", icon: "🔍", color: "#2ee6c4", nodes: [
      { id: "recon1", title: "Footprinting 101", blurb: "Passive vs active recon — gathering public information before ever touching the target.",
        quiz: [Q("Which is PASSIVE reconnaissance?", ["Port-scanning the server", "Reading the company's public LinkedIn", "Brute-forcing a login", "Fuzzing an API"], 1, "Passive recon only uses public info and never touches the target directly.")] },
      { id: "recon2", title: "DNS & Subdomains", blurb: "A/MX/TXT/NS records, zone transfers, and subdomain enumeration.",
        quiz: [Q("Which record maps a host to an IPv4 address?", ["MX", "A", "TXT", "CNAME"], 1, "An A record maps a hostname to an IPv4 address."),
               Q("SPF / DKIM / DMARC are published as which record?", ["A", "PTR", "TXT", "SRV"], 2, "Email-auth policies live in TXT records.")] },
      { id: "recon3", title: "Cert Transparency & Wayback", blurb: "crt.sh and the Wayback Machine surface subdomains and forgotten assets.",
        quiz: [Q("What does crt.sh reveal?", ["Open ports", "Issued TLS certificates & subdomains", "Password hashes", "Running processes"], 1, "Certificate Transparency logs list issued certs, exposing subdomains.")] },
      { id: "recon4", title: "Dorking & People OSINT", blurb: "Google dorks and people-search to find exposed files and identities.",
        quiz: [Q("`site:x.com filetype:pdf` does what?", ["Scans for vulns", "Finds PDFs on that domain", "Cracks PDFs", "Blocks crawlers"], 1, "It restricts results to PDFs hosted on the domain.")] },
    ] },
    { id: "web", name: "Web App Security", icon: "🐛", color: "#ff8a3d", nodes: [
      { id: "web1", title: "HTTP & the Web", blurb: "Methods, status codes, headers, cookies — how requests and responses work.",
        quiz: [Q("Which method should be SAFE / read-only?", ["POST", "DELETE", "GET", "PUT"], 2, "GET should not change state — it's a read.")] },
      { id: "web2", title: "SQL Injection", blurb: "Untrusted input reaching a SQL query lets attackers read or alter the database.",
        quiz: [Q("Best fix for SQL injection?", ["Hide error messages", "Parameterised / prepared statements", "Use HTTPS", "Rename the table"], 1, "Parameterised queries separate code from data."),
               Q("`' OR '1'='1` is a classic…", ["XSS", "CSRF", "SQL injection", "SSRF"], 2, "It tampers with the SQL logic.")] },
      { id: "web3", title: "Cross-Site Scripting", blurb: "Injecting JavaScript that runs in another user's browser.",
        quiz: [Q("XSS primarily runs where?", ["On the database", "In the victim's browser", "On the firewall", "In DNS"], 1, "XSS executes attacker JS in the victim's browser context.")] },
      { id: "web4", title: "Auth, Sessions & CSRF", blurb: "Session cookies, CSRF tokens, and SameSite protections.",
        quiz: [Q("What defends against CSRF?", ["SameSite cookies / CSRF tokens", "MD5 hashing", "A bigger DB", "Port knocking"], 0, "Anti-CSRF tokens and SameSite cookies stop forged cross-site requests.")] },
      { id: "web5", title: "SSRF & Advanced", blurb: "Making the server fetch attacker-chosen URLs (cloud metadata, internal hosts).",
        quiz: [Q("SSRF tricks the SERVER into…", ["Deleting logs", "Fetching attacker-controlled URLs", "Encrypting disk", "Rotating keys"], 1, "SSRF makes the server issue requests the attacker controls.")] },
    ] },
    { id: "crypto", name: "Cryptography", icon: "🔑", color: "#b08bff", nodes: [
      { id: "crypto1", title: "Encoding vs Encryption", blurb: "Base64 is reversible with no key; encryption needs a key; hashing is one-way.",
        quiz: [Q("Base64 is…", ["Encryption", "Hashing", "Encoding (no key)", "A cipher mode"], 2, "Base64 is encoding — trivially reversible, not secret.")] },
      { id: "crypto2", title: "Hashing & Salts", blurb: "One-way hashes, why salts matter, and slow hashes for passwords.",
        quiz: [Q("Why add a salt before hashing passwords?", ["Speed", "Make equal passwords hash differently", "Shrink the hash", "Encrypt it"], 1, "Salts defeat rainbow tables and hide identical passwords."),
               Q("Good for password hashing?", ["MD5", "SHA-1", "bcrypt / argon2", "CRC32"], 2, "bcrypt/argon2 are deliberately slow + salted.")] },
      { id: "crypto3", title: "Symmetric & Modes", blurb: "AES, keys, IVs, and why ECB mode leaks patterns.",
        quiz: [Q("Which AES mode leaks patterns and is unsafe?", ["GCM", "CBC", "ECB", "CTR"], 2, "ECB encrypts identical blocks identically — it leaks structure.")] },
      { id: "crypto4", title: "Asymmetric & TLS", blurb: "Public/private keys, certificates, and the TLS handshake.",
        quiz: [Q("In TLS, the certificate proves…", ["The server's identity", "Your password", "The DB schema", "The OS version"], 0, "The cert binds a public key to a verified identity.")] },
    ] },
    { id: "forensics", name: "Forensics & Analysis", icon: "🔬", color: "#ff6f9c", nodes: [
      { id: "for1", title: "Files & Metadata", blurb: "Magic bytes, EXIF, and what file headers reveal.",
        quiz: [Q("EXIF data in a photo can leak…", ["GPS location", "The DB password", "Open ports", "The TLS cipher"], 0, "EXIF often contains GPS coordinates and device info.")] },
      { id: "for2", title: "Memory & Disk", blurb: "Volatile memory captures secrets; disk images preserve evidence.",
        quiz: [Q("Where might you find a key NOT on disk?", ["In RAM (memory dump)", "In the BIOS logo", "In the MAC address", "In the favicon"], 0, "Secrets often live in volatile memory while running.")] },
      { id: "for3", title: "Log Analysis", blurb: "Spotting brute force, scanning, and exfiltration in logs.",
        quiz: [Q("200 failed logins from one IP in 2 min =", ["Normal", "Brute force", "A backup", "A CDN"], 1, "A burst of failed auths is a brute-force pattern.")] },
      { id: "for4", title: "Steganography", blurb: "Hiding data inside images, audio, or whitespace.",
        quiz: [Q("Steganography means…", ["Encrypting data", "Hiding data inside other data", "Deleting data", "Compressing data"], 1, "Stego conceals the existence of the message.")] },
    ] },
    { id: "network", name: "Network & Recon", icon: "📡", color: "#6d8bff", nodes: [
      { id: "net1", title: "Ports & Protocols", blurb: "Well-known ports and the protocols behind them.",
        quiz: [Q("Which port is HTTPS?", ["21", "80", "443", "3389"], 2, "443 is HTTP over TLS."),
               Q("SSH listens on…", ["22", "23", "25", "53"], 0, "SSH defaults to TCP 22.")] },
      { id: "net2", title: "Scanning with nmap", blurb: "Host discovery, SYN scans, service/version detection.",
        quiz: [Q("nmap flag for a SYN 'stealth' scan?", ["-sS", "-sV", "-O", "-p-"], 0, "-sS is the half-open SYN scan.")] },
      { id: "net3", title: "Packet Analysis", blurb: "Reading traffic with Wireshark/tcpdump.",
        quiz: [Q("Tool to capture & inspect packets?", ["Wireshark", "Photoshop", "Excel", "nginx"], 0, "Wireshark is the classic packet analyzer.")] },
      { id: "net4", title: "Pivoting & Tunneling", blurb: "Using a foothold to reach internal networks (SSH tunnels, proxies).",
        quiz: [Q("Pivoting lets an attacker…", ["Reach internal hosts via a foothold", "Encrypt disks", "Rotate certs", "Patch the OS"], 0, "Pivoting routes traffic through a compromised host into the internal net.")] },
    ] },
    { id: "defense", name: "Defense / Blue-team", icon: "🛡️", color: "#36d399", nodes: [
      { id: "def1", title: "Hardening & Headers", blurb: "Security headers (HSTS, CSP, X-Frame-Options) and safe defaults.",
        quiz: [Q("Which header forces HTTPS?", ["X-Frame-Options", "HSTS (Strict-Transport-Security)", "Server", "Accept"], 1, "HSTS tells browsers to always use HTTPS.")] },
      { id: "def2", title: "IDS/IPS & SIEM", blurb: "Detecting and correlating attacks across logs.",
        quiz: [Q("A SIEM mainly does what?", ["Encrypts disks", "Collects & correlates security logs", "Scans ports", "Hosts websites"], 1, "A SIEM aggregates and correlates events for detection.")] },
      { id: "def3", title: "Brute-force Defense", blurb: "Rate limits, lockouts, MFA, and tools like fail2ban.",
        quiz: [Q("Best stops password brute force?", ["Longer error text", "Rate-limit + lockout + MFA", "A bigger CPU", "Disabling logs"], 1, "Throttling, lockouts and MFA defeat guessing.")] },
      { id: "def4", title: "Incident Response", blurb: "The IR lifecycle: prepare, detect, contain, eradicate, recover, learn.",
        quiz: [Q("First IR step after detection is usually…", ["Delete everything", "Contain the threat", "Email customers", "Reinstall Windows"], 1, "Containment limits damage before eradication/recovery.")] },
    ] },
  ];
  const NODE_BY_ID = {}; DOMAINS.forEach((d) => d.nodes.forEach((n, i) => { NODE_BY_ID[n.id] = { d, n, i }; }));
  const TOTAL_NODES = DOMAINS.reduce((a, d) => a + d.nodes.length, 0);

  // ---------------- content: flashcards / daily / exams ----------------
  const CARDS = [
    ["p22", "Port 22", "SSH — secure remote shell"], ["p80", "Port 80", "HTTP — unencrypted web"],
    ["p443", "Port 443", "HTTPS — TLS-encrypted web"], ["p53", "Port 53", "DNS — name resolution"],
    ["p445", "Port 445", "SMB — Windows file sharing"], ["p3389", "Port 3389", "RDP — Remote Desktop"],
    ["p25", "Port 25", "SMTP — sending email"], ["p21", "Port 21", "FTP — file transfer"],
    ["p3306", "Port 3306", "MySQL database"], ["cia", "CIA triad", "Confidentiality · Integrity · Availability"],
    ["xss", "XSS", "Inject JS that runs in a victim's browser"], ["csrf", "CSRF", "Trick a logged-in user into a request"],
    ["sqli", "SQL injection", "Inject SQL via input to read/alter the DB"], ["ssrf", "SSRF", "Make the server fetch attacker URLs"],
    ["salt", "Salt", "Random value added before hashing"], ["nonce", "Nonce", "Number used once — stops replay"],
    ["hve", "Hash vs Encrypt", "Hash = one-way; encryption = reversible with a key"], ["tls", "TLS handshake", "Negotiate cipher + exchange keys"],
    ["rce", "RCE", "Remote Code Execution"], ["lfi", "LFI", "Local File Inclusion — read server files"],
    ["pe", "Privilege escalation", "Gain higher rights (user → root)"], ["mitm", "MITM", "Intercept traffic between two parties"],
    ["jwt", "JWT", "Signed header.payload.signature token"], ["hsts", "HSTS", "Header that forces HTTPS"],
  ].map(([id, f, b]) => ({ id, f, b }));

  const DAILY = [
    { q: "200 failed SSH logins from one IP in 2 minutes — what attack?", a: "brute force", hints: ["It targets authentication", "Many guesses", "Think fail2ban"] },
    { q: "Which response header stops clickjacking (framing)?", a: "x-frame-options", hints: ["A response header", "Controls framing", "Or CSP frame-ancestors"] },
    { q: "What port does HTTPS use?", a: "443", hints: ["HTTP + TLS", "Three digits", "4_3"] },
    { q: "`' OR '1'='1` in a login is which attack?", a: "sql injection", hints: ["Targets the database", "Breaks a query", "SQLi"] },
    { q: "Tool to capture & analyze packets?", a: "wireshark", hints: ["GUI sniffer", "Shark + wire", "Open-source"] },
    { q: "Hash you should NOT use for passwords?", a: "md5", hints: ["128-bit", "3 letters + digit", "Too fast"] },
    { q: "Record that stops spoofed email (policy)?", a: "dmarc", hints: ["Builds on SPF+DKIM", "A TXT record", "D____"] },
    { q: "nmap flag for a SYN stealth scan?", a: "-sS", hints: ["Half-open", "Dash + two letters", "-sS"] },
    { q: "Hash + ___ passwords before storing.", a: "salt", hints: ["Random per user", "Beats rainbow tables", "4 letters"] },
    { q: "Making the server fetch internal URLs is…", a: "ssrf", hints: ["Server-Side ___", "Cloud metadata risk", "S___"] },
  ];

  const EXAMS = [
    { id: "secplus", name: "CompTIA Security+", mins: 5, q: [
      Q("Which BEST provides confidentiality?", ["Hashing", "Encryption", "Logging", "Backups"], 1, "Encryption keeps data secret."),
      Q("MFA combines factors like…", ["Two passwords", "Password + phone code", "Two usernames", "Two emails"], 1, "Something you know + something you have."),
      Q("A salted hash mainly protects…", ["Network speed", "Stored passwords", "DNS", "Certificates"], 1, "Salts protect stored password hashes."),
      Q("Principle of least privilege means…", ["Admin for all", "Only the access needed", "No logging", "Shared accounts"], 1, "Grant the minimum rights required."),
      Q("HTTPS uses which port by default?", ["80", "443", "22", "25"], 1, "443."),
      Q("Which is a phishing red flag?", ["Expected newsletter", "Urgent 'verify now' link", "Signed update", "Internal memo"], 1, "Urgency + credential link = phishing."),
    ] },
    { id: "ceh", name: "Certified Ethical Hacker", mins: 5, q: [
      Q("First phase of ethical hacking?", ["Exploitation", "Reconnaissance", "Reporting", "Clearing tracks"], 1, "Recon comes first."),
      Q("nmap -sV does what?", ["Ping sweep", "Service/version detection", "OS only", "DoS"], 1, "-sV probes service versions."),
      Q("ARP spoofing enables…", ["Disk encryption", "MITM on a LAN", "DNS signing", "TLS"], 1, "ARP spoofing redirects LAN traffic."),
      Q("A reverse shell connects…", ["Target → attacker", "Attacker → DNS", "DB → DB", "Router → ISP"], 0, "The victim calls back to the attacker."),
      Q("Which is enumeration?", ["Listing SMB shares/users", "Encrypting files", "Patching", "Backups"], 0, "Enumeration extracts users/shares/services."),
      Q("Hydra is used for…", ["Packet capture", "Online password brute force", "Disk imaging", "Compiling"], 1, "Hydra brute-forces login services."),
    ] },
    { id: "ejpt", name: "eLearnSecurity eJPT", mins: 5, q: [
      Q("You found port 80 open. Next?", ["Give up", "Enumerate the web app", "Reboot", "Encrypt"], 1, "Enumerate the service you found."),
      Q("Directory brute-forcing tool?", ["gobuster/dirb", "Excel", "Photoshop", "nginx"], 0, "gobuster/dirb find hidden paths."),
      Q("Pivoting requires first a…", ["Foothold on a host", "New laptop", "DNS server", "Printer"], 0, "You pivot through a compromised host."),
      Q("Hashcat is for…", ["Cracking hashes offline", "Packet capture", "Scanning", "Logging"], 0, "Hashcat cracks captured hashes."),
      Q("LinPEAS helps find…", ["Privilege-escalation paths on Linux", "Open ports", "TLS bugs", "DNS records"], 0, "LinPEAS enumerates privesc vectors."),
      Q("A SYN scan is requested with…", ["-sS", "-sin", "-syn", "-ss-only"], 0, "nmap -sS."),
    ] },
    { id: "oscp", name: "OSCP (practice)", mins: 7, q: [
      Q("OSCP motto?", ["Patch Tuesday", "Try Harder", "Move Fast", "Ship It"], 1, "Offensive Security's mantra."),
      Q("After a low-priv shell you seek…", ["Privilege escalation", "A coffee", "A reboot", "More email"], 0, "Escalate from user to root/SYSTEM."),
      Q("Kernel exploits are used for…", ["Privilege escalation", "Recon", "DNS", "Backups"], 0, "A vulnerable kernel can grant root."),
      Q("Stabilising a shell often uses…", ["python pty + stty raw", "Excel macros", "DNS", "ARP"], 0, "Upgrade to a full TTY."),
      Q("Buffer overflow control target is the…", ["Return address (EIP)", "MAC address", "Hostname", "Favicon"], 0, "Overwriting EIP redirects execution."),
      Q("Documentation matters because…", ["Exam requires a report", "It's optional", "It slows you", "Nobody reads it"], 0, "OSCP is graded on the report too."),
    ] },
  ];

  // ---------------- gamification ----------------
  const nodeMastered = (id) => !!(S.skills[id] && S.skills[id].quiz);
  const nodeStudied = (id) => !!(S.skills[id] && S.skills[id].study);
  const masteredCount = () => Object.keys(S.skills).filter(nodeMastered).length;
  const masteredInDomain = (d) => d.nodes.filter((n) => nodeMastered(n.id)).length;
  const domainComplete = (d) => masteredInDomain(d) === d.nodes.length;
  const nodeUnlocked = (d, i) => i === 0 || nodeMastered(d.nodes[i - 1].id);

  const BADGES = [
    { id: "first", icon: "🌱", name: "First Steps", desc: "Master your first skill", t: () => masteredCount() >= 1 },
    { id: "quiz10", icon: "🧠", name: "Quiz Whiz", desc: "Pass 10 quizzes", t: () => S.quizzes >= 10 },
    { id: "s3", icon: "🔥", name: "On Fire", desc: "3-day streak", t: () => S.streak >= 3 },
    { id: "s7", icon: "⚡", name: "Unstoppable", desc: "7-day streak", t: () => S.streak >= 7 },
    { id: "s30", icon: "💎", name: "Devoted", desc: "30-day streak", t: () => S.streak >= 30 },
    ...DOMAINS.map((d) => ({ id: "dom_" + d.id, icon: d.icon, name: d.name.split(" ")[0] + " Master", desc: "Complete " + d.name, t: () => domainComplete(d) })),
    { id: "xp1k", icon: "🎖️", name: "Kilo", desc: "Earn 1,000 XP", t: () => S.xp >= 1000 },
    { id: "xp5k", icon: "🏆", name: "Mega", desc: "Earn 5,000 XP", t: () => S.xp >= 5000 },
    { id: "daily10", icon: "📅", name: "Daily Grinder", desc: "Solve 10 daily challenges", t: () => S.dailies >= 10 },
    { id: "exam", icon: "📜", name: "Certified", desc: "Pass any exam (≥70%)", t: () => Object.values(S.exams).some((p) => p >= 70) },
    { id: "poly", icon: "👑", name: "Polymath", desc: "Complete all 6 domains", t: () => DOMAINS.every(domainComplete) },
  ];

  function touchStreak() {
    const t = todayKey();
    if (S.lastActive === t) return;
    S.streak = (S.lastActive === yesterKey()) ? (S.streak || 0) + 1 : 1;
    S.lastActive = t; save();
  }
  function checkBadges() {
    const fresh = [];
    for (const b of BADGES) if (!S.badges.includes(b.id) && b.t()) { S.badges.push(b.id); fresh.push(b); }
    if (fresh.length) save();
    return fresh;
  }
  function award(n, reason) {
    const before = levelInfo(S.xp).lvl;
    S.xp = Math.max(0, S.xp + n); save();
    if (n > 0) toast(`+${n} XP · ${reason || "nice"}`, "xp");
    const after = levelInfo(S.xp); let party = false;
    if (after.lvl > before) { toast(`Level up! Lv.${after.lvl} ${after.title}`, "lvl"); party = true; }
    const fresh = checkBadges(); fresh.forEach((b) => toast(`Badge unlocked: ${b.icon} ${b.name}`, "badge"));
    if (fresh.length) party = true;
    if (party) confetti();
    updatePlayer(); renderActive();
  }

  // ---------------- toast ----------------
  let toastBox;
  function toast(msg, kind) {
    if (!toastBox) { toastBox = el("div", "ac-toasts"); document.body.appendChild(toastBox); }
    const t = el("div", "ac-toast ac-toast-" + (kind || "xp"), esc(msg));
    toastBox.appendChild(t);
    requestAnimationFrame(() => t.classList.add("show"));
    setTimeout(() => { t.classList.remove("show"); setTimeout(() => t.remove(), 300); }, 2600);
  }

  // ---------------- overlay shell ----------------
  const TABS = [
    { id: "dashboard", icon: "🏠", label: "Dashboard" },
    { id: "skilltree", icon: "🌳", label: "Skill Tree" },
    { id: "scenarios", icon: "🎬", label: "Scenarios" },
    { id: "flashcards", icon: "🗂️", label: "Flashcards" },
    { id: "daily", icon: "⚡", label: "Daily" },
    { id: "exam", icon: "🎯", label: "Exam Sim" },
    { id: "certs", icon: "📜", label: "Certificates" },
  ];
  let overlay, bodyEl, currentTab = "dashboard";
  function buildOverlay() {
    overlay = el("div", "ac-ov");
    overlay.hidden = true;
    overlay.innerHTML = `
      <div class="ac-modal" role="dialog" aria-label="Talos Academy">
        <div class="ac-head">
          <div class="ac-brand"><span class="ac-brand-mark">🎓</span><div><b>Talos Academy</b><span>Learn · level up · get certified</span></div></div>
          <div class="ac-head-player" id="acHeadPlayer"></div>
          <button class="ac-close" id="acClose" title="Close (Esc)">✕</button>
        </div>
        <div class="ac-tabs" id="acTabs"></div>
        <div class="ac-body" id="acBody"></div>
      </div>`;
    document.body.appendChild(overlay);
    bodyEl = $("#acBody", overlay);
    const tabs = $("#acTabs", overlay);
    TABS.forEach((t) => {
      const b = el("button", "ac-tab", `<span>${t.icon}</span>${t.label}`);
      b.dataset.tab = t.id;
      b.addEventListener("click", () => setTab(t.id));
      tabs.appendChild(b);
    });
    $("#acClose", overlay).addEventListener("click", close);
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !overlay.hidden) close(); });
  }
  function open(tab) {
    if (!overlay) buildOverlay();
    touchStreak(); updatePlayer();
    overlay.hidden = false;
    document.body.classList.add("ac-open");
    setTab(tab && TABS.some((t) => t.id === tab) ? tab : "dashboard");
  }
  function close() { clearTimeout(_pushTimer); if (overlay) { overlay.hidden = true; document.body.classList.remove("ac-open"); } }
  function setTab(id) {
    currentTab = id;
    overlay.querySelectorAll(".ac-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === id));
    renderActive();
    bodyEl.scrollTop = 0;
  }
  function renderActive() {
    if (!overlay || overlay.hidden) return;
    ({ dashboard: renderDashboard, skilltree: renderSkillTree, scenarios: renderScenarios,
       flashcards: renderFlashcards, daily: renderDaily, exam: renderExam, certs: renderCerts }[currentTab] || renderDashboard)();
  }

  // ---------------- player widgets ----------------
  function playerHTML() {
    const li = levelInfo(S.xp);
    return `<div class="acp-ring">${li.lvl}</div>
      <div class="acp-mid"><div class="acp-title">${esc(li.title)} · ${S.xp} XP</div>
        <div class="acp-bar"><i style="width:${li.pct}%"></i></div>
        <div class="acp-sub">${li.next ? li.toNext + " XP to Lv." + li.next.lvl : "Max level"}</div></div>
      <div class="acp-streak" title="day streak">🔥 ${S.streak || 0}</div>`;
  }
  function updatePlayer() {
    const p = $("#acPlayer"); if (p) p.innerHTML = playerHTML();
    const h = $("#acHeadPlayer"); if (h) h.innerHTML = playerHTML();
  }

  // ---------------- renderers ----------------
  function statTile(big, label) { return `<div class="ac-stat"><b>${big}</b><span>${label}</span></div>`; }
  function renderDashboard() {
    if (!S.placement) { renderPlacement(); return; }
    const li = levelInfo(S.xp), qs = questList(), weak = weakNodes(), nx = nextLesson();
    const wrap = el("div", "ac-dash");
    const rankChips = DOMAINS.map((d) => `<span class="ac-rankchip" style="--c:${d.color}">${d.icon} ${RANKS[domainRank(d)]} <i>${esc(d.name.split(" ")[0])}</i></span>`).join("");
    const questRow = (t) => {
      const done = t.have >= t.need, claimed = ((S.quests[t.id[0] === "d" ? "dayClaim" : "weekClaim"]) || []).includes(t.id);
      return `<div class="ac-quest ${done ? "done" : ""}"><span class="ac-quest-ic">${t.icon}</span>
        <div class="ac-quest-b"><div class="ac-quest-l">${esc(t.label)} <i>${Math.min(t.have, t.need)}/${t.need}</i></div>
        <div class="ac-quest-bar"><span style="width:${Math.min(100, (t.have / t.need) * 100)}%"></span></div></div>
        ${done ? (claimed ? `<span class="ac-quest-x">✓ +${t.xp}</span>` : `<button class="ac-btn ac-quest-claim" data-q="${t.id}">Claim +${t.xp}</button>`) : `<span class="ac-quest-xp">+${t.xp}</span>`}</div>`;
    };
    wrap.innerHTML = `
      <div class="ac-dash-hero">
        <div class="ac-hero-ring" style="--p:${li.pct}"><span>${li.lvl}</span></div>
        <div class="ac-hero-text"><div class="ac-hero-title">${esc(li.title)}</div>
          <div class="ac-hero-sub">${S.xp} XP${li.next ? ` · ${li.toNext} to Level ${li.next.lvl}` : " · max level"}</div>
          <div class="ac-bigbar"><i style="width:${li.pct}%"></i></div></div>
        <div class="ac-hero-streak"><div class="ac-flame">🔥</div><b>${S.streak || 0}</b><span>day streak</span></div>
      </div>
      <div class="ac-ranks">${rankChips}</div>
      <h4 class="ac-h">Report card</h4>
      <div class="ac-stats">
        ${statTile(Math.round((masteredCount() / TOTAL_NODES) * 100) + "%", "overall mastery")}
        ${statTile(accuracy() + "%", "quiz accuracy")}
        ${statTile(masteredCount() + "/" + TOTAL_NODES, "skills")}
        ${statTile(S.quizzes || 0, "quizzes")}
        ${statTile(S.badges.length + "/" + BADGES.length, "badges")}
      </div>
      <h4 class="ac-h">Your study plan</h4>
      <div class="ac-plan">
        ${nx ? `<button class="ac-plan-next" data-node="${nx.n.id}"><span class="ac-plan-ic" style="background:${nx.d.color}">▶</span><div><b>Next best lesson</b><span>${esc(nx.d.name)} · ${esc(nx.n.title)}</span></div></button>` : '<div class="ac-plan-empty">All skills mastered — legend! 🏆</div>'}
        ${weak.length ? `<div class="ac-plan-weak"><b>Focus areas (from misses):</b> ${weak.map((w) => `<button class="ac-weak" data-node="${w.n.id}">${esc(w.n.title)}</button>`).join("")}</div>` : ""}
      </div>
      <h4 class="ac-h">Daily quests</h4><div class="ac-quests">${qs.daily.map(questRow).join("")}</div>
      <h4 class="ac-h">Weekly quests</h4><div class="ac-quests">${qs.weekly.map(questRow).join("")}</div>
      <h4 class="ac-h">Career fit — which roles your skills point to</h4>
      <div class="ac-roles">${ROLES.map((r) => { const f = roleFit(r); return `<div class="ac-role"><div class="ac-role-top"><span class="ac-role-ic">${r.icon}</span><b>${esc(r.name)}</b><span class="ac-role-fit">${f}%</span></div><div class="ac-role-bar"><i style="width:${f}%"></i></div><div class="ac-role-bl">${esc(r.blurb)}</div></div>`; }).join("")}</div>
      <h4 class="ac-h">Badges</h4>
      <div class="ac-badges">${BADGES.map((b) => { const got = S.badges.includes(b.id); return `<div class="ac-badge ${got ? "got" : ""}" title="${esc(b.desc)}"><span class="ac-badge-ic">${b.icon}</span><span class="ac-badge-nm">${esc(b.name)}</span></div>`; }).join("")}</div>`;
    wrap.querySelectorAll("[data-node]").forEach((b) => b.addEventListener("click", () => { const r = NODE_BY_ID[b.dataset.node]; if (r) { setTab("skilltree"); openNode(r.d, r.n, r.i); } }));
    wrap.querySelectorAll(".ac-quest-claim").forEach((b) => b.addEventListener("click", () => { const all = [...qs.daily, ...qs.weekly]; const t = all.find((x) => x.id === b.dataset.q); if (t) claimQuest(t); }));
    const cont = el("button", "ac-btn ac-btn-primary ac-continue", "🌳 Continue in the Skill Tree");
    cont.addEventListener("click", () => setTab("skilltree"));
    wrap.appendChild(cont);
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }

  function renderSkillTree() {
    const wrap = el("div", "ac-tree");
    DOMAINS.forEach((d) => {
      const m = masteredInDomain(d), pct = Math.round((m / d.nodes.length) * 100);
      const row = el("div", "ac-branch"); row.style.setProperty("--c", d.color);
      row.innerHTML = `<div class="ac-branch-head"><span class="ac-branch-ic">${d.icon}</span>
        <div class="ac-branch-t">${esc(d.name)}<span>${m}/${d.nodes.length} mastered</span></div>
        <div class="ac-branch-ring" style="--p:${pct}">${pct}%</div></div>`;
      const path = el("div", "ac-path");
      d.nodes.forEach((n, i) => {
        const unlocked = nodeUnlocked(d, i), mastered = nodeMastered(n.id), studied = nodeStudied(n.id);
        const st = !unlocked ? "locked" : mastered ? "mastered" : studied ? "studied" : "open";
        if (i) path.appendChild(el("span", "ac-link " + (mastered || (nodeMastered(d.nodes[i - 1].id)) ? "on" : "")));
        const node = el("button", "ac-node ac-node-" + st);
        node.innerHTML = `<span class="ac-node-ic">${!unlocked ? "🔒" : mastered ? "✓" : studied ? "📖" : (i + 1)}</span><span class="ac-node-t">${esc(n.title)}</span>`;
        if (unlocked) node.addEventListener("click", () => openNode(d, n, i)); else node.disabled = true;
        path.appendChild(node);
      });
      row.appendChild(path);
      wrap.appendChild(row);
    });
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }

  function openNode(d, n, i) {
    const mastered = nodeMastered(n.id), studied = nodeStudied(n.id), les = lessonFor(n), depth = S.depth || "normal";
    const lessonHtml = depth === "eli5"
      ? `<p class="ac-lesson-eli5">🧒 ${md(les.eli5)}</p>`
      : `<ul class="ac-lesson-list">${les.lesson.map((x) => `<li>${md(x)}</li>`).join("")}</ul>${depth === "expert" && les.expert ? `<p class="ac-lesson-expert">🎓 <b>Go deeper:</b> ${md(les.expert)}</p>` : ""}`;
    const v = el("div", "ac-node-view"); v.style.setProperty("--c", d.color);
    v.innerHTML = `<button class="ac-back">‹ Skill tree</button>
      <div class="ac-node-card">
        <div class="ac-node-chip">${d.icon} ${esc(d.name)}</div>
        <h3>${esc(n.title)} ${mastered ? '<span class="ac-tag ok">Mastered</span>' : ""}</h3>
        <div class="ac-depth"><span>Explain like I'm:</span>
          <button class="ac-depth-b ${depth === "eli5" ? "on" : ""}" data-d="eli5">ELI5</button>
          <button class="ac-depth-b ${depth === "normal" ? "on" : ""}" data-d="normal">Standard</button>
          <button class="ac-depth-b ${depth === "expert" ? "on" : ""}" data-d="expert">Expert</button></div>
        <div class="ac-lesson">${lessonHtml}</div>
        <div class="ac-node-steps">
          <div class="ac-step ${studied ? "done" : ""}"><b>1 · Study</b> ${studied ? "✓ done" : "read the lesson (+20 XP)"}</div>
          <div class="ac-step ${mastered ? "done" : ""}"><b>2 · Quiz</b> ${mastered ? "✓ passed" : "pass to master (+80 XP)"}</div>
        </div>
        <div class="ac-node-actions"></div>
        <button class="ac-stuck" id="acStuck">🤔 Stuck? Ask the tutor</button>
      </div>`;
    v.querySelectorAll(".ac-depth-b").forEach((b) => b.addEventListener("click", () => { S.depth = b.dataset.d; save(); openNode(d, n, i); }));
    v.querySelector("#acStuck").addEventListener("click", () => askTutor(n));
    const acts = v.querySelector(".ac-node-actions");
    if (!studied) {
      const b = el("button", "ac-btn ac-btn-primary", "📖 Mark studied (+20 XP)");
      b.addEventListener("click", () => { S.skills[n.id] = Object.assign({}, S.skills[n.id], { study: true }); save(); award(20, "studied " + n.title); openNode(d, n, i); });
      acts.appendChild(b);
    } else if (!mastered) {
      const b = el("button", "ac-btn ac-btn-primary", "🧠 Take Quiz");
      b.addEventListener("click", () => startQuiz(d, n, i));
      acts.appendChild(b);
    } else {
      const b = el("button", "ac-btn", "↺ Retake quiz");
      b.addEventListener("click", () => startQuiz(d, n, i, true));
      acts.appendChild(b);
    }
    v.querySelector(".ac-back").addEventListener("click", renderSkillTree);
    bodyEl.innerHTML = ""; bodyEl.appendChild(v);
  }

  function startQuiz(d, n, i, retake) {
    const v = el("div", "ac-quiz-view"); v.style.setProperty("--c", d.color);
    v.innerHTML = `<div class="ac-quiz-top">${d.icon} ${esc(n.title)} — Quiz</div><div class="ac-mcq"></div>`;
    bodyEl.innerHTML = ""; bodyEl.appendChild(v);
    mcq(v.querySelector(".ac-mcq"), n.quiz, {}, (pct, res) => {
      res.questions.forEach((q, idx) => recordAttempt(d.id, res.answers[idx] === q.a));
      const pass = pct >= (n.quiz.length > 1 ? 50 : 100);
      if (!pass) S.wrong[n.id] = (S.wrong[n.id] || 0) + 1;
      save();
      const done = el("div", "ac-quiz-done");
      done.innerHTML = `<div class="ac-score ${pass ? "ok" : "no"}">${pct}%</div>
        <div class="ac-quiz-msg">${pass ? "Passed! Rate your confidence to finish 🎉" : "Not quite — review the lesson and try again."}</div>
        ${pass ? `<div class="ac-conf"><span>How confident did you feel?</span><div class="ac-conf-b"><button data-c="low">😟 Shaky</button><button data-c="mid">😐 OK</button><button data-c="high">😎 Solid</button></div></div>` : ""}`;
      v.querySelector(".ac-mcq").replaceWith(done);
      function finishPass() {
        if (!retake && !nodeMastered(n.id)) {
          S.skills[n.id] = Object.assign({}, S.skills[n.id], { study: true, quiz: true });
          S.quizzes = (S.quizzes || 0) + 1; if (S.wrong[n.id]) delete S.wrong[n.id]; save();
          const justDone = domainComplete(d);
          award(80, "mastered " + n.title);
          if (justDone) award(150, d.name + " complete! 🏅");
        } else { S.quizzes = (S.quizzes || 0) + 1; save(); openNode(d, n, i); }
      }
      if (pass) done.querySelectorAll(".ac-conf-b button").forEach((b) => b.addEventListener("click", finishPass));
      else { const b = el("button", "ac-btn ac-btn-primary", "Try again"); b.addEventListener("click", () => startQuiz(d, n, i, true)); done.appendChild(b); }
    });
  }

  // reusable MCQ runner. opts.mins>0 => timed exam (no instant reveal, Next button).
  function mcq(container, questions, opts, onDone) {
    let i = 0; const answers = []; let remaining = (opts.mins || 0) * 60, timer = null;
    function draw() {
      if (i >= questions.length) return finish();
      const q = questions[i];
      container.innerHTML = `<div class="ac-q-head"><span>Question ${i + 1} / ${questions.length}</span>${opts.mins ? '<span class="ac-timer" id="acTimer"></span>' : ""}</div>
        <div class="ac-q">${esc(q.q)}</div><div class="ac-opts"></div>${opts.mins ? '<div class="ac-q-nav"></div>' : ""}`;
      const opt = container.querySelector(".ac-opts");
      q.opts.forEach((o, idx) => {
        const b = el("button", "ac-opt", esc(o));
        b.addEventListener("click", () => {
          if (b.disabled) return;
          answers[i] = idx;
          [...opt.children].forEach((c) => c.classList.remove("sel"));
          b.classList.add("sel");
          if (!opts.mins) {
            [...opt.children].forEach((c, k) => { c.disabled = true; if (k === q.a) c.classList.add("correct"); else if (k === idx) c.classList.add("wrong"); });
            setTimeout(() => { i++; draw(); }, 850);
          }
        });
        opt.appendChild(b);
      });
      if (opts.mins) {
        const nav = container.querySelector(".ac-q-nav");
        const nb = el("button", "ac-btn ac-btn-primary", i + 1 === questions.length ? "Finish ▸" : "Next ▸");
        nb.addEventListener("click", () => { if (answers[i] == null) { toast("Pick an answer", "xp"); return; } i++; draw(); });
        nav.appendChild(nb); updTimer();
      }
    }
    function updTimer() { const t = $("#acTimer", container); if (t) t.textContent = "⏱ " + fmtTime(Math.max(0, remaining)); }
    function finish() { if (timer) clearInterval(timer); let c = 0; questions.forEach((q, idx) => { if (answers[idx] === q.a) c++; }); onDone(Math.round((c / questions.length) * 100), { correct: c, total: questions.length, answers, questions }); }
    if (opts.mins) timer = setInterval(() => { remaining--; updTimer(); if (remaining <= 0) finish(); }, 1000);
    draw();
  }

  // ---------------- flashcards (SM-2 lite) ----------------
  function dueCards() {
    const t = todayKey();
    return CARDS.filter((c) => { const m = S.cards[c.id]; return !m || !m.due || m.due <= t; });
  }
  function schedule(card, grade) {
    const m = S.cards[card.id] || { ease: 2.3, int: 0, reps: 0 };
    if (grade === 0) { m.int = 0; m.reps = 0; m.ease = Math.max(1.6, m.ease - 0.2); }
    else { m.reps++; m.ease = Math.min(2.8, m.ease + (grade === 3 ? 0.1 : grade === 1 ? -0.1 : 0)); m.int = m.reps === 1 ? 1 : Math.round(Math.max(1, m.int) * m.ease); }
    const due = new Date(Date.now() + m.int * 86400000).toISOString().slice(0, 10);
    m.due = grade === 0 ? todayKey() : due; S.cards[card.id] = m; save();
  }
  function renderFlashcards() {
    const due = dueCards();
    const wrap = el("div", "ac-fc");
    if (!due.length) {
      wrap.innerHTML = `<div class="ac-empty"><div class="ac-empty-ic">🗂️</div><b>All caught up!</b><span>No cards due. ${CARDS.length} cards in the deck — come back tomorrow.</span></div>`;
      bodyEl.innerHTML = ""; bodyEl.appendChild(wrap); return;
    }
    const card = due[0]; let flipped = false;
    wrap.innerHTML = `<div class="ac-fc-top"><span>Spaced repetition</span><span>${due.length} due</span></div>
      <div class="ac-card" id="acCard"><div class="ac-card-inner"><div class="ac-card-face ac-card-front">${esc(card.f)}</div>
      <div class="ac-card-face ac-card-back">${esc(card.b)}</div></div></div>
      <div class="ac-fc-hint" id="acHint">Tap the card to flip</div>
      <div class="ac-grades" id="acGrades" hidden>
        <button class="ac-g ag0" data-g="0">Again</button><button class="ac-g ag1" data-g="1">Hard</button>
        <button class="ac-g ag2" data-g="2">Good</button><button class="ac-g ag3" data-g="3">Easy</button></div>`;
    const cardEl = wrap.querySelector("#acCard");
    cardEl.addEventListener("click", () => { if (flipped) return; flipped = true; cardEl.classList.add("flip"); wrap.querySelector("#acHint").textContent = "How well did you know it?"; wrap.querySelector("#acGrades").hidden = false; });
    wrap.querySelector("#acGrades").addEventListener("click", (e) => {
      const g = e.target.dataset.g; if (g == null) return;
      schedule(card, +g); S.cardsReviewed = (S.cardsReviewed || 0) + 1; save(); award(+g === 3 ? 8 : 4, "flashcard"); renderFlashcards();
    });
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }

  // ---------------- daily challenge ----------------
  function todayChallenge() { return DAILY[Math.abs(hash(todayKey())) % DAILY.length]; }
  function renderDaily() {
    const ch = todayChallenge();
    const st = S.daily && S.daily.date === todayKey() ? S.daily : { date: todayKey(), hints: 0, solved: false };
    const wrap = el("div", "ac-daily");
    if (st.solved) {
      wrap.innerHTML = `<div class="ac-daily-card done"><div class="ac-daily-badge">⚡ Hack of the Day</div>
        <div class="ac-daily-q">${esc(ch.q)}</div>
        <div class="ac-daily-solved">✓ Solved — answer: <b>${esc(ch.a)}</b></div>
        <div class="ac-daily-foot">Come back tomorrow for a new challenge.</div></div>`;
      bodyEl.innerHTML = ""; bodyEl.appendChild(wrap); return;
    }
    const reward = Math.max(20, 60 - st.hints * 10);
    wrap.innerHTML = `<div class="ac-daily-card"><div class="ac-daily-badge">⚡ Hack of the Day</div>
      <div class="ac-daily-q">${esc(ch.q)}</div>
      <div class="ac-hints" id="acHints">${ch.hints.map((h, k) => `<div class="ac-hint ${k < st.hints ? "show" : ""}">${k < st.hints ? esc(h) : "🔒 Hint " + (k + 1)}</div>`).join("")}</div>
      <div class="ac-daily-reward">Reward: <b>+${reward} XP</b> ${st.hints ? `(−${st.hints * 10} for hints)` : ""}</div>
      <div class="ac-daily-in"><input id="acDailyIn" placeholder="Your answer…" autocomplete="off"/><button class="ac-btn ac-btn-primary" id="acDailyGo">Submit</button></div>
      <button class="ac-btn ac-hint-btn" id="acHintBtn" ${st.hints >= ch.hints.length ? "disabled" : ""}>💡 Reveal a hint (−10 XP)</button>
      <div class="ac-daily-msg" id="acDailyMsg"></div></div>`;
    wrap.querySelector("#acHintBtn").addEventListener("click", () => { st.hints = Math.min(ch.hints.length, st.hints + 1); S.daily = st; save(); renderDaily(); });
    const submit = () => {
      const val = wrap.querySelector("#acDailyIn").value;
      if (!val.trim()) return;
      const ok = norm(val).includes(norm(ch.a)) || norm(ch.a).includes(norm(val));
      const msg = wrap.querySelector("#acDailyMsg");
      if (ok) { st.solved = true; S.daily = st; S.dailies = (S.dailies || 0) + 1; save(); award(reward, "daily challenge"); renderDaily(); }
      else { msg.textContent = "Not quite — try again or take a hint."; msg.className = "ac-daily-msg no"; }
    };
    wrap.querySelector("#acDailyGo").addEventListener("click", submit);
    wrap.querySelector("#acDailyIn").addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }

  // ---------------- exam simulator ----------------
  function renderExam() {
    const wrap = el("div", "ac-exam");
    wrap.innerHTML = `<div class="ac-exam-note">Timed <b>practice</b> exams — sample questions to drill exam style (not official questions).</div>
      <div class="ac-exam-grid"></div>`;
    const grid = wrap.querySelector(".ac-exam-grid");
    EXAMS.forEach((ex) => {
      const best = S.exams[ex.id];
      const c = el("div", "ac-exam-card");
      c.innerHTML = `<div class="ac-exam-name">${esc(ex.name)}</div>
        <div class="ac-exam-meta">${ex.q.length} questions · ${ex.mins} min · pass ≥70%</div>
        <div class="ac-exam-best">${best != null ? `Best: <b class="${best >= 70 ? "ok" : "no"}">${best}%</b>` : "Not attempted"}</div>`;
      const b = el("button", "ac-btn ac-btn-primary", "Start exam");
      b.addEventListener("click", () => startExam(ex));
      c.appendChild(b); grid.appendChild(c);
    });
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }
  function startExam(ex) {
    const v = el("div", "ac-exam-run");
    v.innerHTML = `<div class="ac-exam-top">${esc(ex.name)} — ${ex.mins} min</div><div class="ac-mcq"></div>`;
    bodyEl.innerHTML = ""; bodyEl.appendChild(v);
    mcq(v.querySelector(".ac-mcq"), ex.q, { mins: ex.mins }, (pct, res) => {
      const pass = pct >= 70;
      const prev = S.exams[ex.id]; if (prev == null || pct > prev) { S.exams[ex.id] = pct; save(); }
      if (pass && (prev == null || prev < 70)) award(200, ex.name + " passed");
      const review = res.questions.map((q, idx) => {
        const picked = res.answers[idx], right = picked === q.a;
        return `<div class="ac-rev ${right ? "ok" : "no"}"><div class="ac-rev-q">${idx + 1}. ${esc(q.q)}</div>
          <div class="ac-rev-a">${right ? "✓" : "✗"} You: ${picked != null ? esc(q.opts[picked]) : "—"}${right ? "" : ` · Correct: <b>${esc(q.opts[q.a])}</b>`}</div>
          <div class="ac-rev-why">${esc(q.why)}</div></div>`;
      }).join("");
      v.innerHTML = `<div class="ac-exam-result"><div class="ac-score ${pass ? "ok" : "no"}">${pct}%</div>
        <div class="ac-quiz-msg">${pass ? "PASS — nice work! 🎉 (+200 XP first pass)" : "Below 70% — review and retry."}</div>
        <div class="ac-rev-list">${review}</div>
        <button class="ac-btn ac-btn-primary" id="acExamBack">Back to exams</button></div>`;
      v.querySelector("#acExamBack").addEventListener("click", renderExam);
    });
  }

  // ---------------- certificates ----------------
  function renderCerts() {
    const wrap = el("div", "ac-certs");
    const all = DOMAINS.every(domainComplete);
    wrap.innerHTML = `<p class="ac-certs-intro">Complete every skill in a domain to earn its certificate. Finish all six to become a <b>Talos Certified Practitioner</b>.</p><div class="ac-cert-grid"></div>`;
    const grid = wrap.querySelector(".ac-cert-grid");
    DOMAINS.forEach((d) => {
      const done = domainComplete(d), m = masteredInDomain(d);
      const c = el("div", "ac-cert " + (done ? "earned" : "locked")); c.style.setProperty("--c", d.color);
      c.innerHTML = `<div class="ac-cert-seal">${done ? "📜" : "🔒"}</div>
        <div class="ac-cert-t">${esc(d.name)}</div>
        <div class="ac-cert-s">${done ? "Earned — ready to print" : m + "/" + d.nodes.length + " skills mastered"}</div>`;
      if (done) { const b = el("button", "ac-btn ac-btn-primary", "🖨 Print certificate"); b.addEventListener("click", () => printCert(d.name + " — Specialist")); c.appendChild(b); }
      grid.appendChild(c);
    });
    const master = el("div", "ac-cert ac-cert-master " + (all ? "earned" : "locked"));
    master.innerHTML = `<div class="ac-cert-seal">${all ? "🏆" : "🔒"}</div><div class="ac-cert-t">Talos Certified Practitioner</div>
      <div class="ac-cert-s">${all ? "All six domains complete!" : DOMAINS.filter(domainComplete).length + "/6 domains complete"}</div>`;
    if (all) { const b = el("button", "ac-btn ac-btn-primary", "🖨 Print master certificate"); b.addEventListener("click", () => printCert("Certified Practitioner")); master.appendChild(b); }
    grid.appendChild(master);
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }
  function printCert(title) {
    let name = S.name || "";
    name = (prompt("Name to print on the certificate:", name) || name || "Talos Learner").slice(0, 60);
    S.name = name; save();
    const date = new Date().toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
    const vid = "TC-" + (Math.abs(hash(name + title + date)).toString(36).toUpperCase() + "00000").slice(0, 8);
    const w = window.open("", "_blank", "width=900,height=650");
    if (!w) { toast("Allow pop-ups to print the certificate", "xp"); return; }
    w.document.write(`<!doctype html><html><head><meta charset="utf-8"><title>Talos Certificate</title>
      <style>*{box-sizing:border-box}body{margin:0;font-family:Georgia,'Times New Roman',serif;background:#0b1120;color:#0b1120;display:grid;place-items:center;min-height:100vh;padding:24px}
      .cert{width:820px;max-width:100%;background:linear-gradient(135deg,#fbfdff,#eef4ff);border:14px solid #0e1b33;border-radius:10px;padding:46px 56px;text-align:center;position:relative;box-shadow:0 20px 60px rgba(0,0,0,.4)}
      .cert::after{content:"";position:absolute;inset:10px;border:2px solid #2ee6c4;border-radius:4px;pointer-events:none}
      .seal{font-size:46px}.brand{letter-spacing:6px;font-size:13px;color:#2a7a6e;margin:6px 0 2px;font-family:Arial,sans-serif}
      h1{font-size:34px;margin:8px 0 4px;color:#0e1b33}.sub{font-style:italic;color:#445}.name{font-size:40px;margin:18px 0 6px;color:#0e1b33;border-bottom:2px solid #2ee6c4;display:inline-block;padding:0 20px 6px}
      .for{margin:10px 0;color:#334}.dom{font-size:20px;font-weight:bold;color:#1d3a6b}.meta{margin-top:26px;display:flex;justify-content:space-between;font-family:Arial,sans-serif;font-size:12px;color:#556}
      .sig{border-top:1px solid #889;padding-top:6px;min-width:180px}@media print{body{background:#fff;padding:0}.cert{box-shadow:none}}</style></head>
      <body><div class="cert"><div class="seal">🛡️</div><div class="brand">TALOS ACADEMY</div>
      <h1>Certificate of Completion</h1><div class="sub">This certifies that</div>
      <div class="name">${esc(name)}</div><div class="for">has successfully completed the learning path</div>
      <div class="dom">${esc(title)}</div>
      <div class="meta"><div class="sig">${esc(date)}<br>Date</div><div class="sig">Verify: ${esc(vid)}</div><div class="sig">Talos&nbsp;AI<br>Instructor</div></div>
      </div><script>setTimeout(function(){window.print();},350);<\/script></body></html>`);
    w.document.close();
  }

  // ---------------- micro-lessons (depth: eli5 / standard / expert) ----------------
  const L = (eli5, lesson, expert) => ({ eli5, lesson, expert });
  const LESSONS = {
    recon1: L("Look someone up using only public info — like reading their website, not knocking on the door.", ["**Passive** recon = public sources only (site, LinkedIn, DNS). The target never sees you.", "**Active** recon = you touch the target (scanning) — faster but noisy and logged."], "Map the org chart, tech stack and naming conventions first; they shape every later step."),
    recon2: L("DNS is the internet's phone book; subdomains are extra entries that often leak.", ["Records: **A**(IPv4), **MX**(mail), **NS**(nameserver), **TXT**(SPF/DKIM/DMARC).", "Enumerating subdomains (crt.sh, brute force) surfaces dev/staging hosts that are often weak."], "Try zone transfers (AXFR) and passive DNS; correlate with cert transparency for full coverage."),
    recon3: L("Every HTTPS site publishes its certificates publicly — and that list leaks its subdomains.", ["**crt.sh** searches Certificate Transparency logs for issued certs.", "The **Wayback Machine** shows old pages, endpoints and files that may still work."], "CT monitoring also gives near-real-time alerts when new infra is stood up."),
    recon4: L("Smart search queries can dig up files a site never meant to share.", ["`site:` `filetype:` `inurl:` narrow Google to exposed docs/configs.", "People OSINT links emails, usernames and breaches across sites."], "Combine dorking with breach data to build a credential-stuffing target list (authorised tests only)."),
    web1: L("The web is just requests and responses with headers — learn to read them.", ["Methods: **GET** (read, safe), **POST/PUT/DELETE** (change).", "Status codes (2xx/3xx/4xx/5xx), cookies and headers carry the security story."], "Burp/the dev-tools network tab are your microscope — inspect every request."),
    web2: L("If your typing reaches the database as code, you can rewrite the question it asks.", ["Untrusted input in a SQL query lets attackers read or alter data.", "**Fix:** parameterised/prepared statements separate code from data."], "Blind/boolean/time-based SQLi extracts data even with no visible output."),
    web3: L("XSS = sneaking your JavaScript into a page so it runs in someone else's browser.", ["Stored/reflected/DOM XSS all execute attacker JS in the victim's session.", "**Fix:** output-encode, a strong **CSP**, and `HttpOnly` cookies."], "XSS can steal sessions, keylog, or pivot via the victim's authenticated context."),
    web4: L("Sessions remember you're logged in; CSRF tricks your browser into acting without you.", ["Protect sessions with `HttpOnly`+`Secure`+`SameSite` cookies.", "Stop CSRF with anti-CSRF tokens and `SameSite=Lax/Strict`."], "Check session fixation, predictable IDs and missing re-auth on sensitive actions."),
    web5: L("SSRF makes the server fetch a URL you choose — including secret internal ones.", ["Classic target: cloud metadata (169.254.169.254) for credentials.", "**Fix:** allow-list egress, block internal ranges, validate URLs."], "Chain SSRF with redirects/DNS-rebinding to bypass naive filters."),
    crypto1: L("Base64 hides nothing (no key); encryption needs a key; hashing can't be undone.", ["**Encoding** (Base64/hex) = reversible, not secret.", "**Encryption** = reversible *with a key*; **hashing** = one-way."], "Spotting the difference stops you 'decrypting' a hash or trusting Base64 as a secret."),
    crypto2: L("A hash is a one-way fingerprint; a salt makes each one unique.", ["Salt before hashing so identical passwords differ and rainbow tables fail.", "Use **bcrypt/argon2** (slow) for passwords — never MD5/SHA-1."], "Add a server-side pepper and tune work factors as hardware improves."),
    crypto3: L("AES locks data with a key; the 'mode' decides how blocks chain together.", ["**ECB** repeats patterns — never use it.", "Prefer authenticated modes like **GCM** (encrypt + integrity)."], "IV/nonce reuse breaks confidentiality — they must be unique per message."),
    crypto4: L("Public-key crypto lets strangers share secrets; certificates prove who's who.", ["Public encrypts / private decrypts (and signs).", "TLS uses a **certificate** to bind a public key to a verified identity."], "Validate the chain, hostname and revocation — a valid-looking cert isn't enough."),
    for1: L("Files carry hidden clues — headers say what they really are, metadata says where they've been.", ["**Magic bytes** identify true file type regardless of extension.", "**EXIF** can leak GPS, device and timestamps."], "Carving recovers files from raw bytes when the filesystem is gone."),
    for2: L("Secrets live in RAM while a program runs; disk keeps the long-term story.", ["Memory dumps reveal keys, passwords and injected code.", "Disk images preserve evidence for analysis without altering the original."], "Always hash images and work on copies to keep a clean chain of custody."),
    for3: L("Logs are the story of what happened — learn to spot the villain.", ["Bursts of failed auths = brute force; odd user-agents/paths = scanning.", "Large outbound transfers at odd hours can mean exfiltration."], "Correlate across sources (auth, web, firewall) to reconstruct the timeline."),
    for4: L("Steganography hides a message inside something innocent, like a photo.", ["Data can hide in image LSBs, audio, or whitespace.", "It conceals that a message even *exists* (unlike encryption)."], "Look for size/entropy anomalies and known tool signatures."),
    net1: L("Ports are doors; the protocol is what's spoken behind each one.", ["22 SSH · 80 HTTP · 443 HTTPS · 53 DNS · 445 SMB · 3389 RDP.", "Knowing defaults speeds up recognising a service from a scan."], "TCP vs UDP and the handshake shape how scans behave."),
    net2: L("nmap knocks on doors and notes which open — and who answers.", ["`-sS` SYN (stealth) · `-sV` versions · `-O` OS · `-p-` all ports.", "Service/version detection guides the next step."], "Tune timing (-T), and feed results to vuln lookups (your CVE tools)."),
    net3: L("Packet capture is a wiretap for your own network — see exactly what's sent.", ["**Wireshark/tcpdump** capture and decode traffic.", "Filters isolate a host, port, or protocol."], "Follow TCP streams and check for plaintext creds or odd beacons."),
    net4: L("Once inside one box, you tunnel through it to reach the hidden network.", ["A foothold + SSH tunnels/proxies reach internal-only hosts.", "Pivoting expands access without a direct route."], "Map internal subnets first; chain proxies carefully to stay quiet."),
    def1: L("Good defaults and the right headers block whole classes of attacks for free.", ["**HSTS** forces HTTPS; **CSP** curbs XSS; **X-Frame-Options** stops clickjacking.", "Disable unused services and remove version banners."], "Test headers continuously — config drifts as apps change (Talos scans this)."),
    def2: L("An IDS/SIEM is your security camera + detective for all the logs.", ["A **SIEM** collects and correlates events to surface real threats.", "IDS/IPS detects (and can block) known attack patterns."], "Tune rules to cut noise; write detections for your own crown-jewel events."),
    def3: L("Stop guessing attacks with limits, lockouts and a second factor.", ["Rate-limit + lockout + **MFA** defeat password guessing.", "Tools like **fail2ban** auto-block offending IPs (Talos does this)."], "Watch for credential stuffing (many users, one IP) and slow low-and-slow attempts."),
    def4: L("When something breaks in, work the plan: contain, investigate, recover, learn.", ["IR lifecycle: prepare → detect → **contain** → eradicate → recover → learn.", "Containment first limits damage; preserve evidence for the postmortem."], "A blameless postmortem turns one incident into lasting prevention."),
  };
  function lessonFor(node) { return LESSONS[node.id] || L(node.blurb, [node.blurb], ""); }

  // ---------------- skill ranks per discipline ----------------
  const RANKS = ["Recruit", "Analyst", "Operator", "Elite"];
  function domainRank(d) { const m = masteredInDomain(d), t = d.nodes.length; return m >= t ? 3 : m >= Math.ceil(t / 2) ? 2 : m >= 1 ? 1 : 0; }

  // ---------------- quests ----------------
  function weekKey() { const d = new Date(); const oj = new Date(d.getFullYear(), 0, 1); const w = Math.ceil((((d - oj) / 86400000) + oj.getDay() + 1) / 7); return d.getFullYear() + "-W" + w; }
  const examsPassed = () => Object.values(S.exams || {}).filter((p) => p >= 70).length;
  function ensureQuests() {
    const dk = todayKey(), wk = weekKey(); const q = (S.quests = S.quests || {});
    if (q.day !== dk) { q.day = dk; q.dayBase = { q: S.quizzes || 0, c: S.cardsReviewed || 0, d: S.dailies || 0 }; q.dayClaim = []; }
    if (q.week !== wk) { q.week = wk; q.weekBase = { q: S.quizzes || 0, x: examsPassed() }; q.weekClaim = []; }
  }
  function questList() {
    ensureQuests(); const q = S.quests;
    return {
      daily: [
        { id: "d_master", icon: "🎯", label: "Master 1 skill", have: (S.quizzes || 0) - q.dayBase.q, need: 1, xp: 30 },
        { id: "d_cards", icon: "🗂️", label: "Review 5 flashcards", have: (S.cardsReviewed || 0) - q.dayBase.c, need: 5, xp: 25 },
        { id: "d_daily", icon: "⚡", label: "Solve the daily challenge", have: (S.dailies || 0) - q.dayBase.d, need: 1, xp: 20 },
      ],
      weekly: [
        { id: "w_master", icon: "🌳", label: "Master 5 skills this week", have: (S.quizzes || 0) - q.weekBase.q, need: 5, xp: 120 },
        { id: "w_exam", icon: "📜", label: "Pass an exam", have: examsPassed() - q.weekBase.x, need: 1, xp: 100 },
        { id: "w_streak", icon: "🔥", label: "Reach a 3-day streak", have: S.streak || 0, need: 3, xp: 80 },
      ],
    };
  }
  function claimQuest(t) {
    ensureQuests(); const q = S.quests; const arr = t.id[0] === "d" ? q.dayClaim : q.weekClaim;
    if (arr.includes(t.id) || t.have < t.need) return; arr.push(t.id); save(); award(t.xp, "quest: " + t.label);
  }

  // ---------------- weak-spot / study plan ----------------
  function recordAttempt(domainId, correct) { const a = (S.attempts[domainId] = S.attempts[domainId] || { c: 0, t: 0 }); a.t++; if (correct) a.c++; }
  function accuracy() { let c = 0, t = 0; Object.values(S.attempts || {}).forEach((a) => { c += a.c; t += a.t; }); return t ? Math.round((c / t) * 100) : 0; }
  function nextLesson() { for (const d of DOMAINS) for (let i = 0; i < d.nodes.length; i++) if (nodeUnlocked(d, i) && !nodeMastered(d.nodes[i].id)) return { d, n: d.nodes[i], i }; return null; }
  function weakNodes() { return Object.entries(S.wrong || {}).filter(([k, v]) => v > 0 && NODE_BY_ID[k] && !nodeMastered(k)).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k]) => NODE_BY_ID[k]); }

  // ---------------- career / skill-to-job ----------------
  const ROLES = [
    { name: "SOC Analyst", icon: "📟", doms: ["defense", "forensics", "network"], blurb: "Monitor, triage & respond to alerts." },
    { name: "Penetration Tester", icon: "🗡️", doms: ["recon", "web", "network"], blurb: "Find & exploit weaknesses (authorised)." },
    { name: "Incident Responder", icon: "🚒", doms: ["forensics", "defense", "network"], blurb: "Contain & investigate breaches." },
    { name: "AppSec Engineer", icon: "🐛", doms: ["web", "crypto", "recon"], blurb: "Secure software & review code." },
    { name: "GRC / Compliance", icon: "📋", doms: ["defense", "crypto", "forensics"], blurb: "Risk, policy & standards." },
  ];
  function roleFit(role) { let m = 0, t = 0; role.doms.forEach((id) => { const d = DOMAINS.find((x) => x.id === id); if (d) { m += masteredInDomain(d); t += d.nodes.length; } }); return t ? Math.round((m / t) * 100) : 0; }

  // ---------------- confetti ----------------
  function confetti() {
    const box = el("div", "ac-confetti"); document.body.appendChild(box);
    const cs = ["#2ee6c4", "#6d8bff", "#ffce3d", "#ff6f9c", "#36d399", "#ff8a3d"];
    for (let i = 0; i < 70; i++) { const p = el("i"); p.style.cssText = `left:${(i * 1.4) % 100}vw;background:${cs[i % 6]};animation-delay:${(i % 9) * 0.05}s`; box.appendChild(p); }
    setTimeout(() => box.remove(), 2600);
  }

  // ---------------- placement test ----------------
  const PLACEMENT = DOMAINS.map((d) => ({ d, q: d.nodes[0].quiz[0] }));
  function renderPlacement() {
    const v = el("div", "ac-place");
    v.innerHTML = `<div class="ac-place-card"><div class="ac-place-badge">🧭 Placement test</div>
      <h3>Let's find your starting point</h3>
      <p>Answer ${PLACEMENT.length} quick questions — get one right and we'll credit that area's first skill so you skip what you already know. Totally optional.</p>
      <div class="ac-place-actions"><button class="ac-btn ac-btn-primary" id="acPlaceGo">Start (≈1 min)</button><button class="ac-btn" id="acPlaceSkip">Skip for now</button></div></div>`;
    v.querySelector("#acPlaceSkip").addEventListener("click", () => { S.placement = true; save(); renderDashboard(); });
    v.querySelector("#acPlaceGo").addEventListener("click", runPlacement);
    bodyEl.innerHTML = ""; bodyEl.appendChild(v);
  }
  function runPlacement() {
    const v = el("div", "ac-quiz-view"); v.innerHTML = `<div class="ac-quiz-top">🧭 Placement test</div><div class="ac-mcq"></div>`;
    bodyEl.innerHTML = ""; bodyEl.appendChild(v);
    mcq(v.querySelector(".ac-mcq"), PLACEMENT.map((p) => p.q), {}, (pct, res) => {
      let skipped = 0;
      res.questions.forEach((q, idx) => { if (res.answers[idx] === q.a) { const n = PLACEMENT[idx].d.nodes[0]; if (!nodeMastered(n.id)) { S.skills[n.id] = { study: true, quiz: true }; skipped++; } } });
      S.placement = true; save();
      if (skipped) award(skipped * 30, `placement — ${skipped} skill(s) credited`);
      const done = el("div", "ac-quiz-done");
      done.innerHTML = `<div class="ac-score ok">${pct}%</div><div class="ac-quiz-msg">Placement complete — ${skipped} starting skill(s) credited. Your path is ready!</div>`;
      const b = el("button", "ac-btn ac-btn-primary", "See my dashboard"); b.addEventListener("click", renderDashboard); done.appendChild(b);
      v.querySelector(".ac-mcq").replaceWith(done);
    });
  }

  // ---------------- scenario simulations ----------------
  const SCENARIOS = [
    { id: "ir1", icon: "🚒", title: "Incident Response Drill", desc: "A login-spike alert just fired — triage it and write the postmortem.", xp: 120, steps: [
      { prompt: "ALERT: 320 failed logins + 1 success for 'admin' from 203.0.113.9 in 4 minutes. Your FIRST move?", choices: [
        { t: "Disable/force-reset the admin account & block the IP", ok: true, fb: "Contain first — cut the attacker's access before they dig in." },
        { t: "Email the whole company a warning", ok: false, fb: "Premature — contain the threat before broad comms." },
        { t: "Reimage the server immediately", ok: false, fb: "Too destructive — you'd destroy evidence and uptime." }] },
      { prompt: "Contained. What do you collect to understand the breach?", choices: [
        { t: "Auth logs, the source IP's activity, and what 'admin' touched after login", ok: true, fb: "Yes — scope the blast radius from logs and session activity." },
        { t: "Nothing — just change the password", ok: false, fb: "You'd miss persistence and lateral movement." },
        { t: "Delete the logs to be safe", ok: false, fb: "Never destroy evidence — you need it to eradicate and report." }] },
      { prompt: "Root cause: weak admin password, no MFA, no lockout. Best PREVENTION?", choices: [
        { t: "Enforce MFA + lockout/rate-limit + strong unique passwords", ok: true, fb: "Defense in depth on authentication." },
        { t: "Move the login page to a secret URL", ok: false, fb: "Security by obscurity isn't a control." },
        { t: "Block the entire country", ok: false, fb: "Geo-blocking is brittle; attackers pivot via VPNs." }] },
    ] },
    { id: "ph1", icon: "🎣", title: "Phishing Investigation", desc: "Judge a suspicious email from its clues.", xp: 90, steps: [
      { prompt: "From 'IT Support <it-support@micros0ft-secure.com>', subject 'Your account will be DELETED in 24h — verify now'. Verdict?", choices: [
        { t: "Phishing — look-alike domain (micros0ft) + urgency", ok: true, fb: "The zero in micros0ft and the urgency are classic tells." },
        { t: "Legit — the display name says IT Support", ok: false, fb: "Display names are trivially spoofed; check the real domain." }] },
      { prompt: "The 'Verify' button points to https://secure-login.micros0ft-secure.com/owa. What does that tell you?", choices: [
        { t: "The real host is the attacker's look-alike domain, not Microsoft", ok: true, fb: "Always read the registrable domain, not the path or text." },
        { t: "It's Microsoft — 'login' and 'owa' appear", ok: false, fb: "Keywords in the path mean nothing." }] },
      { prompt: "What should the user do?", choices: [
        { t: "Don't click — report to security and delete", ok: true, fb: "Reporting protects everyone else too." },
        { t: "Click to check if it's real", ok: false, fb: "Never test a suspected phish by clicking." }] },
    ] },
  ];
  function renderScenarios() {
    const wrap = el("div", "ac-scn");
    wrap.innerHTML = `<p class="ac-scn-intro">Real-world drills — make decisions, get instant feedback, then an after-action review. You learn the <i>why</i>, not just the answer.</p><div class="ac-scn-grid"></div>`;
    const grid = wrap.querySelector(".ac-scn-grid");
    SCENARIOS.forEach((sc) => {
      const done = S.scenarios && S.scenarios[sc.id] != null;
      const c = el("div", "ac-scn-card");
      c.innerHTML = `<div class="ac-scn-ic">${sc.icon}</div><div class="ac-scn-t">${esc(sc.title)} ${done ? '<span class="ac-tag ok">done</span>' : ""}</div><div class="ac-scn-d">${esc(sc.desc)}</div>`;
      const b = el("button", "ac-btn ac-btn-primary", done ? "Replay" : "Start drill"); b.addEventListener("click", () => runScenario(sc)); c.appendChild(b); grid.appendChild(c);
    });
    bodyEl.innerHTML = ""; bodyEl.appendChild(wrap);
  }
  function runScenario(sc) {
    let step = 0, score = 0; const picks = [];
    function draw() {
      if (step >= sc.steps.length) return finish();
      const s = sc.steps[step];
      const v = el("div", "ac-scn-run");
      v.innerHTML = `<div class="ac-scn-prog">${sc.icon} ${esc(sc.title)} · step ${step + 1}/${sc.steps.length}</div><div class="ac-scn-prompt">${esc(s.prompt)}</div><div class="ac-scn-choices"></div><div class="ac-scn-fb" id="acScnFb"></div>`;
      const ch = v.querySelector(".ac-scn-choices");
      s.choices.forEach((c) => {
        const b = el("button", "ac-scn-choice", esc(c.t));
        b.addEventListener("click", () => {
          if (ch.dataset.done) return; ch.dataset.done = "1";
          [...ch.children].forEach((x) => { x.disabled = true; });
          b.classList.add(c.ok ? "good" : "bad"); if (c.ok) score++;
          picks.push({ prompt: s.prompt, choice: c.t, ok: c.ok, fb: c.fb });
          const fb = v.querySelector("#acScnFb"); fb.className = "ac-scn-fb " + (c.ok ? "ok" : "no");
          fb.innerHTML = `${c.ok ? "✓" : "✗"} ${esc(c.fb)}`;
          const nb = el("button", "ac-btn ac-btn-primary", step + 1 >= sc.steps.length ? "After-action review ▸" : "Next ▸");
          nb.style.marginTop = "12px"; nb.addEventListener("click", () => { step++; draw(); }); fb.appendChild(nb);
        });
        ch.appendChild(b);
      });
      bodyEl.innerHTML = ""; bodyEl.appendChild(v);
    }
    function finish() {
      const pct = Math.round((score / sc.steps.length) * 100); const first = !(S.scenarios && S.scenarios[sc.id] != null);
      S.scenarios = S.scenarios || {}; S.scenarios[sc.id] = Math.max(S.scenarios[sc.id] || 0, pct); save();
      if (first) award(sc.xp, "scenario: " + sc.title);
      const v = el("div", "ac-scn-result");
      v.innerHTML = `<div class="ac-score ${pct >= 67 ? "ok" : "no"}">${score}/${sc.steps.length}</div><div class="ac-quiz-msg">After-action review</div>
        <div class="ac-rev-list">${picks.map((p) => `<div class="ac-rev ${p.ok ? "ok" : "no"}"><div class="ac-rev-q">${esc(p.prompt)}</div><div class="ac-rev-a">${p.ok ? "✓" : "✗"} You chose: ${esc(p.choice)}</div><div class="ac-rev-why">${esc(p.fb)}</div></div>`).join("")}</div>
        <button class="ac-btn ac-btn-primary" id="acScnBack">Back to scenarios</button>`;
      v.querySelector("#acScnBack").addEventListener("click", renderScenarios);
      bodyEl.innerHTML = ""; bodyEl.appendChild(v);
    }
    draw();
  }

  // ---------------- "stuck? ask the tutor" — hands off to the Learn chat ----------------
  function askTutor(node) {
    close();
    try {
      const learn = document.querySelector('.mode-opt[data-mode="study"]'); if (learn) learn.click();
      const input = document.querySelector("#input");
      if (input) { input.value = `I'm learning "${node.title}". ${node.blurb} Can you explain it simply with an example, without giving away quiz answers?`; input.focus(); input.dispatchEvent(new Event("input", { bubbles: true })); }
    } catch (e) { /* noop */ }
  }

  // ---------------- CSS ----------------
  function injectCSS() {
    const css = `
    .ac-ov{position:fixed;inset:0;z-index:1200;background:rgba(4,8,18,.72);backdrop-filter:blur(7px);display:grid;place-items:center;padding:18px;animation:ac-fade .2s ease}
    .ac-ov[hidden]{display:none}
    @keyframes ac-fade{from{opacity:0}to{opacity:1}}
    .ac-modal{width:min(1020px,96vw);height:min(88vh,860px);display:flex;flex-direction:column;background:linear-gradient(180deg,#0c1322,#0a0f1c);border:1px solid #1b2740;border-radius:22px;overflow:hidden;box-shadow:0 30px 80px rgba(0,0,0,.55);animation:ac-pop .24s cubic-bezier(.3,1.3,.5,1)}
    @keyframes ac-pop{from{transform:translateY(14px) scale(.98);opacity:0}to{transform:none;opacity:1}}
    .ac-head{display:flex;align-items:center;gap:14px;padding:14px 18px;border-bottom:1px solid #18223a;background:linear-gradient(180deg,rgba(46,230,196,.05),transparent)}
    .ac-brand{display:flex;align-items:center;gap:11px;flex:1;min-width:0}
    .ac-brand-mark{font-size:24px;filter:drop-shadow(0 4px 12px rgba(46,230,196,.4))}
    .ac-brand b{display:block;font-size:16px;color:#eaf0ff;letter-spacing:-.01em}
    .ac-brand span{font-size:11.5px;color:#8696b5}
    .ac-head-player,#acPlayer{display:flex;align-items:center;gap:9px}
    .acp-ring{width:34px;height:34px;border-radius:50%;display:grid;place-items:center;font-weight:800;font-size:14px;color:#04121b;background:linear-gradient(135deg,#2ee6c4,#6d8bff);flex-shrink:0}
    .acp-mid{min-width:120px}.acp-title{font-size:11.5px;color:#cdd8f0;font-weight:600;white-space:nowrap}
    .acp-bar{height:6px;border-radius:99px;background:#1a2236;margin:3px 0;overflow:hidden}.acp-bar i{display:block;height:100%;background:linear-gradient(90deg,#2ee6c4,#6d8bff);border-radius:99px;transition:width .5s ease}
    .acp-sub{font-size:10px;color:#7384a6}.acp-streak{font-size:13px;font-weight:700;color:#ff8a3d;white-space:nowrap}
    .ac-close{width:34px;height:34px;border-radius:10px;border:1px solid #243150;background:#121a2c;color:#9fb0d0;cursor:pointer;font-size:15px;flex-shrink:0}
    .ac-close:hover{color:#fff;border-color:#3a4d75}
    .ac-tabs{display:flex;gap:4px;padding:10px 14px 0;overflow-x:auto;border-bottom:1px solid #18223a}
    .ac-tab{display:flex;align-items:center;gap:6px;padding:9px 13px;border:none;background:transparent;color:#8696b5;font-size:13px;font-weight:600;cursor:pointer;border-bottom:2px solid transparent;white-space:nowrap;font-family:inherit}
    .ac-tab span{font-size:15px}.ac-tab:hover{color:#cdd8f0}
    .ac-tab.active{color:#2ee6c4;border-bottom-color:#2ee6c4}
    .ac-body{flex:1;overflow-y:auto;padding:20px 22px 28px}
    .ac-btn{font-family:inherit;font-size:13px;font-weight:600;padding:9px 15px;border-radius:11px;border:1px solid #28344f;background:#141c2e;color:#cdd8f0;cursor:pointer;transition:.15s}
    .ac-btn:hover{border-color:#3a4d75;color:#fff}.ac-btn:disabled{opacity:.4;cursor:not-allowed}
    .ac-btn-primary{border:none;color:#04121b;background:linear-gradient(135deg,#2ee6c4,#6d8bff)}.ac-btn-primary:hover{filter:brightness(1.07)}
    .ac-h{margin:22px 0 10px;font-size:13px;color:#8696b5;text-transform:uppercase;letter-spacing:.06em}
    /* dashboard */
    .ac-dash-hero{display:flex;align-items:center;gap:18px;padding:18px;border:1px solid #1b2740;border-radius:18px;background:linear-gradient(135deg,rgba(46,230,196,.07),rgba(109,139,255,.07))}
    .ac-hero-ring{width:74px;height:74px;border-radius:50%;display:grid;place-items:center;flex-shrink:0;background:conic-gradient(#2ee6c4 calc(var(--p)*1%),#1a2236 0);position:relative}
    .ac-hero-ring::before{content:"";position:absolute;inset:7px;border-radius:50%;background:#0c1322}.ac-hero-ring span{position:relative;font-size:26px;font-weight:800;background:linear-gradient(135deg,#2ee6c4,#6d8bff);-webkit-background-clip:text;background-clip:text;color:transparent}
    .ac-hero-text{flex:1;min-width:0}.ac-hero-title{font-size:22px;font-weight:700;color:#eaf0ff;letter-spacing:-.02em}.ac-hero-sub{font-size:12.5px;color:#8696b5;margin:2px 0 8px}
    .ac-bigbar{height:9px;border-radius:99px;background:#141c2e;overflow:hidden}.ac-bigbar i{display:block;height:100%;background:linear-gradient(90deg,#2ee6c4,#6d8bff);border-radius:99px;transition:width .6s ease}
    .ac-hero-streak{text-align:center;flex-shrink:0}.ac-flame{font-size:26px}.ac-hero-streak b{display:block;font-size:20px;color:#ff8a3d;line-height:1}.ac-hero-streak span{font-size:10.5px;color:#8696b5}
    .ac-stats{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:14px}
    .ac-stat{background:#0e1626;border:1px solid #1b2740;border-radius:13px;padding:12px;text-align:center}
    .ac-stat b{display:block;font-size:20px;color:#eaf0ff;font-weight:700}.ac-stat span{font-size:11px;color:#8696b5}
    .ac-badges{display:flex;flex-wrap:wrap;gap:9px}
    .ac-badge{display:flex;flex-direction:column;align-items:center;gap:5px;width:88px;padding:11px 6px;border:1px solid #1b2740;border-radius:13px;background:#0e1626;opacity:.42;filter:grayscale(.7);transition:.18s}
    .ac-badge.got{opacity:1;filter:none;border-color:rgba(46,230,196,.35);background:linear-gradient(180deg,rgba(46,230,196,.08),transparent)}
    .ac-badge.got:hover{transform:translateY(-2px)}.ac-badge-ic{font-size:24px}.ac-badge-nm{font-size:10.5px;color:#cdd8f0;text-align:center;line-height:1.2}
    .ac-dom-mini{display:grid;grid-template-columns:repeat(2,1fr);gap:9px}
    .ac-dommini{display:flex;align-items:center;gap:10px;padding:11px 13px;border:1px solid #1b2740;border-radius:13px;background:#0e1626}
    .ac-dommini-ic{font-size:19px}.ac-dommini-b{flex:1;min-width:0}.ac-dommini-nm{font-size:12.5px;color:#cdd8f0;font-weight:600}.ac-dommini-nm i{color:#7384a6;font-style:normal;font-size:11px}
    .ac-mini-bar{height:6px;border-radius:99px;background:#141c2e;margin-top:5px;overflow:hidden}.ac-mini-bar i{display:block;height:100%;border-radius:99px;background:var(--c);transition:width .5s ease}
    .ac-done{color:#36d399;font-weight:800}.ac-continue{margin-top:18px;width:100%}
    /* skill tree */
    .ac-branch{border:1px solid #1b2740;border-radius:16px;padding:14px 16px;margin-bottom:13px;background:linear-gradient(180deg,rgba(255,255,255,.018),transparent)}
    .ac-branch-head{display:flex;align-items:center;gap:11px;margin-bottom:13px}
    .ac-branch-ic{width:38px;height:38px;border-radius:11px;display:grid;place-items:center;font-size:19px;background:color-mix(in srgb,var(--c) 16%,transparent);border:1px solid color-mix(in srgb,var(--c) 35%,transparent)}
    .ac-branch-t{flex:1}.ac-branch-t{font-size:15px;color:#eaf0ff;font-weight:600}.ac-branch-t span{display:block;font-size:11px;color:#8696b5;font-weight:400}
    .ac-branch-ring{width:42px;height:42px;border-radius:50%;display:grid;place-items:center;font-size:10.5px;font-weight:700;color:#cdd8f0;background:conic-gradient(var(--c) calc(var(--p)*1%),#16203a 0);position:relative}
    .ac-branch-ring::before{content:"";position:absolute;inset:4px;border-radius:50%;background:#0c1322}.ac-branch-ring{position:relative}.ac-branch-ring>*{position:relative}
    .ac-path{display:flex;align-items:center;gap:0;overflow-x:auto;padding-bottom:4px}
    .ac-link{width:26px;height:3px;background:#1d2840;flex-shrink:0}.ac-link.on{background:var(--c)}
    .ac-node{flex-shrink:0;width:118px;display:flex;flex-direction:column;align-items:center;gap:7px;padding:12px 8px;border-radius:13px;border:1px solid #243150;background:#0e1626;color:#cdd8f0;cursor:pointer;transition:.16s;font-family:inherit}
    .ac-node:hover:not(:disabled){transform:translateY(-2px);border-color:var(--c)}
    .ac-node-ic{width:34px;height:34px;border-radius:50%;display:grid;place-items:center;font-size:15px;font-weight:700;background:#16203a;color:#9fb0d0}
    .ac-node-t{font-size:11px;text-align:center;line-height:1.25}
    .ac-node-open .ac-node-ic{background:color-mix(in srgb,var(--c) 20%,transparent);color:var(--c);box-shadow:0 0 0 3px color-mix(in srgb,var(--c) 18%,transparent)}
    .ac-node-studied .ac-node-ic{background:color-mix(in srgb,var(--c) 22%,transparent);color:var(--c)}
    .ac-node-mastered{border-color:color-mix(in srgb,var(--c) 50%,transparent);background:linear-gradient(180deg,color-mix(in srgb,var(--c) 12%,transparent),transparent)}
    .ac-node-mastered .ac-node-ic{background:var(--c);color:#04121b}
    .ac-node-locked{opacity:.5;cursor:not-allowed}
    /* node view */
    .ac-back{background:none;border:none;color:#8696b5;font-size:13px;cursor:pointer;padding:0;margin-bottom:14px;font-family:inherit}.ac-back:hover{color:#cdd8f0}
    .ac-node-card{border:1px solid #1b2740;border-left:3px solid var(--c);border-radius:16px;padding:20px 22px;background:#0e1626;max-width:620px}
    .ac-node-chip{display:inline-block;font-size:11px;font-weight:700;color:var(--c);background:color-mix(in srgb,var(--c) 12%,transparent);padding:3px 10px;border-radius:99px}
    .ac-node-card h3{margin:11px 0 7px;font-size:20px;color:#eaf0ff}.ac-node-card p{color:#a9b6d4;font-size:13.5px;line-height:1.6;margin:0 0 16px}
    .ac-tag{font-size:10px;padding:2px 8px;border-radius:99px;vertical-align:middle}.ac-tag.ok{background:rgba(54,211,153,.16);color:#36d399}
    .ac-node-steps{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap}
    .ac-step{flex:1;min-width:150px;font-size:12px;color:#8696b5;border:1px solid #1b2740;border-radius:11px;padding:9px 11px}.ac-step b{color:#cdd8f0;display:block;margin-bottom:2px}
    .ac-step.done{border-color:rgba(54,211,153,.3);background:rgba(54,211,153,.06)}.ac-step.done b{color:#36d399}
    /* quiz / mcq */
    .ac-quiz-top,.ac-exam-top{font-size:13px;color:#8696b5;font-weight:600;margin-bottom:14px}
    .ac-q-head{display:flex;justify-content:space-between;font-size:12px;color:#8696b5;margin-bottom:10px}.ac-timer{color:#ff8a3d;font-weight:700;font-family:'JetBrains Mono',monospace}
    .ac-q{font-size:16px;color:#eaf0ff;font-weight:600;margin-bottom:14px;line-height:1.4}
    .ac-opts{display:flex;flex-direction:column;gap:9px;max-width:620px}
    .ac-opt{text-align:left;padding:13px 15px;border-radius:12px;border:1px solid #243150;background:#0e1626;color:#cdd8f0;font-size:13.5px;cursor:pointer;transition:.14s;font-family:inherit}
    .ac-opt:hover:not(:disabled){border-color:#3a4d75;background:#121a2c}.ac-opt.sel{border-color:#6d8bff}
    .ac-opt.correct{border-color:#36d399;background:rgba(54,211,153,.12);color:#a7f3d4}
    .ac-opt.wrong{border-color:#ff6f9c;background:rgba(255,111,156,.1);color:#ffc4d6}
    .ac-q-nav{margin-top:14px}
    .ac-quiz-done,.ac-exam-result{text-align:center;padding:14px}
    .ac-score{font-size:46px;font-weight:800}.ac-score.ok{color:#36d399}.ac-score.no{color:#ff6f9c}
    .ac-quiz-msg{font-size:14px;color:#cdd8f0;margin:6px 0 16px}
    .ac-rev-list{text-align:left;max-width:680px;margin:0 auto 16px;display:flex;flex-direction:column;gap:9px}
    .ac-rev{border:1px solid #1b2740;border-left:3px solid #ff6f9c;border-radius:11px;padding:11px 13px;background:#0e1626}.ac-rev.ok{border-left-color:#36d399}
    .ac-rev-q{font-size:13px;color:#dfe7fa;font-weight:600}.ac-rev-a{font-size:12.5px;color:#a9b6d4;margin:4px 0}.ac-rev-why{font-size:11.5px;color:#7384a6;font-style:italic}
    /* flashcards */
    .ac-fc{max-width:560px;margin:0 auto}.ac-fc-top{display:flex;justify-content:space-between;font-size:12px;color:#8696b5;margin-bottom:12px}
    .ac-card{perspective:1200px;height:230px;cursor:pointer}.ac-card-inner{position:relative;width:100%;height:100%;transition:transform .5s;transform-style:preserve-3d}
    .ac-card.flip .ac-card-inner{transform:rotateY(180deg)}
    .ac-card-face{position:absolute;inset:0;backface-visibility:hidden;border-radius:18px;display:grid;place-items:center;text-align:center;padding:26px;font-size:22px;font-weight:600;border:1px solid #243150}
    .ac-card-front{background:linear-gradient(135deg,#101a2e,#0c1322);color:#eaf0ff}
    .ac-card-back{background:linear-gradient(135deg,rgba(46,230,196,.12),rgba(109,139,255,.12));color:#cdf6ee;transform:rotateY(180deg);font-size:18px}
    .ac-fc-hint{text-align:center;color:#7384a6;font-size:12px;margin:12px 0}
    .ac-grades{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
    .ac-g{padding:11px;border-radius:11px;border:1px solid #243150;background:#0e1626;color:#cdd8f0;font-weight:600;cursor:pointer;font-family:inherit;font-size:12.5px}
    .ac-g:hover{transform:translateY(-1px)}.ag0{border-color:rgba(255,111,156,.4);color:#ff9bb6}.ag1{border-color:rgba(255,138,61,.4);color:#ffb37a}
    .ag2{border-color:rgba(109,139,255,.4);color:#a8b9ff}.ag3{border-color:rgba(54,211,153,.45);color:#6ee7b7}
    /* daily */
    .ac-daily{max-width:600px;margin:0 auto}
    .ac-daily-card{border:1px solid #1b2740;border-radius:18px;padding:22px;background:linear-gradient(135deg,rgba(255,138,61,.06),transparent)}
    .ac-daily-badge{display:inline-block;font-size:11px;font-weight:800;letter-spacing:.04em;color:#ff8a3d;background:rgba(255,138,61,.12);padding:4px 11px;border-radius:99px}
    .ac-daily-q{font-size:18px;color:#eaf0ff;font-weight:600;margin:14px 0;line-height:1.45}
    .ac-hints{display:flex;flex-direction:column;gap:7px;margin-bottom:12px}
    .ac-hint{font-size:12.5px;padding:9px 12px;border-radius:10px;border:1px dashed #243150;color:#7384a6}.ac-hint.show{border-style:solid;border-color:rgba(255,138,61,.3);color:#cdd8f0;background:rgba(255,138,61,.05)}
    .ac-daily-reward{font-size:12.5px;color:#8696b5;margin-bottom:12px}.ac-daily-reward b{color:#2ee6c4}
    .ac-daily-in{display:flex;gap:8px}.ac-daily-in input{flex:1;padding:11px 14px;border-radius:11px;border:1px solid #243150;background:#0e1626;color:#eaf0ff;font-size:14px;outline:none;font-family:inherit}
    .ac-daily-in input:focus{border-color:#2ee6c4}.ac-hint-btn{margin-top:10px;width:100%}
    .ac-daily-msg{margin-top:10px;font-size:13px}.ac-daily-msg.no{color:#ff9bb6}
    .ac-daily-card.done{text-align:center}.ac-daily-solved{font-size:15px;color:#36d399;margin:10px 0}.ac-daily-solved b{color:#6ee7b7}.ac-daily-foot{font-size:12px;color:#7384a6}
    /* exam */
    .ac-exam-note{font-size:12.5px;color:#8696b5;margin-bottom:14px;padding:10px 13px;border:1px dashed #243150;border-radius:11px}
    .ac-exam-grid,.ac-cert-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
    .ac-exam-card{border:1px solid #1b2740;border-radius:15px;padding:16px;background:#0e1626}
    .ac-exam-name{font-size:15px;color:#eaf0ff;font-weight:700}.ac-exam-meta{font-size:11.5px;color:#8696b5;margin:5px 0}.ac-exam-best{font-size:12px;color:#a9b6d4;margin-bottom:12px}
    .ac-exam-best .ok{color:#36d399}.ac-exam-best .no{color:#ff8a3d}
    /* certs */
    .ac-certs-intro{font-size:13px;color:#a9b6d4;line-height:1.6;margin:0 0 16px}
    .ac-cert{border:1px solid #1b2740;border-radius:16px;padding:18px;text-align:center;background:#0e1626;position:relative}
    .ac-cert.earned{border-color:color-mix(in srgb,var(--c,#2ee6c4) 45%,transparent);background:linear-gradient(180deg,color-mix(in srgb,var(--c,#2ee6c4) 8%,transparent),transparent)}
    .ac-cert.locked{opacity:.6}.ac-cert-seal{font-size:34px}.ac-cert-t{font-size:14px;color:#eaf0ff;font-weight:700;margin:6px 0 3px}.ac-cert-s{font-size:11.5px;color:#8696b5;margin-bottom:12px}
    .ac-cert-master{grid-column:1/-1;border-color:rgba(255,206,61,.4)}.ac-cert-master.earned{background:linear-gradient(180deg,rgba(255,206,61,.08),transparent)}
    .ac-empty{text-align:center;padding:50px 20px;color:#8696b5}.ac-empty-ic{font-size:40px;margin-bottom:8px}.ac-empty b{display:block;color:#cdd8f0;font-size:15px;margin-bottom:4px}.ac-empty span{font-size:12.5px}
    /* sidebar LEARN nav + player */
    .learn-nav{display:flex;flex-direction:column;gap:6px}
    .learn-btn{display:flex;align-items:center;gap:10px;padding:9px 11px;border-radius:10px;border:1px solid var(--border-soft,#18223a);background:var(--bg-2,#0b1120);color:var(--text,#dfe7fa);font-size:13px;font-weight:500;cursor:pointer;transition:.15s;text-align:left;font-family:inherit;width:100%}
    .learn-btn:hover{border-color:var(--accent,#2ee6c4);transform:translateX(2px)}
    .learn-btn .lb-ic{font-size:16px}.learn-btn .lb-x{margin-left:auto;color:#7384a6;font-size:12px}
    .ac-player{display:flex;align-items:center;gap:9px;margin-top:10px;padding:10px 11px;border-radius:12px;border:1px solid var(--border-soft,#18223a);background:linear-gradient(135deg,rgba(46,230,196,.06),rgba(109,139,255,.06));cursor:pointer}
    .ac-player:hover{border-color:var(--accent,#2ee6c4)}
    /* toasts */
    .ac-toasts{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);z-index:1300;display:flex;flex-direction:column;gap:8px;align-items:center;pointer-events:none}
    .ac-toast{padding:10px 16px;border-radius:12px;font-size:13px;font-weight:600;color:#04121b;background:linear-gradient(135deg,#2ee6c4,#6d8bff);box-shadow:0 10px 30px rgba(0,0,0,.4);opacity:0;transform:translateY(12px);transition:.3s}
    .ac-toast.show{opacity:1;transform:none}
    .ac-toast-lvl{background:linear-gradient(135deg,#ffce3d,#ff8a3d)}.ac-toast-badge{background:linear-gradient(135deg,#b08bff,#6d8bff);color:#fff}
    /* ranks */
    .ac-ranks{display:flex;flex-wrap:wrap;gap:7px;margin:2px 0 4px}
    .ac-rankchip{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;font-weight:600;color:#cdd8f0;background:color-mix(in srgb,var(--c) 12%,#0e1626);border:1px solid color-mix(in srgb,var(--c) 35%,transparent);padding:4px 10px;border-radius:99px}
    .ac-rankchip i{font-style:normal;color:#7384a6;font-weight:400}
    /* study plan */
    .ac-plan{display:flex;flex-direction:column;gap:10px}
    .ac-plan-next{display:flex;align-items:center;gap:12px;text-align:left;padding:13px 15px;border-radius:14px;border:1px solid var(--accent,#2ee6c4);background:linear-gradient(135deg,rgba(46,230,196,.08),rgba(109,139,255,.08));color:#eaf0ff;cursor:pointer;font-family:inherit;width:100%}
    .ac-plan-next:hover{transform:translateY(-2px)}.ac-plan-ic{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;color:#04121b;font-weight:800;flex-shrink:0}
    .ac-plan-next b{display:block;font-size:14px}.ac-plan-next span{font-size:12px;color:#a9b6d4}
    .ac-plan-weak{font-size:12.5px;color:#8696b5;display:flex;flex-wrap:wrap;align-items:center;gap:7px}
    .ac-weak{font-size:11.5px;padding:4px 10px;border-radius:99px;border:1px solid rgba(255,138,61,.4);background:rgba(255,138,61,.08);color:#ffb37a;cursor:pointer;font-family:inherit}
    .ac-plan-empty{color:#8696b5;font-size:13px;padding:8px}
    /* quests */
    .ac-quests{display:flex;flex-direction:column;gap:8px}
    .ac-quest{display:flex;align-items:center;gap:11px;padding:10px 13px;border:1px solid #1b2740;border-radius:12px;background:#0e1626}
    .ac-quest.done{border-color:rgba(54,211,153,.3)}
    .ac-quest-ic{font-size:17px}.ac-quest-b{flex:1;min-width:0}.ac-quest-l{font-size:12.5px;color:#cdd8f0}.ac-quest-l i{color:#7384a6;font-style:normal;font-size:11px}
    .ac-quest-bar{height:5px;border-radius:99px;background:#141c2e;margin-top:5px;overflow:hidden}.ac-quest-bar span{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#2ee6c4,#6d8bff)}
    .ac-quest-xp{font-size:11px;color:#7384a6}.ac-quest-x{font-size:11.5px;color:#36d399;font-weight:700}
    .ac-quest-claim{padding:5px 11px;font-size:11.5px;color:#04121b;background:linear-gradient(135deg,#2ee6c4,#6d8bff);border:none}
    /* roles */
    .ac-roles{display:grid;grid-template-columns:repeat(2,1fr);gap:9px}
    .ac-role{border:1px solid #1b2740;border-radius:13px;padding:12px;background:#0e1626}
    .ac-role-top{display:flex;align-items:center;gap:8px}.ac-role-ic{font-size:16px}.ac-role-top b{flex:1;font-size:13px;color:#eaf0ff}.ac-role-fit{font-size:12px;font-weight:700;color:#2ee6c4}
    .ac-role-bar{height:6px;border-radius:99px;background:#141c2e;margin:7px 0 5px;overflow:hidden}.ac-role-bar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#2ee6c4,#6d8bff)}
    .ac-role-bl{font-size:11px;color:#8696b5}
    /* node depth + lesson + stuck + confidence */
    .ac-depth{display:flex;align-items:center;gap:6px;margin:10px 0 12px;flex-wrap:wrap}.ac-depth>span{font-size:11.5px;color:#8696b5}
    .ac-depth-b{font-size:11.5px;padding:4px 11px;border-radius:99px;border:1px solid #243150;background:#0e1626;color:#9fb0d0;cursor:pointer;font-family:inherit}
    .ac-depth-b.on{border-color:var(--c);color:var(--c);background:color-mix(in srgb,var(--c) 12%,transparent)}
    .ac-lesson{margin:0 0 16px}.ac-lesson-list{margin:0;padding-left:18px;color:#bcc8e6;font-size:13.5px;line-height:1.65}.ac-lesson-list li{margin:4px 0}.ac-lesson-list b{color:#eaf0ff}
    .ac-lesson code,.ac-lesson-eli5 code{font-family:'JetBrains Mono',monospace;font-size:12px;background:#0c1322;padding:1px 5px;border-radius:5px;border:1px solid #1b2740}
    .ac-lesson-eli5{font-size:15px;color:#dfe7fa;line-height:1.6;padding:12px 14px;border-radius:12px;background:color-mix(in srgb,var(--c) 8%,transparent);border:1px solid color-mix(in srgb,var(--c) 25%,transparent)}
    .ac-lesson-expert{font-size:12.5px;color:#a9b6d4;margin-top:10px;border-top:1px dashed #1b2740;padding-top:10px}.ac-lesson-expert b{color:#cdd8f0}
    .ac-stuck{margin-top:14px;width:100%;padding:9px;border-radius:11px;border:1px dashed #3a4d75;background:transparent;color:#9fb0d0;cursor:pointer;font-family:inherit;font-size:12.5px}
    .ac-stuck:hover{border-color:var(--accent,#2ee6c4);color:#cdf6ee}
    .ac-conf{margin:14px 0}.ac-conf>span{font-size:12.5px;color:#8696b5;display:block;margin-bottom:8px}
    .ac-conf-b{display:flex;gap:8px;justify-content:center;flex-wrap:wrap}.ac-conf-b button{padding:9px 14px;border-radius:11px;border:1px solid #243150;background:#0e1626;color:#cdd8f0;cursor:pointer;font-family:inherit;font-size:13px}
    .ac-conf-b button:hover{border-color:var(--accent,#2ee6c4);transform:translateY(-1px)}
    /* placement */
    .ac-place{display:grid;place-items:center;min-height:58vh}
    .ac-place-card{max-width:480px;text-align:center;border:1px solid #1b2740;border-radius:18px;padding:28px 26px;background:linear-gradient(135deg,rgba(46,230,196,.06),rgba(109,139,255,.06))}
    .ac-place-badge{display:inline-block;font-size:11px;font-weight:800;letter-spacing:.04em;color:#2ee6c4;background:rgba(46,230,196,.12);padding:4px 12px;border-radius:99px}
    .ac-place-card h3{margin:12px 0 8px;font-size:21px;color:#eaf0ff}.ac-place-card p{color:#a9b6d4;font-size:13.5px;line-height:1.6;margin:0 0 18px}
    .ac-place-actions{display:flex;gap:9px;justify-content:center;flex-wrap:wrap}
    /* scenarios */
    .ac-scn-intro{font-size:13px;color:#a9b6d4;line-height:1.6;margin:0 0 16px}
    .ac-scn-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
    .ac-scn-card{border:1px solid #1b2740;border-radius:15px;padding:16px;background:#0e1626;text-align:center}
    .ac-scn-ic{font-size:30px}.ac-scn-t{font-size:14.5px;color:#eaf0ff;font-weight:700;margin:6px 0 4px}.ac-scn-d{font-size:12px;color:#8696b5;margin-bottom:13px;line-height:1.5}
    .ac-scn-prog{font-size:12px;color:#8696b5;font-weight:600;margin-bottom:12px}
    .ac-scn-prompt{font-size:16px;color:#eaf0ff;font-weight:600;line-height:1.5;margin-bottom:16px}
    .ac-scn-choices{display:flex;flex-direction:column;gap:9px;max-width:660px}
    .ac-scn-choice{text-align:left;padding:13px 15px;border-radius:12px;border:1px solid #243150;background:#0e1626;color:#cdd8f0;font-size:13.5px;cursor:pointer;font-family:inherit;transition:.14s}
    .ac-scn-choice:hover:not(:disabled){border-color:#3a4d75}.ac-scn-choice.good{border-color:#36d399;background:rgba(54,211,153,.12);color:#a7f3d4}.ac-scn-choice.bad{border-color:#ff6f9c;background:rgba(255,111,156,.1);color:#ffc4d6}
    .ac-scn-fb{margin-top:14px;font-size:13px}.ac-scn-fb.ok{color:#6ee7b7}.ac-scn-fb.no{color:#ffb3c8}
    .ac-scn-result{text-align:center}
    /* confetti */
    .ac-confetti{position:fixed;inset:0;pointer-events:none;z-index:1400;overflow:hidden}
    .ac-confetti i{position:absolute;top:-14px;width:9px;height:14px;border-radius:2px;animation:ac-fall 2.2s linear forwards}
    @keyframes ac-fall{to{transform:translateY(104vh) rotate(560deg);opacity:.35}}
    @media (max-width:640px){.ac-stats{grid-template-columns:repeat(2,1fr)}.ac-dom-mini,.ac-exam-grid,.ac-cert-grid,.ac-roles,.ac-scn-grid{grid-template-columns:1fr}.ac-modal{height:94vh}}
    @media (prefers-reduced-motion:reduce){.ac-card-inner,.ac-bigbar i,.acp-bar i,.ac-mini-bar i,.ac-quest-bar span,.ac-role-bar i{transition:none}.ac-modal,.ac-ov{animation:none}.ac-confetti{display:none}}
    `;
    const st = el("style"); st.textContent = css; document.head.appendChild(st);
  }

  // ---------------- init ----------------
  function init() {
    injectCSS();
    buildOverlay();
    document.querySelectorAll("[data-academy]").forEach((b) => b.addEventListener("click", () => open(b.dataset.academy)));
    const p = $("#acPlayer"); if (p) p.addEventListener("click", () => open("dashboard"));
    updatePlayer();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
  window.Academy = {
    open, award: (n, r) => award(n, r), state: () => S,
    save,
    patch: (o) => { if (o && typeof o === "object") { Object.assign(S, o); save(); } },
    confetti,
    toast: (m, k) => toast(m, k),
    // register custom badges (used by the Arcade) then re-check unlocks
    badges: (defs) => { (Array.isArray(defs) ? defs : [defs]).forEach((b) => { if (b && b.id && !BADGES.some((x) => x.id === b.id)) BADGES.push(b); }); return checkBadges(); },
    refresh: () => { try { updatePlayer(); } catch (e) { /* noop */ } try { renderActive(); } catch (e) { /* noop */ } },
  };
})();
