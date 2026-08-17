/* Talos Arcade — games, CTF, vibe & companions (self-contained).
   Rides the Academy state for XP + localStorage persistence. Exposes window.Arcade. */
(function () {
  "use strict";

  // ---------------- helpers ----------------
  const $ = (s, r = document) => r.querySelector(s);
  const el = (t, c, h) => { const e = document.createElement(t); if (c) e.className = c; if (h != null) e.innerHTML = h; return e; };
  const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m])));
  const AC = () => (window.Academy || null);
  const reduced = () => { try { return matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; } };

  // arcade sub-state (nested in Academy state)
  function A() {
    const ac = AC();
    const S = ac ? ac.state() : (window.__arcadeFB = window.__arcadeFB || {});
    S.arcade = S.arcade || { flags: [], themes: ["default", "matrix"], archetype: null, identity: null, scores: {}, cards: {}, story: {}, pet: null, seen: {} };
    if (!S.arcade.themes) S.arcade.themes = ["default", "matrix"];
    if (!S.arcade.flags) S.arcade.flags = [];
    if (!S.arcade.seen) S.arcade.seen = {};
    return S.arcade;
  }
  function save() { const ac = AC(); if (ac) ac.save(); }
  function award(n, why) { const ac = AC(); if (ac) ac.award(n, why); }
  function toast(m, k) { const ac = AC(); if (ac && ac.toast) ac.toast(m, k); }
  function confetti() { const ac = AC(); if (ac && ac.confetti && !reduced()) ac.confetti(); }
  function xp() { const ac = AC(); return ac ? (ac.state().xp || 0) : 0; }
  function found() { return A().flags.filter((x) => x !== "meta").length; }
  function glitch(node) { if (!node || reduced()) return; node.classList.remove("arc-glitch"); void node.offsetWidth; node.classList.add("arc-glitch"); }

  async function sha256(str) {
    try {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
      return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
    } catch (e) { return ""; }
  }

  // ---------------- CTF flags (hash list — plaintext not stored here) ----------------
  const FLAGS = [
    { id: "src",     name: "Source Sleuth",          pts: 50,  hint: "View the raw page source (Ctrl+U) and read the comments.",   h: "96c2c199179933db49bebd3a58251bd5d53ae542df422dce0f7a4b17be1e1f46" },
    { id: "attr",    name: "Attribute Archaeologist", pts: 50,  hint: "Inspect the Arcade panel's HTML attributes — something's base64'd.", h: "1be1d61c496d2147c7ea3250d82d355d2b345d6a74276fe3634f477a147f0b77" },
    { id: "header",  name: "Header Hunter",          pts: 75,  hint: "Read the HTTP response headers (Network tab → any request).", h: "7800365c13c636b5ee6cb90fe52afe50bfd7db0dd14cc0d29a998c032db522fe" },
    { id: "console", name: "Console Cowboy",         pts: 50,  hint: "Open the browser console and read Talos's welcome.",          h: "a4a16536a9fbfa30ceee2c6d4ff103cde6d801c00f2de4a8ad406153bf4239e4" },
    { id: "konami",  name: "Konami Keeper",          pts: 100, hint: "The oldest cheat in the book:  ↑ ↑ ↓ ↓ ← → ← → B A",         h: "f38bbe12266c6bf6be4b530bfcdec370372e193d9b151db04fbcdbc93fb5ad46" },
    { id: "robots",  name: "Robot Whisperer",        pts: 75,  hint: "Even robots keep secrets — visit /robots.txt.",               h: "d7621e7c2bb1060a51b1a51929de2eae0658ece2948227ab3dfb8d8bf3b393a6" },
    { id: "css",     name: "CSS Detective",          pts: 60,  hint: "Some elements hide messages inside their styles (::after).",   h: "37a7b57bdae83b06c4da01307205a908bc802f06a232901a46a865b56044a4dc" },
    { id: "storage", name: "Storage Digger",         pts: 60,  hint: "Dig through the site's localStorage for a stray key.",         h: "c4a1628e0630b85425d987a851c815aedb764d52ce571db9349ba47a8ce69372" },
    { id: "command", name: "Secret Commander",       pts: 75,  hint: "Call a secret function in the console:  talos()",             h: "4306f3981f20aab9a79de04ac0cfd93d908db7f695a0d99884701e9bc124ffcc" },
    { id: "meta",    name: "Persistent Hacker",      pts: 150, hint: "Capture 5 other flags and Talos reveals the final one.",       h: "f3035ecb6fc939a645ee9fcf1fde6d0f92a1b3aced1dbacef9390533b0d2d358" },
  ];
  const FLAG_TOTAL = FLAGS.length;

  function claimFlag(id) {
    const f = FLAGS.find((x) => x.id === id); if (!f) return false;
    const st = A(); if (st.flags.includes(id)) return false;
    st.flags.push(id); save();
    award(f.pts, "🚩 " + f.name);
    confetti();
    if (window.Mascot) window.Mascot.react("win", "🚩 Flag captured!");
    maybeRevealMeta();
    if (view === "ctf") render();
    refreshHero();
    return true;
  }
  function maybeRevealMeta() {
    const st = A();
    if (found() >= 5 && !st.seen.meta) {
      st.seen.meta = true; save();
      toast("🏴 A final flag was revealed — check the console", "badge");
      try {
        console.log("%c🏴 TALOS{p3rs1st3nt_h4ck3r}", "color:#ffce3d;font-weight:800;font-size:14px");
        console.log("%cYou captured 5 flags, so here's the 10th. Submit it in the Flag Console.", "color:#9aa7c2");
      } catch (e) { /* noop */ }
    }
  }
  async function submitFlag(raw, msgEl) {
    const s = String(raw || "").trim();
    const setMsg = (cls, txt) => { if (msgEl) { msgEl.className = "ctf-msg " + cls; msgEl.textContent = txt; } };
    if (!s) { setMsg("", ""); return; }
    const h = await sha256(s);
    const f = FLAGS.find((x) => x.h === h);
    if (!f) { setMsg("bad", "❌ Not a valid flag. Keep hunting!"); if (msgEl) glitch(msgEl); return; }
    if (A().flags.includes(f.id)) { setMsg("ok", "✓ Already captured: " + f.name); return; }
    claimFlag(f.id);
    setMsg("ok", "🚩 " + f.name + " captured!  +" + f.pts + " XP");
  }

  // ---------------- easter eggs ----------------
  function plantEggs() {
    try { localStorage.setItem("talos_ctf", "TALOS{l0c4l_st0r4g3_d1g}  ·  submit me in Arcade → Flag Console"); } catch (e) { /* noop */ }
    try {
      const st = el("style"); st.textContent = '.ctf-css-egg::after{content:"TALOS{css_d3t3ct1v3}"}';
      document.head.appendChild(st);
      const sp = el("span", "ctf-css-egg"); sp.setAttribute("aria-hidden", "true");
      sp.style.cssText = "position:absolute;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none";
      document.body.appendChild(sp);
    } catch (e) { /* noop */ }
    try {
      console.log("%c🛡️ Talos CTF — the app is the target.", "color:#2ee6c4;font-weight:800;font-size:14px");
      console.log("%cFlag: TALOS{c0ns0l3_c0wb0y}  —  submit it in Arcade → 🚩 Flag Console (10 flags hidden in total).", "color:#9aa7c2");
      console.log("%cCurious? Call  talos()  for another one.", "color:#6d8bff");
    } catch (e) { /* noop */ }
    try {
      window.talos = function () {
        console.log("%c👾 TALOS{sl4sh_c0mm4nd}", "color:#39ff14;font-weight:800;font-size:14px");
        console.log("%cThat's a flag — submit it in the Arcade. Try the Konami code next: ↑↑↓↓←→←→BA", "color:#9aa7c2");
        return "🚩";
      };
    } catch (e) { /* noop */ }
  }

  function setupKonami() {
    const seq = [38, 38, 40, 40, 37, 39, 37, 39, 66, 65]; let i = 0;
    window.addEventListener("keydown", (e) => {
      const k = e.keyCode;
      i = (k === seq[i]) ? i + 1 : (k === seq[0] ? 1 : 0);
      if (i === seq.length) { i = 0; konami(); }
    });
  }
  function konami() {
    glitch(document.body);
    toast("👾 Konami code! 'Bloodhound' skin unlocked", "lvl");
    const st = A(); if (!st.themes.includes("blood")) { st.themes.push("blood"); save(); }
    if (!claimFlag("konami")) confetti();
    if (view === "themes") render();
  }

  // ---------------- theme engine ----------------
  const THEMES = [
    { id: "default", nm: "Talos Dark",  dots: ["#0e1525", "#2ee6c4", "#6d8bff"], free: true },
    { id: "matrix",  nm: "Matrix",      dots: ["#000a00", "#00ff66", "#39ff14"], free: true },
    { id: "amber",   nm: "Amber CRT",   dots: ["#140c00", "#ffb000", "#ff7a00"], req: () => xp() >= 150 || found() >= 2, reqTxt: "150 XP or 2 flags" },
    { id: "ice",     nm: "Ice",         dots: ["#030d1a", "#38d6ff", "#5a9bff"], req: () => xp() >= 400, reqTxt: "400 XP" },
    { id: "blood",   nm: "Bloodhound",  dots: ["#0e0204", "#ff2d55", "#ff5d7a"], req: () => false, reqTxt: "Konami code" },
  ];
  function themeUnlocked(t) {
    if (t.free) return true;
    if (A().themes.includes(t.id)) return true;
    if (t.req && t.req()) { const st = A(); if (!st.themes.includes(t.id)) { st.themes.push(t.id); save(); } return true; }
    return false;
  }
  function currentTheme() {
    const cl = document.documentElement.classList;
    for (const t of THEMES) if (t.id !== "default" && cl.contains("theme-" + t.id)) return t.id;
    return "default";
  }
  function setThemeVisual(id) {
    const root = document.documentElement;
    THEMES.forEach((t) => root.classList.remove("theme-" + t.id));
    if (id && id !== "default") root.classList.add("theme-" + id);
    try { localStorage.setItem("talos-theme", id || "default"); } catch (e) { /* noop */ }
    if (id === "matrix") startRain(); else stopRain();
  }
  function applyTheme(id) {
    setThemeVisual(id);
    const st = A(); st.activeTheme = id || "default"; save();
  }

  // Matrix rain
  let rainCanvas = null, rainRAF = null, rainResize = null;
  function startRain() {
    if (rainCanvas || reduced()) return;
    const c = el("canvas"); c.id = "arcadeRain"; document.body.appendChild(c); rainCanvas = c;
    const ctx = c.getContext("2d"); let cols = 0, drops = [];
    rainResize = () => { c.width = innerWidth; c.height = innerHeight; cols = Math.ceil(c.width / 14); drops = Array(cols).fill(0).map(() => (Math.random() * c.height / 14) | 0); };
    rainResize(); window.addEventListener("resize", rainResize);
    const G = "アイウエオカキクケコサシスセソ01TALOS$#@%23456789ABCDEF";
    let last = 0;
    const frame = (ts) => {
      if (!rainCanvas) return;
      if (ts - last > 55) {
        last = ts;
        ctx.fillStyle = "rgba(0,8,0,0.20)"; ctx.fillRect(0, 0, c.width, c.height);
        ctx.fillStyle = "#00ff70"; ctx.font = "14px monospace";
        for (let i = 0; i < cols; i++) {
          ctx.fillText(G[(Math.random() * G.length) | 0], i * 14, drops[i] * 14);
          if (drops[i] * 14 > c.height && Math.random() > 0.975) drops[i] = 0;
          drops[i]++;
        }
      }
      rainRAF = requestAnimationFrame(frame);
    };
    rainRAF = requestAnimationFrame(frame);
  }
  function stopRain() {
    if (rainRAF) cancelAnimationFrame(rainRAF); rainRAF = null;
    if (rainResize) { window.removeEventListener("resize", rainResize); rainResize = null; }
    if (rainCanvas) { rainCanvas.remove(); rainCanvas = null; }
  }

  // ---------------- archetype quiz ----------------
  const ARCH = {
    recon:   { ico: "🕵️", nm: "Recon Ghost",        bio: "You see the whole board before the first move. OSINT, footprinting and patience are your weapons." },
    crypto:  { ico: "🔐", nm: "Crypto Wizard",       bio: "Math is your spellbook. Ciphers, hashes and protocols bend to your will." },
    blue:    { ico: "🛡️", nm: "Blue-Team Guardian",  bio: "While others break, you build the walls. Detection, hardening and incident response are home." },
    exploit: { ico: "💥", nm: "Exploit Artist",      bio: "You live where the code breaks. Memory corruption and clever payloads are your canvas." },
    social:  { ico: "🎭", nm: "Social Engineer",     bio: "The human is the weakest link, and you speak its language fluently." },
  };
  const QUIZ = [
    { q: "A new target appears. Your first move?", a: [["Map everything about it quietly", "recon"], ["Look for one exploitable bug", "exploit"], ["Check how I'd defend it", "blue"], ["Find someone on the inside", "social"]] },
    { q: "Pick your weapon of choice.", a: [["A search engine + patience", "recon"], ["A debugger and a fuzzer", "exploit"], ["SIEM dashboards & logs", "blue"], ["A convincing phone call", "social"], ] },
    { q: "What's the most beautiful thing in security?", a: [["A perfectly chained recon trail", "recon"], ["An elegant cryptographic proof", "crypto"], ["A breach caught in seconds", "blue"], ["A flawless pretext", "social"]] },
    { q: "Your ideal CTF category?", a: [["OSINT", "recon"], ["Crypto", "crypto"], ["Forensics / Blue", "blue"], ["Pwn / Binary", "exploit"]] },
    { q: "A password leaks. You immediately think…", a: [["Where else is it reused?", "recon"], ["How was it hashed?", "crypto"], ["Rotate creds & alert!", "blue"], ["Who'll click my reset email?", "social"]] },
    { q: "Your hacker spirit animal moves by…", a: [["Watching from the shadows", "recon"], ["Solving the unsolvable", "crypto"], ["Standing guard", "blue"], ["Talking its way in", "social"]] },
  ];

  // ---------------- identity forge ----------------
  const ID_ADJ = ["Null", "Cipher", "Ghost", "Quantum", "Hex", "Phantom", "Vector", "Zero", "Crimson", "Neon", "Static", "Echo", "Rogue", "Binary", "Shadow", "Cobalt", "Volt", "Onyx", "Spectre", "Glitch"];
  const ID_NOUN = ["Byte", "Daemon", "Wraith", "Reaper", "Falcon", "Hydra", "Cobra", "Raven", "Cortex", "Viper", "Oracle", "Nomad", "Sentinel", "Specter", "Kernel", "Proxy", "Vector", "Banshee"];
  const ID_BIO = [
    "Trained in the back-alleys of the dark web — now (mostly) goes straight.",
    "Once DDoS'd a smart toaster for science. Now defends the grid.",
    "Reads packet captures like bedtime stories.",
    "Can smell a phishing email from three inboxes away.",
    "Speaks fluent assembly and sarcasm.",
    "Has never met a firewall they couldn't befriend.",
    "Keeps a zero-day in one pocket and a patch in the other.",
    "Believes every log line tells a story worth hearing.",
  ];
  const RANKS = [["🥉", "Script Kiddie"], ["🥈", "Operator"], ["🥇", "Specialist"], ["🎖️", "Operative"], ["🛡️", "Sentinel"], ["👑", "Ghost"]];
  const rankFor = (x) => RANKS[Math.min(RANKS.length - 1, Math.floor(x / 250))];
  const pick = (arr) => arr[(Math.random() * arr.length) | 0];
  function genIdentity() {
    const r = rankFor(xp());
    return { handle: pick(ID_ADJ) + pick(ID_NOUN) + (10 + ((Math.random() * 89) | 0)), bio: pick(ID_BIO), rankIco: r[0], rankNm: r[1] };
  }

  // ---------------- horoscope ----------------
  const HORO = [
    "Mercury is in retrograde — rotate your API keys before midnight.",
    "A stranger will offer you a USB drive. The stars say: do NOT plug it in.",
    "Today favors the patient: your slow nmap scan will reveal a hidden port.",
    "Venus aligns with your firewall. A blocked connection saves you from heartbreak.",
    "The moon whispers: that 'urgent invoice' email is a trap. Trust your gut.",
    "Fortune smiles on the curious — read one CVE today and level up.",
    "Your lucky port is 443. Encrypt everything and prosper.",
    "A long-forgotten password will resurface. Retire it with dignity.",
    "The cosmos urges a backup. Future-you is already grateful.",
    "Beware shortened links bearing gifts; expand before you click.",
    "A six-day streak is written in the stars. Don't break the chain.",
    "Today you'll spot a typo-squatted domain. The detective in you awakens.",
  ];

  // ---------------- views ----------------
  let view = "hub";
  function go(v) { view = v; render(); const sc = $(".arcade-scroll"); if (sc) sc.scrollTop = 0; }
  function backBar() { const b = el("button", "arc-back", "← Arcade"); b.addEventListener("click", () => go("hub")); return b; }

  function render() {
    const root = $("#arcadeRoot"); if (!root) return;
    root.innerHTML = "";
    ({ hub: renderHub, ctf: renderCTF, themes: renderThemes, archetype: renderArchetype, identity: renderIdentity, horoscope: renderHoroscope, roast: renderRoast }[view] || renderHub)(root);
    root.classList.remove("arc-pop"); void root.offsetWidth; if (!reduced()) root.classList.add("arc-pop");
  }
  function refreshHero() {
    const x = $("#arcHeroStats"); if (x) x.innerHTML = heroStatsHTML();
    const c = $("#arcCtfCard"); if (c) c.querySelector("p").textContent = found() + " / " + FLAG_TOTAL + " flags captured";
  }
  function heroStatsHTML() {
    const badges = (AC() ? (AC().state().badges || []).length : 0);
    return `<div class="arc-stat"><b>${xp()}</b><span>XP</span></div>
      <div class="arc-stat"><b>${found()}/${FLAG_TOTAL}</b><span>Flags</span></div>
      <div class="arc-stat"><b>${badges}</b><span>Badges</span></div>`;
  }

  const CARDS = [
    { v: "ctf",       ico: "🚩", nm: "Flag Console", tag: "CTF",  d: () => found() + " / " + FLAG_TOTAL + " flags captured", id: "arcCtfCard" },
    { v: "themes",    ico: "🎨", nm: "Terminal Skins", tag: "",   d: () => "Retro CRT, Matrix, amber & more" },
    { v: "archetype", ico: "🧬", nm: "Hacker Archetype", tag: "", d: () => A().archetype ? ("You: " + ARCH[A().archetype].nm) : "Which hacker are you?" },
    { v: "identity",  ico: "🆔", nm: "Identity Forge", tag: "",   d: () => A().identity ? A().identity.handle : "Generate your codename" },
    { v: "horoscope", ico: "🔮", nm: "Cyber Horoscope", tag: "",  d: () => "Today's security fortune" },
    { v: "roast",     ico: "🎭", nm: "Roast My Password", tag: "🔥", d: () => "Let Talos drag a weak password" },
    { v: null, game: "td",     ico: "🏰", nm: "Packet Defense", tag: "GAME", d: () => "Tower-defense vs malware waves" },
    { v: null, game: "cards",  ico: "🃏", nm: "Deck of Doom",  tag: "GAME", d: () => "Collect CVEs, duel the AI" },
    { v: null, game: "escape", ico: "🔓", nm: "Breach Escape", tag: "GAME", d: () => "Beat the clock, crack the locks" },
    { v: null, story: "campaign", ico: "📖", nm: "Talos: Origins", tag: "STORY", d: () => "Campaign · CIPHER & an AI nemesis" },
    { v: null, story: "pet", ico: "🐾", nm: "Guardian Pet", tag: "PET", d: () => "Raise a cyber-creature; keep it alive" },
  ];
  function renderHub(root) {
    const hero = el("div", "arc-hero");
    hero.innerHTML = `<div class="arc-hero-mark">🎮</div>
      <div><h2>Talos Arcade</h2><p>Play it to learn it — games, a hidden CTF, retro skins & your hacker alter-ego.</p></div>
      <div class="arc-hero-stats" id="arcHeroStats">${heroStatsHTML()}</div>`;
    root.appendChild(hero);

    const wx = el("div", "arc-weather"); wx.id = "arcWeather";
    wx.innerHTML = `<span class="wx-ico">🛰️</span><span>Reading the internet weather…</span>`;
    root.appendChild(wx);
    loadWeather();

    root.appendChild(el("div", "arc-sec", "<h3>Play & explore</h3>"));
    const grid = el("div", "arc-grid");
    CARDS.forEach((c) => {
      const card = el("div", "arc-card" + (c.v || c.game || c.story ? "" : " soon"));
      if (c.id) card.id = c.id;
      card.tabIndex = 0;
      card.innerHTML = `<div class="arc-card-glow"></div>
        ${c.tag ? `<span class="arc-card-tag${c.tag === "soon" ? " soon" : ""}">${esc(c.tag === "soon" ? "soon" : c.tag)}</span>` : ""}
        <span class="arc-card-ico">${c.ico}</span>
        <h4>${esc(c.nm)}</h4><p>${esc(c.d())}</p>`;
      if (c.v || c.game || c.story) {
        const open = () => {
          if (c.game) { if (window.Games) window.Games.open(c.game); else toast("Games still loading…", "xp"); }
          else if (c.story) { if (window.Story) window.Story.open(c.story); else toast("Story still loading…", "xp"); }
          else go(c.v);
        };
        card.addEventListener("click", open);
        card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      } else {
        card.addEventListener("click", () => toast("🔧 " + c.nm + " — coming in the next drop!", "xp"));
      }
      grid.appendChild(card);
    });
    root.appendChild(grid);
  }

  async function loadWeather() {
    const wx = $("#arcWeather"); if (!wx) return;
    try {
      const d = await (await fetch("/api/intel/weather")).json();
      wx.className = "arc-weather lv-" + (d.level || "offline");
      wx.innerHTML = `<span class="wx-ico">${(d.forecast || "").slice(0, 2) || "🛰️"}</span>
        <span><b>Internet weather:</b> ${esc((d.forecast || "").replace(/^[^ ]+ /, ""))}</span>
        ${d.kev_total ? `<span class="wx-tag">${d.kev_total} known-exploited · ${d.ransomware_linked} ransomware</span>` : ""}`;
    } catch (e) {
      wx.innerHTML = `<span class="wx-ico">📡</span><span>Internet weather offline.</span>`;
    }
  }

  function renderCTF(root) {
    root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🚩 Flag Console"));
    root.appendChild(el("p", "arc-view-sub", "Talos itself is a CTF. Ten <code>TALOS{…}</code> flags are hidden across this app — its source, headers, console, styles and secret codes. Find them, submit them here."));
    const n = found(), pct = Math.round((n / FLAG_TOTAL) * 100);
    const panel = el("div", "arc-panel");
    panel.innerHTML = `
      <div class="ctf-bar">
        <div class="ctf-progress"><i style="width:${pct}%"></i></div>
        <div class="ctf-count">${n} / ${FLAG_TOTAL}</div>
      </div>
      <div class="ctf-input">
        <input id="ctfIn" placeholder="TALOS{...}" autocomplete="off" spellcheck="false">
        <button id="ctfGo">Submit</button>
      </div>
      <div class="ctf-msg" id="ctfMsg"></div>
      <div class="ctf-list" id="ctfList"></div>`;
    root.appendChild(panel);

    const list = $("#ctfList", panel);
    FLAGS.forEach((f) => {
      const got = A().flags.includes(f.id);
      const row = el("div", "ctf-flag " + (got ? "found" : "locked"));
      row.innerHTML = `<span class="ico">${got ? "🚩" : "🔒"}</span>
        <div><div class="nm">${got ? esc(f.name) : "Locked flag"}</div>
        <div class="hint">${esc(f.hint)}</div></div>
        <span class="pts">${got ? "+" + f.pts : f.pts + " pts"}</span>`;
      list.appendChild(row);
    });

    const inp = $("#ctfIn", panel), msg = $("#ctfMsg", panel);
    const go2 = () => submitFlag(inp.value, msg).then(() => { inp.value = ""; });
    $("#ctfGo", panel).addEventListener("click", go2);
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") go2(); });
    inp.focus();
  }

  function renderThemes(root) {
    root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🎨 Terminal Skins"));
    root.appendChild(el("p", "arc-view-sub", "Re-skin all of Talos. Earn skins with XP and flags; the Matrix skin even rains code."));
    const cur = currentTheme();
    const grid = el("div", "theme-grid");
    THEMES.forEach((t) => {
      const unlocked = themeUnlocked(t);
      const sw = el("div", "theme-swatch" + (cur === t.id ? " active" : "") + (unlocked ? "" : " locked"));
      sw.innerHTML = `<div class="dots">${t.dots.map((d) => `<i style="background:${d}"></i>`).join("")}</div>
        <div class="nm">${esc(t.nm)}</div>
        <div class="lk">${cur === t.id ? "● active" : unlocked ? "tap to apply" : "🔒 " + esc(t.reqTxt || "locked")}</div>`;
      if (unlocked) sw.addEventListener("click", () => { applyTheme(t.id); render(); toast("🎨 Skin applied: " + t.nm, "xp"); });
      else sw.addEventListener("click", () => toast("🔒 Unlock with " + (t.reqTxt || "more play"), "xp"));
      grid.appendChild(sw);
    });
    const p = el("div", "arc-panel"); p.appendChild(grid); root.appendChild(p);
  }

  function renderArchetype(root) {
    root.appendChild(backBar());
    const st = A();
    if (st.archetype && !st._retake) {
      const a = ARCH[st.archetype];
      const p = el("div", "arc-panel");
      p.innerHTML = `<div class="archetype-result"><div class="big">${a.ico}</div>
        <h3>${esc(a.nm)}</h3><p style="color:var(--muted);max-width:460px;margin:6px auto 0">${esc(a.bio)}</p></div>
        <div class="roast-actions" style="justify-content:center"><button class="arc-btn" id="retake">↻ Retake quiz</button></div>`;
      root.appendChild(p);
      $("#retake", p).addEventListener("click", () => { st._retake = true; render(); });
      return;
    }
    root.appendChild(el("h2", "arc-view-head", "🧬 Which hacker are you?"));
    root.appendChild(el("p", "arc-view-sub", "Six quick questions. No wrong answers — only your true nature."));
    const score = {}; let qi = 0;
    const panel = el("div", "arc-panel"); root.appendChild(panel);
    function step() {
      if (qi >= QUIZ.length) {
        const top = Object.keys(score).sort((a, b) => score[b] - score[a])[0] || "recon";
        st.archetype = top; st._retake = false; save();
        award(40, "Found your archetype"); confetti();
        render(); return;
      }
      const Q = QUIZ[qi];
      panel.innerHTML = `<div class="arc-prog-dots">${QUIZ.map((_, i) => `<i class="${i <= qi ? "on" : ""}"></i>`).join("")}</div>
        <div class="arc-q"><div class="arc-q-prompt">${esc(Q.q)}</div><div class="arc-opts"></div></div>`;
      const opts = $(".arc-opts", panel);
      Q.a.forEach(([label, key]) => {
        const b = el("button", "arc-opt", esc(label));
        b.addEventListener("click", () => { score[key] = (score[key] || 0) + 1; qi++; step(); });
        opts.appendChild(b);
      });
    }
    step();
  }

  function renderIdentity(root) {
    root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🆔 Identity Forge"));
    root.appendChild(el("p", "arc-view-sub", "Generate your hacker codename, rank and backstory. It rides with you on the leaderboards."));
    const st = A();
    let cur = st.identity || genIdentity();
    const wrap = el("div");
    root.appendChild(wrap);
    function draw() {
      const arch = st.archetype ? ARCH[st.archetype] : null;
      wrap.innerHTML = `<div class="id-card">
        <div class="id-rank">${cur.rankIco}</div>
        <div class="id-handle">${esc(cur.handle)}</div>
        <div class="id-arch">${cur.rankNm}${arch ? " · " + esc(arch.nm) : ""}</div>
        <div class="id-bio">${esc(cur.bio)}</div>
        <div class="id-actions">
          <button class="arc-btn" id="reroll">🎲 Reroll</button>
          <button class="arc-btn primary" id="saveId">${st.identity && st.identity.handle === cur.handle ? "✓ Saved" : "💾 Make this me"}</button>
        </div></div>`;
      $("#reroll", wrap).addEventListener("click", () => { cur = genIdentity(); draw(); });
      $("#saveId", wrap).addEventListener("click", () => {
        const first = !st.identity; st.identity = cur; save();
        if (first) award(25, "Forged an identity");
        toast("🆔 Identity saved: " + cur.handle, "badge"); draw();
      });
    }
    draw();
  }

  function renderHoroscope(root) {
    root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🔮 Cyber Horoscope"));
    root.appendChild(el("p", "arc-view-sub", "Your daily security fortune. Half joke, half good advice."));
    const day = new Date().toISOString().slice(0, 10);
    let seed = 0; for (let i = 0; i < day.length; i++) seed = (seed * 31 + day.charCodeAt(i)) | 0;
    const f = HORO[Math.abs(seed) % HORO.length];
    const card = el("div", "horo-card");
    card.innerHTML = `<div class="sign">🔮</div><h3>The CryptOracle says…</h3>
      <div class="fortune">"${esc(f)}"</div>
      <div class="sub">Reading for ${esc(day)} · come back tomorrow for a new one</div>`;
    root.appendChild(card);
    const st = A();
    if (st.seen.horo !== day) { st.seen.horo = day; save(); award(5, "Daily horoscope"); }
  }

  function renderRoast(root) {
    root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🎭 Roast My Password"));
    root.appendChild(el("p", "arc-view-sub", "Type a <b>fake</b> password and let Talos roast it — never your real one."));
    const wrap = el("div", "arc-panel roast-wrap");
    wrap.innerHTML = `
      <div class="ctf-input">
        <input id="roastIn" type="text" placeholder="e.g. password123" autocomplete="off" spellcheck="false">
        <button id="roastGo">🔥 Roast it</button>
      </div>
      <div class="roast-out" id="roastOut">Your roast will appear here…</div>
      <div class="roast-actions" id="roastActions" hidden>
        <button class="arc-btn" id="roastCard">🖼️ Make a share card</button>
      </div>`;
    root.appendChild(wrap);
    const inp = $("#roastIn", wrap), out = $("#roastOut", wrap), acts = $("#roastActions", wrap);
    let last = null;
    async function run() {
      const pw = inp.value; if (!pw) { inp.focus(); return; }
      out.textContent = "🔥 Heating up the roast…"; acts.hidden = true;
      try {
        const d = await (await fetch("/api/security/roast-password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: pw }) })).json();
        if (d.error) { out.textContent = "😶 " + d.error; return; }
        last = d; out.textContent = d.roast || "(the roast machine is speechless)"; glitch(out); acts.hidden = false;
        if (!A().seen.roast) { A().seen.roast = true; save(); award(10, "Faced the roast"); }
      } catch (e) { out.textContent = "⚠️ Roast service offline — is the server running?"; }
    }
    $("#roastGo", wrap).addEventListener("click", run);
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    $("#roastCard", wrap).addEventListener("click", () => { if (last) downloadRoastCard(last); });
  }

  function downloadRoastCard(d) {
    try {
      const w = 900, h = 470, c = el("canvas"); c.width = w; c.height = h;
      const g = c.getContext("2d");
      const grad = g.createLinearGradient(0, 0, w, h); grad.addColorStop(0, "#0b1120"); grad.addColorStop(1, "#161d2e");
      g.fillStyle = grad; g.fillRect(0, 0, w, h);
      g.strokeStyle = "#2ee6c4"; g.lineWidth = 6; g.strokeRect(14, 14, w - 28, h - 28);
      g.fillStyle = "#2ee6c4"; g.font = "800 30px Inter, sans-serif"; g.fillText("🎭 Talos roasted my password", 44, 70);
      g.fillStyle = "#ff8a3d"; g.font = "700 20px Inter, sans-serif";
      g.fillText((d.strength || "?") + " · " + (d.entropy_bits || d.score || "?") + (d.entropy_bits ? " bits" : "/100"), 44, 108);
      g.fillStyle = "#e8eefb"; g.font = "26px Inter, sans-serif";
      const words = String(d.roast || "").split(/\s+/); let line = "", y = 170;
      for (const word of words) {
        if ((line + word).length > 46) { g.fillText(line.trim(), 44, y); line = ""; y += 38; if (y > h - 70) break; }
        line += word + " ";
      }
      if (line.trim() && y <= h - 40) g.fillText(line.trim(), 44, y);
      g.fillStyle = "#6d8bff"; g.font = "600 18px Inter, sans-serif"; g.fillText("— Talos Security Arcade", 44, h - 40);
      const a = el("a"); a.href = c.toDataURL("image/png"); a.download = "talos-roast.png"; a.click();
      toast("🖼️ Share card downloaded", "xp");
    } catch (e) { toast("Couldn't make the card", "xp"); }
  }

  // ---------------- badges + init ----------------
  const ARCADE_BADGES = [
    { id: "ctf3",    icon: "🚩", name: "Flag Hunter", desc: "Capture 3 CTF flags", t: () => A().flags.filter((x) => x !== "meta").length >= 3 },
    { id: "ctfall",  icon: "🏴", name: "Flag Master", desc: "Capture all 10 flags", t: () => A().flags.length >= 10 },
    { id: "ident",   icon: "🆔", name: "Ghost in the Shell", desc: "Forge a hacker identity", t: () => !!A().identity },
    { id: "skins",   icon: "🎨", name: "Drip", desc: "Unlock 3 terminal skins", t: () => (A().themes || []).length >= 4 },
  ];

  function init() {
    try { if (AC() && AC().badges) AC().badges(ARCADE_BADGES); } catch (e) { /* noop */ }
    plantEggs();
    setupKonami();
    if (currentTheme() === "matrix") startRain();
    // When the Academy syncs server state on sign-in, apply the user's saved skin + refresh.
    window.addEventListener("talos-synced", () => {
      try {
        const st = A();
        if (st.activeTheme) setThemeVisual(st.activeTheme);
        if (window.Mascot) window.Mascot.sync();
        if (document.body.classList.contains("arcade-view")) render();
      } catch (e) { /* noop */ }
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();

  window.Arcade = { render, go, submitFlag, applyTheme, claimFlag };
})();
