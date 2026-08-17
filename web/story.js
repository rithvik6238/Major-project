/* Talos Arcade — Phase 3: story campaign (Talos: Origins), AI nemesis, mascot
   sidekick & cyber-pet. window.Story.open(view) renders into #arcadeRoot; the
   mascot is a global floating companion. AI personas via /api/chat ?mode=story|nemesis. */
(function () {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const el = (t, c, h) => { const e = document.createElement(t); if (c) e.className = c; if (h != null) e.innerHTML = h; return e; };
  const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m])));
  const br = (s) => esc(s).replace(/\n/g, "<br>");
  const AC = () => window.Academy || null;
  const award = (n, w) => { const a = AC(); if (a) a.award(n, w); };
  const toast = (m, k) => { const a = AC(); if (a && a.toast) a.toast(m, k); };
  const confetti = () => { const a = AC(); if (a && a.confetti) a.confetti(); };
  const reduced = () => { try { return matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; } };
  function ARC() { const a = AC(); if (!a) return { story: {}, pet: null }; const s = a.state(); s.arcade = s.arcade || {}; return s.arcade; }
  const save = () => { const a = AC(); if (a) a.save(); };
  function backTo(label, fn) { const b = el("button", "arc-back", "← " + label); b.addEventListener("click", fn); return b; }

  /* ----- minimal SSE client for /api/chat (story/nemesis personas) ----- */
  async function streamChat(message, mode, history, onDelta) {
    const res = await fetch("/api/chat", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, history: history || [], mode }),
    });
    if (!res.ok || !res.body) throw new Error("comms down");
    const reader = res.body.getReader(), dec = new TextDecoder();
    let buf = "", answer = "";
    for (;;) {
      const { done, value } = await reader.read(); if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n\n")) >= 0) {
        const block = buf.slice(0, i); buf = buf.slice(i + 2);
        const line = block.split("\n").find((l) => l.startsWith("data:")); if (!line) continue;
        let ev; try { ev = JSON.parse(line.slice(5).trim()); } catch (e) { continue; }
        if (ev.type === "answer_delta") { answer += ev.data; if (onDelta) onDelta(answer); }
        else if (ev.type === "message_done" && ev.data) { answer = ev.data; if (onDelta) onDelta(answer); }
        else if (ev.type === "error") { answer = "⚠️ " + ev.data; if (onDelta) onDelta(answer); }
      }
    }
    return answer;
  }

  /* ============================ CAMPAIGN =============================== */
  const CH = [
    { id: "recruit", n: "01", title: "Recruitment", ico: "📡", persona: "story", type: "comms", need: 1, xp: 30,
      brief: "// SECURE CHANNEL OPEN //\nStatic resolves into a voice. \"Operative. I'm CIPHER — your handler. Talos pulled your file; you tested… interesting. Before I put you in the field, talk to me. Ask me what this job actually is.\"" },
    { id: "recon", n: "02", title: "First Recon", ico: "🔍", persona: "story", type: "comms", need: 1, xp: 35,
      brief: "\"Rule one, rookie: never touch a target before you know it — that's reconnaissance. Ask me how we footprint a target with OSINT, quietly, without tripping a single alarm.\"" },
    { id: "vault", n: "03", title: "The Vault", ico: "🔓", persona: "story", type: "game", game: "escape", xp: 25,
      brief: "\"The intel's sealed behind five locks. Crack the vault and get out before the trace completes. I'll be on comms.\"" },
    { id: "hold", n: "04", title: "Hold the Line", ico: "🏰", persona: "story", type: "game", game: "td", xp: 25,
      brief: "\"Heads up — a malware swarm just lit our perimeter. Deploy defenses and HOLD the server. Do not let them reach the core.\"" },
    { id: "ghost", n: "05", title: "Ghost in the Wire", ico: "👁️", persona: "nemesis", type: "comms", need: 1, xp: 45,
      brief: "// CHANNEL HIJACKED //\nCipher cuts out. A colder voice slides in. \"So CIPHER found a new pet. How precious. I am NEMESIS — and I've read your traffic since you logged on. Let's see if you can even keep up. Ask me your worst.\"" },
    { id: "boss", n: "06", title: "Final Boss: NEMESIS", ico: "💀", persona: "nemesis", type: "game", game: "cards", xp: 40,
      brief: "\"Enough chatter. We settle this the old way — your exploits against mine. Beat me in a duel, little operative, and maybe you've earned CIPHER's faith. Lose… and you were never a threat.\"" },
  ];
  function STO() { const a = ARC(); a.story = a.story || {}; if (!a.story.done) a.story.done = []; return a.story; }
  const isDone = (id) => STO().done.indexOf(id) >= 0;
  const unlocked = (i) => i === 0 || isDone(CH[i - 1].id);
  function complete(ch) {
    const st = STO(); if (st.done.indexOf(ch.id) < 0) { st.done.push(ch.id); save(); award(ch.xp || 25, "Mission: " + ch.title); confetti(); if (window.Mascot) window.Mascot.react("win", "Mission complete! 🎖️"); }
    if (st.done.length >= CH.length && !st.beaten) { st.beaten = true; save(); award(120, "Beat Talos: Origins!"); toast("🏆 Campaign complete — you bested NEMESIS!", "lvl"); }
  }

  function openCampaign(root) {
    root.innerHTML = ""; root.appendChild(backTo("Arcade", () => window.Arcade.go("hub")));
    root.appendChild(el("h2", "arc-view-head", "📖 Talos: Origins"));
    root.appendChild(el("p", "arc-view-sub", "A six-mission campaign. Your handler CIPHER trains you over encrypted comms; a rogue AI called NEMESIS wants you gone. Each mission teaches a real skill."));
    const done = STO().done.length;
    const prog = el("div", "ctf-bar");
    prog.innerHTML = `<div class="ctf-progress"><i style="width:${(done / CH.length) * 100}%"></i></div><div class="ctf-count">${done}/${CH.length}</div>`;
    root.appendChild(prog);
    const map = el("div", "camp-map"); root.appendChild(map);
    CH.forEach((ch, i) => {
      const open = unlocked(i), fin = isDone(ch.id);
      const row = el("div", "camp-ch" + (fin ? " done" : open ? " open" : " locked") + (ch.persona === "nemesis" ? " nemesis" : ""));
      row.innerHTML = `<div class="camp-ico">${fin ? "✅" : open ? ch.ico : "🔒"}</div>
        <div class="camp-body"><div class="camp-n">MISSION ${ch.n}${ch.persona === "nemesis" ? " · ⚠ NEMESIS" : ""}</div>
        <div class="camp-t">${esc(ch.title)}</div></div>
        <div class="camp-go">${fin ? "Replay" : open ? "▶ Start" : ""}</div>`;
      if (open) { row.tabIndex = 0; const g = () => openMission(root, ch); row.addEventListener("click", g); row.addEventListener("keydown", (e) => { if (e.key === "Enter") g(); }); }
      map.appendChild(row);
    });
  }

  function openMission(root, ch) {
    root.innerHTML = ""; root.appendChild(backTo("Missions", () => openCampaign(root)));
    root.appendChild(el("h2", "arc-view-head", ch.ico + " " + ch.n + " · " + esc(ch.title)));
    if (ch.type === "game") {
      const card = el("div", "arc-panel");
      card.innerHTML = `<div class="comms-msg in"><b>${ch.persona === "nemesis" ? "NEMESIS" : "CIPHER"}</b> ${br(ch.brief)}</div>
        <div class="id-actions"><button class="arc-btn primary" id="launch">▶ Launch mission</button></div>
        <p class="arc-view-sub" style="margin-top:10px">Objective: win <b>${ch.game === "escape" ? "Breach Escape" : ch.game === "td" ? "Packet Defense" : "the duel"}</b>. Winning completes the mission — then return to HQ.</p>`;
      root.appendChild(card);
      $("#launch", card).addEventListener("click", () => {
        if (!window.Games) { toast("Games still loading…", "xp"); return; }
        window.Games.open(ch.game, () => { complete(ch); toast("🎖️ Mission " + ch.n + " complete — return to HQ to continue", "lvl"); });
      });
      return;
    }
    // comms mission
    const wrap = el("div", "comms" + (ch.persona === "nemesis" ? " comms-nemesis" : ""));
    wrap.innerHTML = `<div class="comms-head">${ch.persona === "nemesis" ? "👁️ NEMESIS" : "📡 CIPHER"} · encrypted channel</div>
      <div class="comms-log" id="cLog"></div>
      <div class="ctf-input"><input id="cIn" placeholder="Transmit…" autocomplete="off"><button id="cSend">Send</button></div>
      <div class="comms-foot" id="cFoot"></div>`;
    root.appendChild(wrap);
    const log = $("#cLog", wrap), inp = $("#cIn", wrap), foot = $("#cFoot", wrap);
    const who = ch.persona === "nemesis" ? "NEMESIS" : "CIPHER";
    const hist = [{ role: "assistant", content: ch.brief }];
    let sent = 0, busy = false;
    addMsg("in", ch.brief);
    function addMsg(dir, text) { const m = el("div", "comms-msg " + dir); m.innerHTML = dir === "in" ? `<b>${who}</b> ${br(text)}` : esc(text); log.appendChild(m); log.scrollTop = log.scrollHeight; return m; }
    async function send() {
      if (busy) return; const text = inp.value.trim(); if (!text) return;
      inp.value = ""; addMsg("out", text); busy = true;
      const h = hist.slice();
      const m = addMsg("in", "▌");
      try {
        const ans = await streamChat(text, ch.persona, h, (p) => { m.innerHTML = `<b>${who}</b> ${br(p)}`; log.scrollTop = log.scrollHeight; });
        hist.push({ role: "user", content: text }); hist.push({ role: "assistant", content: ans });
      } catch (e) { m.innerHTML = `<b>${who}</b> ⚠️ …signal lost. Try again.`; }
      busy = false; sent++;
      if (sent >= ch.need && !$("#missDone", foot)) {
        foot.innerHTML = `<button class="arc-btn primary" id="missDone">✓ Complete mission</button>`;
        $("#missDone", foot).addEventListener("click", () => { complete(ch); openCampaign(root); });
      }
    }
    $("#cSend", wrap).addEventListener("click", send);
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") send(); });
    inp.focus();
  }

  /* ============================ CYBER-PET ============================== */
  const PET_NAMES = ["Bitsy", "Nibble", "Pixel", "Sudo", "Patch", "Echo", "Kilo", "Cache"];
  function PET() {
    const a = ARC();
    if (!a.pet) { a.pet = { name: PET_NAMES[(Math.random() * PET_NAMES.length) | 0], born: Date.now(), tick: Date.now(), integ: 80, happy: 80, energy: 80, dead: false }; save(); }
    return tick(a.pet);
  }
  function tick(p) {
    const now = Date.now(), mins = (now - (p.tick || now)) / 60000, dec = Math.floor(mins / 12);
    if (dec > 0) { p.integ = Math.max(0, p.integ - dec); p.happy = Math.max(0, p.happy - dec); p.energy = Math.max(0, p.energy - dec); p.tick = now; if (p.integ <= 0) p.dead = true; save(); }
    return p;
  }
  function mood(p) { if (p.dead) return "👾"; const a = (p.integ + p.happy + p.energy) / 3; return a > 70 ? "🤖" : a > 40 ? "🤔" : "🥺"; }
  function openPet(root) {
    root.innerHTML = ""; root.appendChild(backTo("Arcade", () => window.Arcade.go("hub")));
    root.appendChild(el("h2", "arc-view-head", "🐾 Guardian Pet"));
    root.appendChild(el("p", "arc-view-sub", "Your cyber-guardian decays over time — feed, play and patch it to keep it alive. Neglect it and it gets pwned."));
    const view = el("div"); root.appendChild(view);
    function bar(label, v, col) { return `<div class="pet-stat"><span>${label}</span><div class="pet-bar"><i style="width:${v}%;background:${col}"></i></div><b>${v}</b></div>`; }
    function care(field, amt, why) {
      const p = PET();
      if (p.dead && field !== "integ") { toast("Patch it back to life first 🛡️", "xp"); return; }
      if (p[field] >= 100) { toast("Already maxed!", "xp"); return; }
      p[field] = Math.min(100, p[field] + amt);
      if (field === "integ" && p.integ > 0) p.dead = false;
      p.tick = Date.now(); save(); award(3, why); if (window.Mascot) window.Mascot.sync();
      draw();
    }
    function draw() {
      const p = PET();
      view.innerHTML = `<div class="pet-card">
        <div class="pet-creature${p.dead ? " dead" : ""}">${mood(p)}</div>
        <div class="pet-name">${esc(p.name)} ${p.dead ? "· 💀 PWNED" : ""}</div>
        <div class="pet-stats">
          ${bar("🛡️ Integrity", p.integ, "#2ee6c4")}
          ${bar("😊 Happiness", p.happy, "#6d8bff")}
          ${bar("⚡ Energy", p.energy, "#ffce3d")}
        </div>
        <div class="id-actions" style="justify-content:center;flex-wrap:wrap">
          <button class="arc-btn" id="pFeed">🍪 Feed</button>
          <button class="arc-btn" id="pPlay">🎮 Play</button>
          <button class="arc-btn primary" id="pPatch">🛡️ Patch</button>
        </div>
        <p class="arc-view-sub" style="text-align:center;margin-top:12px">Born ${new Date(p.born).toLocaleDateString()} · it loses a little every few hours, so check in often.</p>`;
      $("#pFeed", view).addEventListener("click", () => care("energy", 18, "Fed your pet"));
      $("#pPlay", view).addEventListener("click", () => care("happy", 18, "Played with your pet"));
      $("#pPatch", view).addEventListener("click", () => care("integ", 22, "Patched your pet"));
    }
    draw();
  }

  /* ============================ MASCOT ================================= */
  const QUIPS = ["Rotated your passwords lately? 👀", "I blocked 3 phishing emails before breakfast.", "Pro tip: turn on 2FA everywhere.", "Your streak's looking healthy — keep it!", "Patch Tuesday is my favorite holiday.", "Stay a little paranoid, friend. 🛡️", "Found any flags today? 🚩", "Least privilege: give nothing it doesn't need."];
  function initMascot() {
    if (document.getElementById("mascot")) return;
    const m = el("div", "mascot"); m.id = "mascot";
    m.innerHTML = `<div class="mascot-bub" id="mBub" hidden></div><button class="mascot-bot" id="mBot" title="Talos guardian — click me">🤖</button>`;
    document.body.appendChild(m);
    const bot = $("#mBot", m), bub = $("#mBub", m); let hideT = null;
    function say(text, kind) {
      bub.textContent = text; bub.hidden = false;
      if (!reduced()) { bot.classList.remove("m-bounce", "m-shake"); void bot.offsetWidth; if (kind === "win") bot.classList.add("m-bounce"); else if (kind === "lose") bot.classList.add("m-shake"); }
      clearTimeout(hideT); hideT = setTimeout(() => { bub.hidden = true; }, 4400);
    }
    bot.addEventListener("click", () => say(QUIPS[(Math.random() * QUIPS.length) | 0], "say"));
    window.Mascot = {
      react: (kind, msg) => say(msg || (kind === "win" ? "Nice work! 🎉" : kind === "lose" ? "Shake it off." : "👋"), kind),
      say: (msg) => say(msg, "say"),
      sync: () => { try { const p = ARC().pet; if (p) bot.textContent = p.dead ? "👾" : "🤖"; } catch (e) { /* noop */ } },
    };
    window.Mascot.sync();
    setInterval(() => { if (!reduced() && bub.hidden && Math.random() < 0.16) say(QUIPS[(Math.random() * QUIPS.length) | 0], "say"); }, 48000);
  }

  function open(view) {
    const root = $("#arcadeRoot"); if (!root) return;
    if (view === "pet") openPet(root); else openCampaign(root);
    const sc = $(".arcade-scroll"); if (sc) sc.scrollTop = 0;
  }
  window.Story = { open };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initMascot); else initMascot();
})();
