/* Talos Arcade — Phase 2 games: Packet Defense (tower-defense, canvas),
   Deck of Doom (CVE card battler), Breach Escape (timed puzzle room).
   window.Games.open(id) renders into #arcadeRoot. Uses window.Academy for XP +
   persistence (S.arcade.scores / S.arcade.cards) and window.Arcade.go to return. */
(function () {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const el = (t, c, h) => { const e = document.createElement(t); if (c) e.className = c; if (h != null) e.innerHTML = h; return e; };
  const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m])));
  const AC = () => window.Academy || null;
  const award = (n, w) => { const a = AC(); if (a) a.award(n, w); };
  const toast = (m, k) => { const a = AC(); if (a && a.toast) a.toast(m, k); };
  const confetti = () => { const a = AC(); if (a && a.confetti) a.confetti(); };
  const reduced = () => { try { return matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; } };
  function ARC() { const a = AC(); if (!a) return { scores: {}, cards: {} }; const s = a.state(); s.arcade = s.arcade || {}; s.arcade.scores = s.arcade.scores || {}; s.arcade.cards = s.arcade.cards || {}; return s.arcade; }
  const save = () => { const a = AC(); if (a) a.save(); };
  function backBar() { const b = el("button", "arc-back", "← Arcade"); b.addEventListener("click", () => { if (window.Arcade) window.Arcade.go("hub"); }); return b; }

  /* ========================= PACKET DEFENSE (TD) ========================= */
  function openTD(root, onWin) {
    root.innerHTML = "";
    root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🏰 Packet Defense"));
    root.appendChild(el("p", "arc-view-sub", "Malware is marching to your server. Buy defenses and place them beside the path. Survive all 10 waves. Hover a tower to see what it does."));

    const CELL = 40, COLS = 16, ROWS = 11, W = COLS * CELL, H = ROWS * CELL, TOTAL = 10;
    const PATH = [[0, 1], [14, 1], [14, 3], [1, 3], [1, 5], [14, 5], [14, 7], [1, 7], [1, 9], [15, 9]];
    const center = (c, r) => ({ x: c * CELL + CELL / 2, y: r * CELL + CELL / 2 });
    const onPath = {};
    for (let i = 0; i < PATH.length - 1; i++) {
      let [c0, r0] = PATH[i]; const [c1, r1] = PATH[i + 1];
      const dc = Math.sign(c1 - c0), dr = Math.sign(r1 - r0);
      let c = c0, r = r0; onPath[c + "," + r] = 1;
      while (c !== c1 || r !== r1) { c += dc; r += dr; onPath[c + "," + r] = 1; }
    }
    const wp = PATH.map(([c, r]) => center(c, r));
    const TT = {
      firewall: { ico: "🧱", cost: 40, range: 78, dmg: 8, rate: 0.55, color: "#2ee6c4", name: "Firewall", desc: "Firewall — blocks malicious traffic at the perimeter. Cheap, short range, solid hits." },
      ids: { ico: "📡", cost: 75, range: 132, dmg: 6, rate: 0.32, color: "#6d8bff", name: "IDS", desc: "Intrusion Detection — watches a wide area and fires fast. Best coverage." },
      honeypot: { ico: "🍯", cost: 60, range: 92, dmg: 3, rate: 0.5, slow: 0.5, color: "#ffce3d", name: "Honeypot", desc: "Honeypot — lures attackers and slows everything in its radius. Force-multiplier." },
    };
    const ET = {
      malware: { ico: "🦠", hp: 18, speed: 46, reward: 8, leak: 1 },
      ddos: { ico: "🌊", hp: 9, speed: 92, reward: 5, leak: 1 },
      worm: { ico: "🪱", hp: 48, speed: 30, reward: 16, leak: 2 },
    };

    const hud = el("div", "td-hud");
    hud.innerHTML = `<div class="td-stat">❤️ <b id="tdLives">20</b></div>
      <div class="td-stat">💰 <b id="tdCred">130</b></div>
      <div class="td-stat">🌊 Wave <b id="tdWave">0</b>/${TOTAL}</div>
      <div class="td-stat">🏆 <b id="tdScore">0</b></div>
      <button class="arc-btn primary" id="tdStart">▶ Start wave</button>
      <button class="arc-btn" id="tdSpeed">⏩ 1×</button>`;
    root.appendChild(hud);

    const pick = el("div", "td-pick");
    Object.keys(TT).forEach((k, i) => {
      const t = TT[k]; const b = el("button", "td-tower" + (i === 0 ? " sel" : "")); b.dataset.t = k;
      b.innerHTML = `<span class="ti">${t.ico}</span><span class="tn">${t.name}</span><span class="tc">💰${t.cost}</span>`;
      pick.appendChild(b);
    });
    root.appendChild(pick);
    const tip = el("div", "td-tip", TT.firewall.desc); root.appendChild(tip);

    const wrap = el("div", "td-canvas-wrap");
    const cv = el("canvas", "td-canvas"); cv.width = W; cv.height = H; wrap.appendChild(cv); root.appendChild(wrap);
    const ctx = cv.getContext("2d");

    let sel = "firewall";
    pick.querySelectorAll(".td-tower").forEach((b) => b.addEventListener("click", () => {
      pick.querySelectorAll(".td-tower").forEach((x) => x.classList.remove("sel")); b.classList.add("sel");
      sel = b.dataset.t; tip.textContent = TT[sel].desc;
    }));

    const S = { lives: 20, cred: 130, wave: 0, score: 0, towers: [], enemies: [], beams: [], q: [], st: 0, inWave: false, over: false, won: false, speed: 1 };
    const setHUD = () => { $("#tdLives").textContent = S.lives; $("#tdCred").textContent = S.cred; $("#tdWave").textContent = S.wave; $("#tdScore").textContent = S.score; };

    cv.addEventListener("click", (e) => {
      if (S.over || S.won) return;
      const b = cv.getBoundingClientRect();
      const c = Math.floor((e.clientX - b.left) * (W / b.width) / CELL);
      const r = Math.floor((e.clientY - b.top) * (H / b.height) / CELL);
      if (c < 0 || r < 0 || c >= COLS || r >= ROWS) return;
      if (onPath[c + "," + r]) { toast("Can't build on the packet path", "xp"); return; }
      if (S.towers.some((t) => t.c === c && t.r === r)) return;
      const t = TT[sel]; if (S.cred < t.cost) { toast("Not enough credits for " + t.name, "xp"); return; }
      S.cred -= t.cost; const ce = center(c, r); S.towers.push({ type: sel, c, r, x: ce.x, y: ce.y, cd: 0 }); setHUD();
    });

    function startWave() {
      if (S.inWave || S.over || S.won) return;
      S.wave++; const n = 5 + S.wave * 3, q = [];
      for (let i = 0; i < n; i++) {
        let type = "malware";
        if (S.wave >= 3 && i % 4 === 0) type = "ddos";
        if (S.wave >= 5 && i % 5 === 0) type = "worm";
        if (S.wave >= 7 && i % 3 === 0) type = "ddos";
        q.push(type);
      }
      S.q = q; S.st = 0; S.inWave = true;
      $("#tdStart").disabled = true; $("#tdStart").textContent = "…wave " + S.wave; setHUD();
    }
    $("#tdStart").addEventListener("click", startWave);
    $("#tdSpeed").addEventListener("click", () => { S.speed = S.speed === 1 ? 2 : 1; $("#tdSpeed").textContent = "⏩ " + S.speed + "×"; });

    function spawn(type) {
      const t = ET[type], hp = Math.round(t.hp * (1 + S.wave * 0.18));
      S.enemies.push({ type, x: wp[0].x, y: wp[0].y, wp: 1, hp, maxhp: hp, speed: t.speed, slow: 1, ico: t.ico, reward: t.reward, leak: t.leak });
    }

    function update(dt) {
      if (S.over || S.won) return;
      if (S.inWave && S.q.length) { S.st -= dt; if (S.st <= 0) { spawn(S.q.shift()); S.st = 0.62; } }
      for (const e of S.enemies) e.slow = 1;
      for (const t of S.towers) if (t.type === "honeypot") {
        for (const e of S.enemies) if (Math.hypot(e.x - t.x, e.y - t.y) <= TT.honeypot.range) e.slow = Math.min(e.slow, TT.honeypot.slow);
      }
      for (const e of S.enemies) {
        const tgt = wp[e.wp]; if (!tgt) { e.dead = e.leaked = true; continue; }
        const dx = tgt.x - e.x, dy = tgt.y - e.y, d = Math.hypot(dx, dy), step = e.speed * e.slow * dt;
        if (d <= step) { e.x = tgt.x; e.y = tgt.y; e.wp++; if (e.wp >= wp.length) { e.dead = e.leaked = true; } }
        else { e.x += dx / d * step; e.y += dy / d * step; }
      }
      for (const e of S.enemies) if (e.leaked) S.lives -= e.leak;
      S.beams = S.beams.filter((b) => (b.t -= dt) > 0);
      for (const t of S.towers) {
        t.cd -= dt; const tt = TT[t.type];
        if (t.cd <= 0) {
          let best = null, bd = 1e9;
          for (const e of S.enemies) { if (e.dead) continue; const d = Math.hypot(e.x - t.x, e.y - t.y); if (d <= tt.range && d < bd) { bd = d; best = e; } }
          if (best) { best.hp -= tt.dmg; t.cd = tt.rate; S.beams.push({ x1: t.x, y1: t.y, x2: best.x, y2: best.y, t: 0.09, color: tt.color }); if (best.hp <= 0) best.dead = best.killed = true; }
        }
      }
      for (const e of S.enemies) if (e.killed) { S.cred += e.reward; S.score++; }
      S.enemies = S.enemies.filter((e) => !e.dead);
      if (S.lives <= 0) { S.lives = 0; S.over = true; return end(false); }
      if (S.inWave && !S.q.length && !S.enemies.length) {
        S.inWave = false; const bonus = 20 + S.wave * 6; S.cred += bonus; award(8, "Cleared wave " + S.wave);
        if (S.wave >= TOTAL) { S.won = true; return end(true); }
        $("#tdStart").disabled = false; $("#tdStart").textContent = "▶ Start wave " + (S.wave + 1);
        toast("Wave " + S.wave + " cleared! +" + bonus + " 💰", "xp");
      }
      setHUD();
    }

    function end(won) {
      setHUD();
      const best = ARC().scores.td || 0; if (S.score > best) { ARC().scores.td = S.score; }
      save();
      if (won) { confetti(); award(60, "Beat Packet Defense!"); toast("🏰 Server defended! +60 XP", "lvl"); if (window.Mascot) window.Mascot.react("win", "Server secured! 🛡️"); if (typeof onWin === "function") { try { onWin(); } catch (e) { /* noop */ } } }
      else { toast("💀 Server breached at wave " + S.wave, "badge"); if (window.Mascot) window.Mascot.react("lose", "They broke through — patch and retry."); }
      const ov = el("div", "td-over");
      ov.innerHTML = `<div class="td-over-card arc-pop"><div class="big">${won ? "🏆" : "💀"}</div>
        <h3>${won ? "Server Defended!" : "Server Breached"}</h3>
        <p>${won ? TOTAL : Math.max(0, S.wave - 1)} waves survived · ${S.score} threats neutralized</p>
        <p class="best">Best run: ${ARC().scores.td || S.score} kills</p>
        <div class="id-actions" style="justify-content:center">
          <button class="arc-btn primary" id="tdAgain">↻ Play again</button>
          <button class="arc-btn" id="tdBack">← Arcade</button></div></div>`;
      wrap.appendChild(ov);
      $("#tdAgain").addEventListener("click", () => openTD(root, onWin));
      $("#tdBack").addEventListener("click", () => window.Arcade.go("hub"));
    }

    function disc(x, y, r, fill, ring) {
      ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fillStyle = fill; ctx.fill();
      if (ring) { ctx.lineWidth = 3; ctx.strokeStyle = ring; ctx.stroke(); }
    }
    function draw() {
      ctx.clearRect(0, 0, W, H);
      // faint checker grid
      ctx.fillStyle = "rgba(255,255,255,0.03)";
      for (let c = 0; c < COLS; c++) for (let r = 0; r < ROWS; r++) if ((c + r) % 2 === 0) ctx.fillRect(c * CELL, r * CELL, CELL, CELL);
      // bold path with a darker inner channel
      ctx.lineJoin = ctx.lineCap = "round";
      ctx.strokeStyle = "rgba(109,139,255,0.85)"; ctx.lineWidth = 24;
      ctx.beginPath(); wp.forEach((w, i) => (i ? ctx.lineTo(w.x, w.y) : ctx.moveTo(w.x, w.y))); ctx.stroke();
      ctx.strokeStyle = "rgba(18,26,46,0.95)"; ctx.lineWidth = 13; ctx.stroke();
      ctx.textAlign = "center"; ctx.textBaseline = "middle";
      // endpoints: internet entry + your server
      disc(wp[0].x, wp[0].y, 17, "#6d8bff", "#06231d"); ctx.fillStyle = "#fff"; ctx.font = "19px serif"; ctx.fillText("🌐", wp[0].x, wp[0].y);
      const en = wp[wp.length - 1]; disc(en.x, en.y, 18, "#2ee6c4", "#06231d"); ctx.fillStyle = "#06231d"; ctx.font = "20px serif"; ctx.fillText("🖥️", en.x, en.y);
      // towers: range ring + solid disc + icon (opaque, always visible)
      for (const t of S.towers) {
        const tt = TT[t.type];
        ctx.beginPath(); ctx.arc(t.x, t.y, tt.range, 0, 7); ctx.strokeStyle = tt.color + "33"; ctx.lineWidth = 1.5; ctx.stroke();
        disc(t.x, t.y, 16, tt.color, "#06231d");
        ctx.fillStyle = "#06231d"; ctx.font = "19px serif"; ctx.fillText(tt.ico, t.x, t.y);
      }
      // beams
      for (const b of S.beams) { ctx.strokeStyle = b.color; ctx.lineWidth = 2.5; ctx.beginPath(); ctx.moveTo(b.x1, b.y1); ctx.lineTo(b.x2, b.y2); ctx.stroke(); }
      // enemies: solid disc + icon + hp bar
      for (const e of S.enemies) {
        const col = e.type === "ddos" ? "#6d8bff" : e.type === "worm" ? "#ffce3d" : "#ff5d7a";
        disc(e.x, e.y, 13, col, "rgba(0,0,0,0.55)");
        ctx.fillStyle = "#0b1120"; ctx.font = "15px serif"; ctx.fillText(e.ico, e.x, e.y);
        const bw = 26, f = Math.max(0, e.hp / e.maxhp);
        ctx.fillStyle = "rgba(0,0,0,0.55)"; ctx.fillRect(e.x - bw / 2, e.y - 22, bw, 4);
        ctx.fillStyle = f > 0.5 ? "#2ee6c4" : f > 0.25 ? "#ffce3d" : "#ff5d7a"; ctx.fillRect(e.x - bw / 2, e.y - 22, bw * f, 4);
      }
    }

    let last = 0, raf = null;
    function loop(ts) {
      if (!document.body.contains(cv) || cv.offsetParent === null) { if (raf) cancelAnimationFrame(raf); return; }
      const dt = Math.min(0.05, (ts - last) / 1000 || 0); last = ts;
      for (let i = 0; i < S.speed; i++) update(dt);
      draw();
      if (!S.over && !S.won) raf = requestAnimationFrame(loop);
    }
    setHUD(); raf = requestAnimationFrame(loop);
  }

  /* ========================== DECK OF DOOM ============================== */
  const POOL = {
    sqli: { nm: "SQL Injection", tier: "Common", type: "atk", val: 4, fl: "' OR 1=1 --" },
    xss: { nm: "Stored XSS", tier: "Common", type: "atk", val: 3, fl: "<script>steal()</script>" },
    shellshock: { nm: "Shellshock", tier: "Rare", type: "atk", val: 5, fl: "CVE-2014-6271 · bash RCE" },
    heartbleed: { nm: "Heartbleed", tier: "Epic", type: "atk", val: 6, fl: "CVE-2014-0160 · memory leak" },
    eternalblue: { nm: "EternalBlue", tier: "Epic", type: "atk", val: 7, fl: "MS17-010 · SMB RCE" },
    log4shell: { nm: "Log4Shell", tier: "Legendary", type: "atk", val: 9, fl: "CVE-2021-44228 · JNDI RCE" },
    zeroday: { nm: "Zero-Day", tier: "Legendary", type: "atk", val: 10, fl: "nobody saw it coming" },
    phish: { nm: "Spear Phish", tier: "Rare", type: "atk", val: 5, fl: "the human is the exploit" },
    patch: { nm: "Emergency Patch", tier: "Common", type: "heal", val: 5, fl: "close the hole" },
    backup: { nm: "Cold Backup", tier: "Rare", type: "heal", val: 7, fl: "restore from snapshot" },
    firewall: { nm: "Firewall", tier: "Common", type: "block", val: 6, fl: "absorb the next hit" },
    waf: { nm: "WAF", tier: "Rare", type: "block", val: 8, fl: "web-app firewall" },
  };
  const TIER_C = { Common: "#9aa7c2", Rare: "#6d8bff", Epic: "#b083ff", Legendary: "#ffce3d" };
  const AI_DECK = ["log4shell", "eternalblue", "sqli", "xss", "patch", "waf", "shellshock", "phish", "heartbleed"];
  const shuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = (Math.random() * (i + 1)) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };

  function openCards(root, onWin) {
    root.innerHTML = ""; root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🃏 Deck of Doom"));
    root.appendChild(el("p", "arc-view-sub", "Duel the rogue AI: play exploits to attack, defenses to survive. Drop its integrity to 0. Win to collect a new card."));
    const arc = ARC();
    if (!arc.cards.owned || !arc.cards.owned.length) { arc.cards.owned = ["sqli", "xss", "phish", "patch", "firewall", "heartbleed"]; arc.cards.wins = arc.cards.wins || 0; save(); }

    const G = { php: 30, ahp: 30, psh: 0, ash: 0, pdraw: [], adraw: [], hand: [], done: false, log: [] };
    const card = (id) => POOL[id];
    function refillP() { G.pdraw = shuffle(arc.cards.owned.slice()); }
    function refillA() { G.adraw = shuffle(AI_DECK.slice()); }
    function drawP() { if (!G.pdraw.length) refillP(); return G.pdraw.pop(); }
    function drawA() { if (!G.adraw.length) refillA(); return G.adraw.pop(); }
    while (G.hand.length < 4) G.hand.push(drawP());

    const panel = el("div", "cards-arena"); root.appendChild(panel);
    function log(m) { G.log.unshift(m); G.log = G.log.slice(0, 4); }

    function resolve(side, id) {
      const c = card(id); if (!c) return;
      const who = side === "p" ? "You" : "AI";
      if (c.type === "atk") {
        let dmg = c.val, shield = side === "p" ? "ash" : "psh", hpk = side === "p" ? "ahp" : "php";
        const absorbed = Math.min(G[shield], dmg); G[shield] -= absorbed; dmg -= absorbed;
        G[hpk] = Math.max(0, G[hpk] - dmg);
        log(`${who} played ${c.nm} → ${dmg} dmg${absorbed ? " (" + absorbed + " blocked)" : ""}`);
      } else if (c.type === "heal") {
        const hpk = side === "p" ? "php" : "ahp"; G[hpk] = Math.min(30, G[hpk] + c.val);
        log(`${who} played ${c.nm} → +${c.val} integrity`);
      } else { const sh = side === "p" ? "psh" : "ash"; G[sh] += c.val; log(`${who} played ${c.nm} → +${c.val} shield`); }
    }

    function aiChoose() {
      const id = drawA(), c = card(id);
      // greedy tweak: if AI hurt and this is an attack but it has been hit hard, sometimes swap to heal handled by draw randomness
      return id;
    }

    function turnAI() {
      if (G.done) return;
      const id = aiChoose(); resolve("a", id);
      if (G.php <= 0) return finish(false);
      while (G.hand.length < 4) G.hand.push(drawP());
      render();
    }

    function play(idx) {
      if (G.done) return;
      const id = G.hand.splice(idx, 1)[0]; if (!id) return;
      resolve("p", id);
      if (G.ahp <= 0) return finish(true);
      render(true);
      setTimeout(turnAI, 700);
    }

    function finish(win) {
      G.done = true;
      if (win) {
        arc.cards.wins = (arc.cards.wins || 0) + 1;
        const locked = Object.keys(POOL).filter((id) => arc.cards.owned.indexOf(id) < 0);
        let unlocked = null;
        if (locked.length) { unlocked = locked[(Math.random() * locked.length) | 0]; arc.cards.owned.push(unlocked); }
        save(); confetti(); award(35, "Won a duel");
        toast(unlocked ? "🃏 New card: " + POOL[unlocked].nm : "🃏 Duel won!", "badge");
        if (window.Mascot) window.Mascot.react("win", "We won the duel! 🃏");
        if (typeof onWin === "function") { try { onWin(); } catch (e) { /* noop */ } }
      } else { save(); toast("💀 The AI breached you", "badge"); if (window.Mascot) window.Mascot.react("lose", "Outplayed… rematch?"); }
      render();
    }

    function cardHTML(id, idx, playable) {
      const c = card(id);
      const tcol = TIER_C[c.tier];
      const badge = c.type === "atk" ? "⚔️ " + c.val : c.type === "heal" ? "➕ " + c.val : "🛡️ " + c.val;
      return `<button class="doom-card t-${c.tier.toLowerCase()}" ${playable ? "" : "disabled"} data-i="${idx}" title="${esc(c.fl)}">
        <span class="dc-tier" style="color:${tcol}">${c.tier}</span>
        <span class="dc-nm">${esc(c.nm)}</span>
        <span class="dc-fl">${esc(c.fl)}</span>
        <span class="dc-val">${badge}</span></button>`;
    }
    function bar(hp, sh, who, ico) {
      return `<div class="duel-side"><div class="duel-who">${ico} ${who}</div>
        <div class="duel-hpbar"><i style="width:${(hp / 30) * 100}%"></i><span>${hp}/30</span></div>
        ${sh ? `<div class="duel-shield">🛡️ ${sh}</div>` : ""}</div>`;
    }
    function render(aiThinking) {
      panel.innerHTML = `
        <div class="duel-board">
          ${bar(G.ahp, G.ash, "Rogue AI", "🤖")}
          <div class="duel-vs">${G.done ? "" : aiThinking ? "🤖 thinking…" : "VS"}</div>
          ${bar(G.php, G.psh, "You", "🧑‍💻")}
        </div>
        <div class="duel-log">${G.log.map((l) => `<div>${esc(l)}</div>`).join("") || "<div>Play a card to begin.</div>"}</div>
        <div class="doom-hand">${G.hand.map((id, i) => cardHTML(id, i, !G.done && !aiThinking)).join("")}</div>
        ${G.done ? `<div class="id-actions" style="justify-content:center;margin-top:14px">
          <button class="arc-btn primary" id="doomAgain">↻ New duel</button>
          <button class="arc-btn" id="doomBack">← Arcade</button></div>` : ""}
        <div class="doom-meta">🏆 Wins: ${arc.cards.wins || 0} · 🃏 Collection: ${arc.cards.owned.length}/${Object.keys(POOL).length}</div>`;
      panel.querySelectorAll(".doom-card").forEach((b) => b.addEventListener("click", () => play(+b.dataset.i)));
      const a = $("#doomAgain", panel); if (a) a.addEventListener("click", () => openCards(root, onWin));
      const bk = $("#doomBack", panel); if (bk) bk.addEventListener("click", () => window.Arcade.go("hub"));
    }
    render();
  }

  /* ========================== BREACH ESCAPE ============================= */
  const LOCKS = [
    { q: "Lock 1 — Base64. Decode to unlock:  <code>VGFsb3M=</code>", a: "talos", hint: "Base64 → text. Try atob('VGFsb3M=') in your head — it's a 5-letter word you know." },
    { q: "Lock 2 — Caesar cipher, shift 3 back. Decode:  <code>FUBSWR</code>", a: "crypto", hint: "Shift each letter back by 3: F→C, U→R, B→Y… it spells a branch of security." },
    { q: "Lock 3 — Ports. Which port number does <b>HTTPS</b> listen on?", a: "443", hint: "HTTP is 80; the TLS-secured version is a memorable 3-digit number." },
    { q: "Lock 4 — Phishing. Which domain is the IMPOSTER?  (a) paypal.com  (b) paypa1.com  (c) github.com", a: "b", hint: "Look very closely at each character — a letter has been swapped for a number." },
    { q: "Lock 5 — Hashing. Which algorithm outputs a <b>32-hex-character</b> digest?  (md5 / sha256 / bcrypt)", a: "md5", hint: "128 bits = 32 hex chars. It's old, fast and considered broken for security." },
  ];
  const norm = (s) => String(s || "").toLowerCase().replace(/\s+/g, "").replace(/[()]/g, "").trim();

  function openEscape(root, onWin) {
    root.innerHTML = ""; root.appendChild(backBar());
    root.appendChild(el("h2", "arc-view-head", "🔓 Breach Escape"));
    root.appendChild(el("p", "arc-view-sub", "Five digital locks stand between you and the exit. Crack each security puzzle before the clock runs away from you."));

    const box = el("div", "esc-box"); root.appendChild(box);
    let i = 0, tries = 0, elapsed = 0, done = false;
    const timer = el("div", "esc-timer", "00:00");
    const fmt = (s) => String((s / 60) | 0).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
    const iv = setInterval(() => {
      if (!document.body.contains(box)) { clearInterval(iv); return; }
      if (done) return; elapsed++; timer.textContent = fmt(elapsed);
    }, 1000);

    function render() {
      if (i >= LOCKS.length) return win();
      const L = LOCKS[i];
      box.innerHTML = "";
      box.appendChild(timer);
      const prog = el("div", "esc-prog");
      prog.innerHTML = LOCKS.map((_, k) => `<i class="${k < i ? "done" : k === i ? "cur" : ""}">${k < i ? "🔓" : "🔒"}</i>`).join("");
      box.appendChild(prog);
      const card = el("div", "esc-lock arc-pop");
      card.innerHTML = `<div class="esc-q">${L.q}</div>
        <div class="ctf-input"><input id="escIn" autocomplete="off" spellcheck="false" placeholder="Crack it…"><button id="escGo">Unlock</button></div>
        <div class="esc-msg" id="escMsg"></div>`;
      box.appendChild(card);
      const inp = $("#escIn", card), msg = $("#escMsg", card);
      const go = () => {
        if (norm(inp.value) === norm(L.a)) {
          i++; tries = 0; award(10, "Cracked a lock"); if (!reduced()) confetti();
          render();
        } else {
          tries++; msg.className = "esc-msg bad";
          msg.textContent = tries >= 2 ? "❌ Nope. Hint: " + L.hint : "❌ Wrong — try again.";
          card.classList.remove("arc-glitch"); void card.offsetWidth; if (!reduced()) card.classList.add("arc-glitch");
        }
      };
      $("#escGo", card).addEventListener("click", go);
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      inp.focus();
    }
    function win() {
      done = true; clearInterval(iv);
      const arc = ARC(); const best = arc.scores.escape;
      const rec = (!best || elapsed < best); if (rec) { arc.scores.escape = elapsed; }
      save(); confetti(); award(50, "Escaped the breach room!");
      if (AC() && AC().badges) AC().badges({ id: "escape", icon: "🔓", name: "Breakout", desc: "Escape the Breach room", t: () => true });
      toast("🔓 You escaped in " + fmt(elapsed) + "!", "lvl");
      if (window.Mascot) window.Mascot.react("win", "We're out! 🔓");
      if (typeof onWin === "function") { try { onWin(); } catch (e) { /* noop */ } }
      box.innerHTML = `<div class="esc-win arc-pop"><div class="big">🎉🔓</div>
        <h3>You're out!</h3>
        <p>All 5 locks cracked in <b>${fmt(elapsed)}</b>${rec ? " · 🏅 new best!" : (best ? " · best " + fmt(best) : "")}</p>
        <div class="id-actions" style="justify-content:center">
          <button class="arc-btn primary" id="escAgain">↻ Play again</button>
          <button class="arc-btn" id="escBack">← Arcade</button></div></div>`;
      $("#escAgain", box).addEventListener("click", () => openEscape(root, onWin));
      $("#escBack", box).addEventListener("click", () => window.Arcade.go("hub"));
    }
    render();
  }

  function open(id, onWin) {
    const root = $("#arcadeRoot"); if (!root) return;
    if (id === "td") openTD(root, onWin);
    else if (id === "cards") openCards(root, onWin);
    else if (id === "escape") openEscape(root, onWin);
    else return;
    const sc = $(".arcade-scroll"); if (sc) sc.scrollTop = 0;
  }
  window.Games = { open };
})();
