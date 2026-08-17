/* ===========================================================
   Talos — client logic (SSE chat, tool cards, report cards)
   =========================================================== */
(() => {
  "use strict";

  const $ = (s, r = document) => r.querySelector(s);
  const el = (tag, cls, html) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (html != null) n.innerHTML = html;
    return n;
  };
  const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])));

  marked.setOptions({ gfm: true, breaks: true });
  // any link the assistant emits opens safely in a new tab
  DOMPurify.addHook("afterSanitizeAttributes", (node) => {
    if (node.tagName === "A") {
      node.setAttribute("target", "_blank");
      node.setAttribute("rel", "noopener noreferrer");
    }
  });

  // ---------------- AI-embeddable widgets (model writes ```kchart / ```kmascot etc.) ----------------
  const KPAL = ["#2ee6c4", "#6d8bff", "#ff8a3d", "#ffce3d", "#ff4d6a", "#b794ff", "#4db5ff"];

  const MASCOTS = {
    shield: '<svg viewBox="0 0 100 110" class="mascot-svg"><path class="m-body" d="M50 6 L86 20 L86 54 Q86 84 50 104 Q14 84 14 54 L14 20 Z"/><circle class="eye" cx="40" cy="50" r="5"/><circle class="eye" cx="60" cy="50" r="5"/><path class="mouth" d="M40 66 Q50 75 60 66"/></svg>',
    owl: '<svg viewBox="0 0 100 100" class="mascot-svg"><path class="m-body" d="M26 24 L44 40 L22 40 Z"/><path class="m-body" d="M74 24 L56 40 L78 40 Z"/><ellipse class="m-body" cx="50" cy="62" rx="33" ry="34"/><circle class="m-face" cx="39" cy="52" r="13"/><circle class="m-face" cx="61" cy="52" r="13"/><circle class="eye" cx="39" cy="52" r="6"/><circle class="eye" cx="61" cy="52" r="6"/><path class="beak" d="M50 58 L45 66 L55 66 Z"/></svg>',
    robot: '<svg viewBox="0 0 100 100" class="mascot-svg"><line class="ant" x1="50" y1="26" x2="50" y2="14"/><circle class="antdot" cx="50" cy="11" r="4"/><rect class="m-body" x="22" y="26" width="56" height="56" rx="14"/><circle class="eye" cx="39" cy="50" r="6"/><circle class="eye" cx="61" cy="50" r="6"/><rect class="mbar" x="39" y="64" width="22" height="5" rx="2.5"/></svg>',
    lock: '<svg viewBox="0 0 100 104" class="mascot-svg"><path class="shackle" d="M33 50 L33 38 A17 17 0 0 1 67 38 L67 50"/><rect class="m-body" x="23" y="50" width="54" height="44" rx="12"/><circle class="eye" cx="41" cy="68" r="5"/><circle class="eye" cx="59" cy="68" r="5"/><path class="mouth" d="M42 80 Q50 86 58 80"/></svg>',
  };

  function kChart(d) {
    const wrap = el("div", "kw kw-chart");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const rows = d.data || [];
    const max = Math.max(1, ...rows.map((x) => Number(x.value) || 0));
    const bars = el("div", "kchart-bars");
    rows.forEach((x, i) => {
      const color = x.color || KPAL[i % KPAL.length];
      const row = el("div", "kchart-row");
      row.innerHTML = `<span class="kchart-label">${esc(x.label)}</span>
        <div class="kchart-track"><div class="kchart-fill" style="background:${esc(color)}"></div></div>
        <span class="kchart-val">${esc(x.value)}</span>`;
      bars.appendChild(row);
      requestAnimationFrame(() => { const f = row.querySelector(".kchart-fill"); if (f) f.style.width = ((Number(x.value) || 0) / max * 100) + "%"; });
    });
    wrap.appendChild(bars);
    return wrap;
  }

  function kMeter(d) {
    const wrap = el("div", "kw kw-meter");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    (d.items || []).forEach((x, i) => {
      const v = Math.max(0, Math.min(100, Number(x.value) || 0));
      const color = x.color || KPAL[i % KPAL.length];
      const row = el("div", "kmeter-row");
      row.innerHTML = `<div class="kmeter-head"><span>${esc(x.label)}</span><b>${v}%</b></div>
        <div class="kmeter-track"><div class="kmeter-fill" style="background:${esc(color)}"></div></div>`;
      wrap.appendChild(row);
      requestAnimationFrame(() => { const f = row.querySelector(".kmeter-fill"); if (f) f.style.width = v + "%"; });
    });
    return wrap;
  }

  function kSteps(d) {
    const wrap = el("div", "kw kw-steps");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    (d.steps || []).forEach((s, i) => {
      const step = el("div", "kstep");
      step.style.animationDelay = (i * 0.08) + "s";
      step.innerHTML = `<div class="kstep-num">${i + 1}</div>
        <div class="kstep-body"><b>${esc(s.title || "")}</b><span>${esc(s.text || "")}</span></div>`;
      wrap.appendChild(step);
    });
    return wrap;
  }

  function kMascot(d) {
    const wrap = el("div", "kw kw-mascot mood-" + esc(d.mood || "happy"));
    const fig = el("div", "mascot-fig");
    fig.innerHTML = MASCOTS[d.character] || MASCOTS.shield;
    wrap.append(fig, el("div", "mascot-bubble", esc(d.say || "")));
    return wrap;
  }

  function kQuiz(d) {
    const wrap = el("div", "kw kw-quiz");
    wrap.appendChild(el("div", "kquiz-q", esc(d.question || "")));
    const opts = el("div", "kquiz-opts");
    (d.options || []).forEach((o, i) => {
      const b = el("button", "kquiz-opt", esc(o));
      b.addEventListener("click", () => {
        if (wrap.classList.contains("answered")) return;
        wrap.classList.add("answered");
        const ok = i === d.answer;
        b.classList.add(ok ? "correct" : "wrong");
        if (!ok && opts.children[d.answer]) opts.children[d.answer].classList.add("correct");
        if (d.explain) wrap.appendChild(el("div", "kquiz-explain", esc(d.explain)));
      });
      opts.appendChild(b);
    });
    wrap.appendChild(opts);
    return wrap;
  }

  function kTimeline(d) {
    const wrap = el("div", "kw kw-timeline");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const tl = el("div", "ktl");
    (d.events || []).forEach((e, i) => {
      const item = el("div", "ktl-item");
      item.style.animationDelay = (i * 0.09) + "s";
      item.innerHTML = `<div class="ktl-dot"></div><div class="ktl-card">
        ${e.when ? `<span class="ktl-when">${esc(e.when)}</span>` : ""}
        <b>${esc(e.title || "")}</b>${e.text ? `<span>${esc(e.text)}</span>` : ""}</div>`;
      tl.appendChild(item);
    });
    wrap.appendChild(tl);
    return wrap;
  }

  function kCompare(d) {
    const wrap = el("div", "kw kw-compare");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const grid = el("div", "kcmp-grid");
    (d.items || []).forEach((it) => {
      const card = el("div", "kcmp-card" + (it.highlight ? " hl" : ""));
      let h = `<div class="kcmp-head"><b>${esc(it.title || "")}</b>${it.tag ? `<span class="kcmp-tag">${esc(it.tag)}</span>` : ""}</div>`;
      (it.good || []).forEach((g) => { h += `<div class="kcmp-pt good">✓ ${esc(g)}</div>`; });
      (it.bad || []).forEach((b) => { h += `<div class="kcmp-pt bad">✕ ${esc(b)}</div>`; });
      card.innerHTML = h;
      grid.appendChild(card);
    });
    wrap.appendChild(grid);
    return wrap;
  }

  function kNetwork(d) {
    const wrap = el("div", "kw kw-network");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const nodes = d.nodes || [];
    const n = Math.max(1, nodes.length);
    const W = 280, cy = 135, cx = W / 2, R = n === 1 ? 0 : 95;
    const pos = {};
    nodes.forEach((nd, i) => {
      const ang = -Math.PI / 2 + i * (2 * Math.PI / n);
      pos[nd.id != null ? nd.id : i] = { x: cx + R * Math.cos(ang), y: cy + R * Math.sin(ang), label: nd.label != null ? nd.label : nd.id };
    });
    let svg = `<svg viewBox="0 0 ${W} ${cy * 2}" class="knet-svg">`;
    (d.links || []).forEach(([a, b]) => {
      const pa = pos[a], pb = pos[b];
      if (pa && pb) svg += `<line class="knet-link" x1="${pa.x.toFixed(1)}" y1="${pa.y.toFixed(1)}" x2="${pb.x.toFixed(1)}" y2="${pb.y.toFixed(1)}"/>`;
    });
    Object.values(pos).forEach((p, i) => {
      svg += `<g class="knet-node" style="animation-delay:${(i * 0.1).toFixed(2)}s"><circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="22"/><text x="${p.x.toFixed(1)}" y="${(p.y + 4).toFixed(1)}" text-anchor="middle">${esc(String(p.label).slice(0, 9))}</text></g>`;
    });
    svg += `</svg>`;
    const holder = el("div", "knet-holder");
    holder.innerHTML = svg;
    wrap.appendChild(holder);
    return wrap;
  }

  function kCounter(d) {
    const wrap = el("div", "kw kw-counter");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const grid = el("div", "kcount-grid");
    (d.items || []).forEach((x, i) => {
      const color = x.color || KPAL[i % KPAL.length];
      const cell = el("div", "kcount-cell");
      cell.innerHTML = `<div class="kcount-num"><b data-count="${esc(x.value)}" style="color:${esc(color)}">0</b>${x.suffix ? `<i>${esc(x.suffix)}</i>` : ""}</div><span>${esc(x.label)}</span>`;
      grid.appendChild(cell);
    });
    wrap.appendChild(grid);
    requestAnimationFrame(() => animateCounts(grid));
    return wrap;
  }

  function kSequence(d) {
    const wrap = el("div", "kw kw-seq");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    (d.steps || []).forEach((s, i) => {
      const back = s.dir === "left" || (s.from && s.to && String(s.to) < String(s.from) && s.dir !== "right");
      const row = el("div", "kseq-row" + (back ? " back" : ""));
      row.style.animationDelay = (i * 0.08) + "s";
      row.innerHTML = `<span class="kseq-actor">${esc(s.from || "")}</span>
        <div class="kseq-conn"><span class="kseq-text">${esc(s.text || "")}</span><div class="kseq-line"></div></div>
        <span class="kseq-actor to">${esc(s.to || "")}</span>`;
      wrap.appendChild(row);
    });
    return wrap;
  }

  function kMap(d) {
    const wrap = el("div", "kw kw-map");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const W = 320, H = 170;
    const land = [[75, 58, 30, 26], [102, 120, 15, 30], [168, 50, 15, 13], [175, 102, 22, 30], [232, 55, 46, 30], [270, 132, 18, 12]]
      .map(([cx, cy, rx, ry]) => `<ellipse class="kmap-land" cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}"/>`).join("");
    let markers = "";
    (d.points || []).forEach((p, i) => {
      let x, y;
      if (p.lat != null && p.lon != null) { x = (Number(p.lon) + 180) / 360 * W; y = (90 - Number(p.lat)) / 180 * H; }
      else { x = (Number(p.x) || 50) / 100 * W; y = (Number(p.y) || 50) / 100 * H; }
      x = Math.max(4, Math.min(W - 4, x)); y = Math.max(4, Math.min(H - 4, y));
      const delay = (i * 0.12).toFixed(2);
      markers += `<g class="kmap-marker" style="animation-delay:${delay}s"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="11" class="kmap-ping"/><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4" class="kmap-dot"/></g>`;
      if (p.label) markers += `<text x="${(x + 8).toFixed(1)}" y="${(y + 3).toFixed(1)}" class="kmap-lbl">${esc(String(p.label).slice(0, 14))}</text>`;
    });
    const holder = el("div", "kmap-holder");
    holder.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="kmap-svg"><rect class="kmap-bg" width="${W}" height="${H}" rx="10"/>${land}${markers}</svg>`;
    wrap.appendChild(holder);
    return wrap;
  }

  function kGauge(d) {
    const wrap = el("div", "kw kw-gauge");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const v = Math.max(0, Math.min(100, Number(d.value) || 0));
    const color = d.color || (v >= 70 ? "#ff4d6a" : v >= 40 ? "#ffce3d" : "#2ee6c4");
    const r = 58, cx = 70, cy = 70, circ = Math.PI * r;
    const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;
    const holder = el("div", "kgauge-holder");
    holder.innerHTML = `<svg viewBox="0 0 140 84" class="kgauge-svg">
      <path class="kg-track" d="${arc}"/>
      <path class="kg-arc" d="${arc}" style="stroke:${esc(color)};stroke-dasharray:${circ.toFixed(1)};stroke-dashoffset:${circ.toFixed(1)}"/>
      <text x="${cx}" y="${cy - 4}" class="kg-val" text-anchor="middle">${v}${esc(d.suffix || "%")}</text>
      ${d.label ? `<text x="${cx}" y="${cy + 13}" class="kg-lbl" text-anchor="middle">${esc(d.label)}</text>` : ""}</svg>`;
    wrap.appendChild(holder);
    requestAnimationFrame(() => { const a = holder.querySelector(".kg-arc"); if (a) a.style.strokeDashoffset = (circ * (1 - v / 100)).toFixed(1); });
    return wrap;
  }

  function kHeatmap(d) {
    const wrap = el("div", "kw kw-heatmap");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const data = d.data || [], yl = d.ylabels || [], xl = d.xlabels || [];
    let max = 1;
    data.forEach((row) => (row || []).forEach((v) => { const n = Number(v) || 0; if (n > max) max = n; }));
    const ncols = Math.max(1, (data[0] || []).length);
    const grid = el("div", "khm-grid");
    grid.style.gridTemplateColumns = `${yl.length ? "auto " : ""}repeat(${ncols}, 1fr)`;
    if (xl.length) {
      if (yl.length) grid.appendChild(el("div", "khm-corner"));
      xl.forEach((x) => grid.appendChild(el("div", "khm-xlabel", esc(x))));
    }
    data.forEach((row, ri) => {
      if (yl.length) grid.appendChild(el("div", "khm-ylabel", esc(yl[ri] || "")));
      (row || []).forEach((v) => {
        const n = Number(v) || 0, t = n / max;
        const cell = el("div", "khm-cell");
        cell.style.background = `rgba(46,230,196,${(0.06 + t * 0.85).toFixed(2)})`;
        cell.title = String(n);
        cell.textContent = n > 0 ? n : "";
        grid.appendChild(cell);
      });
    });
    wrap.appendChild(grid);
    return wrap;
  }

  function kCallout(d) {
    const type = (d.type || "info").toLowerCase();
    const icons = { info: "ℹ️", success: "✅", warn: "⚠️", warning: "⚠️", danger: "🚨", error: "🚨", tip: "💡" };
    const wrap = el("div", "kw kw-callout call-" + type);
    wrap.innerHTML = `<div class="call-icon">${icons[type] || "ℹ️"}</div><div class="call-body">${d.title ? `<b>${esc(d.title)}</b>` : ""}<span>${esc(d.text || "")}</span></div>`;
    return wrap;
  }

  // ---- cartoon widgets ----
  function kVerdict(d) {
    const v = (d.verdict || "pass").toLowerCase();
    const map = { pass: ["PASS", "#36d399", "happy"], ok: ["PASS", "#36d399", "happy"], good: ["GOOD", "#36d399", "happy"],
                  warn: ["WARN", "#ffce3d", "alert"], warning: ["WARN", "#ffce3d", "alert"], meh: ["MEH", "#ffce3d", "thinking"],
                  fail: ["FAIL", "#ff4d6a", "alert"], bad: ["FAIL", "#ff4d6a", "alert"], danger: ["DANGER", "#ff4d6a", "alert"] };
    const [label, color, mood] = map[v] || map.pass;
    const wrap = el("div", "kw kw-verdict mood-" + mood);
    wrap.style.setProperty("--vd", color);
    const fig = el("div", "mascot-fig");
    fig.innerHTML = MASCOTS[d.character] || MASCOTS.shield;
    const body = el("div", "vd-body");
    body.innerHTML = `<div class="vd-stamp">${esc(label)}</div>${d.title ? `<b class="vd-title">${esc(d.title)}</b>` : ""}${d.say ? `<span class="vd-say">${esc(d.say)}</span>` : ""}`;
    wrap.append(fig, body);
    return wrap;
  }
  function kComic(d) {
    const wrap = el("div", "kw kw-comic");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const strip = el("div", "comic-strip");
    (d.panels || []).forEach((p, i) => {
      const panel = el("div", "comic-panel");
      panel.style.animationDelay = (i * 0.12) + "s";
      panel.innerHTML = `<div class="comic-emoji">${esc(p.emoji || "💥")}</div><div class="comic-cap">${esc(p.text || "")}</div>`;
      strip.appendChild(panel);
    });
    wrap.appendChild(strip);
    return wrap;
  }
  function kBadge(d) {
    const wrap = el("div", "kw kw-badge");
    const color = d.color || "#ffce3d";
    wrap.innerHTML = `<div class="badge-medal" style="--bc:${esc(color)}"><div class="badge-emoji">${esc(d.emoji || "🏅")}</div></div>
      <div class="badge-text"><b>${esc(d.label || d.title || "Achievement unlocked")}</b>${(d.sublabel || d.desc) ? `<span>${esc(d.sublabel || d.desc)}</span>` : ""}</div>`;
    return wrap;
  }
  function kPet(d) {
    const mood = (d.mood || "happy").toLowerCase();
    const hp = Math.max(0, Math.min(100, Number(d.hp != null ? d.hp : 100)));
    const col = hp >= 60 ? "#36d399" : hp >= 30 ? "#ffce3d" : "#ff4d6a";
    const wrap = el("div", "kw kw-pet mood-" + mood);
    const fig = el("div", "mascot-fig");
    fig.innerHTML = MASCOTS[d.character] || MASCOTS.robot;
    const body = el("div", "pet-body");
    body.innerHTML = `<div class="pet-head"><b>${esc(d.name || "Talos")}</b><span class="pet-mood">${esc(mood)}</span></div>
      <div class="pet-hp"><span>🛡️</span><div class="pet-hp-track"><div class="pet-hp-fill" style="background:${col}"></div></div><b style="color:${col}">${hp}%</b></div>
      ${d.status ? `<div class="pet-status">${esc(d.status)}</div>` : ""}`;
    wrap.append(fig, body);
    requestAnimationFrame(() => { const f = body.querySelector(".pet-hp-fill"); if (f) f.style.width = hp + "%"; });
    return wrap;
  }
  function kWeather(d) {
    const wrap = el("div", "kw kw-weather");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const W = { sunny: ["☀️", "clear", "clear"], clear: ["☀️", "clear", "clear"], cloudy: ["⛅", "fair", "fair"], fair: ["⛅", "fair", "fair"],
                rainy: ["🌧️", "caution", "caution"], windy: ["💨", "caution", "caution"], stormy: ["⛈️", "risk", "risk"], storm: ["⛈️", "risk", "risk"] };
    const grid = el("div", "wx-grid");
    (d.items || []).forEach((x, i) => {
      const w = (x.weather || x.condition || "sunny").toLowerCase();
      const [icon, cond, klass] = W[w] || W.sunny;
      const cell = el("div", "wx-cell wx-" + klass);
      cell.style.animationDelay = (i * 0.1) + "s";
      cell.innerHTML = `<div class="wx-icon">${icon}</div><b>${esc(x.label || "")}</b><span>${esc(x.note || cond)}</span>`;
      grid.appendChild(cell);
    });
    wrap.appendChild(grid);
    return wrap;
  }
  function kVs(d) {
    const wrap = el("div", "kw kw-vs");
    if (d.title) wrap.appendChild(el("div", "kw-title", esc(d.title)));
    const side = (s, isLeft) => {
      const hp = Math.max(0, Math.min(100, Number(s && s.hp != null ? s.hp : 100)));
      const col = isLeft ? "#ff6f9c" : "#36d399";
      return `<div class="vs-side ${isLeft ? "vs-l" : "vs-r"}"><div class="vs-emoji">${esc((s && s.emoji) || (isLeft ? "😈" : "🛡️"))}</div>
        <b>${esc((s && s.name) || (isLeft ? "Attacker" : "Defender"))}</b>
        <div class="vs-hp"><div class="vs-hp-fill" style="background:${col}"></div></div></div>`;
    };
    const arena = el("div", "vs-arena");
    arena.innerHTML = side(d.left, true) + `<div class="vs-badge">VS</div>` + side(d.right, false);
    wrap.appendChild(arena);
    requestAnimationFrame(() => {
      arena.querySelectorAll(".vs-hp-fill").forEach((f, i) => {
        const s = i === 0 ? d.left : d.right;
        f.style.width = Math.max(0, Math.min(100, Number(s && s.hp != null ? s.hp : 100))) + "%";
      });
    });
    return wrap;
  }

  const KWIDGETS = { kchart: kChart, kmeter: kMeter, ksteps: kSteps, kmascot: kMascot, kquiz: kQuiz, ktimeline: kTimeline, kcompare: kCompare, knetwork: kNetwork, kcounter: kCounter, ksequence: kSequence, kmap: kMap, kgauge: kGauge, kheatmap: kHeatmap, kcallout: kCallout, kverdict: kVerdict, kcomic: kComic, kbadge: kBadge, kpet: kPet, kweather: kWeather, kvs: kVs };

  // ---------------- kapp: model-generated INTERACTIVE widgets (Gemini-style) ----------------
  // The model writes a ```kapp``` block containing a self-contained HTML fragment
  // (markup + inline <style> + <script>). We render it in a SANDBOXED iframe so the
  // model's code is fully isolated from the page (no same-origin, no cookies, no network).
  let _kappSeq = 0;
  const _kappFrames = new Map();   // id -> iframe element (for auto-resize by postMessage)

  // The parent can't read a null-origin iframe's height, so the iframe reports it back.
  window.addEventListener("message", (e) => {
    const d = e.data;
    if (!d || d.__kapp !== true || typeof d.h !== "number") return;
    const fr = _kappFrames.get(d.id);
    if (fr) fr.style.height = Math.max(80, Math.min(2600, Math.round(d.h) + 4)) + "px";
  });

  // Accept either a fragment or a full document; reduce to body-level markup we control.
  function _kappNormalize(code) {
    let html = String(code || "");
    const body = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
    if (body) {
      const head = html.match(/<head[^>]*>([\s\S]*?)<\/head>/i);
      const styles = head ? (head[1].match(/<style[\s\S]*?<\/style>/gi) || []).join("\n") : "";
      html = styles + "\n" + body[1];
    }
    return html
      .replace(/<!doctype[^>]*>/gi, "")
      .replace(/<\/?(html|head|body)[^>]*>/gi, "");
  }

  function _kappSrcdoc(code, id) {
    const frag = _kappNormalize(code);
    const css = ":root{--bg:#0e1320;--panel:#161d2e;--panel-2:#1b2336;--fg:#e8ecf6;--muted:#9aa7c2;"
      + "--accent:#2ee6c4;--accent2:#6d8bff;--good:#2ee6c4;--warn:#ffb04d;--danger:#ff5d7a;"
      + "--border:rgba(255,255,255,.12);--ease-out:cubic-bezier(.22,1,.36,1);--ease-move:cubic-bezier(.25,1,.5,1);"
      + "--ease-bounce:cubic-bezier(.34,1.56,.64,1);--font-fun:'Baloo 2','Fredoka','Comic Sans MS','Chalkboard SE',system-ui,sans-serif;}"
      + "*{box-sizing:border-box}html,body{margin:0}"
      + "body{background:transparent;color:var(--fg);font:15px/1.55 'Inter',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;padding:18px;overflow-x:hidden;-webkit-font-smoothing:antialiased}"
      + "h1,h2,h3{margin:.1em 0 .5em;line-height:1.15;font-weight:800;font-family:var(--font-fun);letter-spacing:.2px}h3{font-size:1.28rem}p{color:var(--muted);margin:.3em 0}"
      + "button{font:inherit;font-weight:700;color:var(--fg);background:linear-gradient(180deg,var(--panel-2),var(--panel));border:2px solid var(--border);border-radius:13px;padding:9px 16px;cursor:pointer;transition:transform .12s var(--ease-bounce),background .15s,border-color .15s,box-shadow .15s;display:inline-flex;align-items:center;gap:7px}"
      + "button:hover{border-color:var(--accent);box-shadow:0 4px 16px rgba(46,230,196,.16)}button:active{transform:translateY(1px) scale(.98)}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}"
      + "button.primary,.kbtn-primary{background:linear-gradient(180deg,var(--accent),#19c7a8);color:#06231d;border-color:transparent}"
      + "input[type=range]{-webkit-appearance:none;appearance:none;height:6px;border-radius:6px;background:linear-gradient(90deg,var(--accent),var(--accent2));outline:none;cursor:pointer;width:180px;max-width:62vw;vertical-align:middle}"
      + "input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:18px;height:18px;border-radius:50%;background:#fff;border:3px solid var(--accent);box-shadow:0 2px 8px rgba(0,0,0,.4);transition:transform .12s var(--ease-out)}"
      + "input[type=range]::-webkit-slider-thumb:hover{transform:scale(1.15)}input[type=range]::-moz-range-thumb{width:18px;height:18px;border-radius:50%;background:#fff;border:3px solid var(--accent)}"
      + "label{color:var(--muted);font-size:13px}canvas{max-width:100%}svg{max-width:100%;overflow:visible}a{color:var(--accent2)}"
      + "text:not([fill]){fill:var(--fg)}svg text{font-family:inherit}"   // SVG text defaults to invisible black on dark bg — make unfilled text light
      + ".krow{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.kpanel{background:linear-gradient(180deg,var(--panel-2),var(--panel));border:2px solid var(--border);border-radius:20px;padding:16px 18px;box-shadow:0 10px 30px rgba(0,0,0,.28)}"
      + ".kreadout{font-variant-numeric:tabular-nums;font-weight:800;color:var(--accent)}.kcaption{color:var(--fg);font-family:var(--font-fun);font-size:14px;font-weight:700;min-height:1.2em}"
      + ".klegend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted)}.kdot{display:inline-block;width:10px;height:10px;border-radius:50%;vertical-align:middle;margin-right:5px}"
      + ".kface{display:inline-flex;align-items:center;justify-content:center;border-radius:50%;border:3px solid #06231d;box-shadow:0 4px 0 rgba(0,0,0,.25)}"
      + ".kbubble{position:relative;display:inline-block;background:#fff;color:#10203a;font-family:var(--font-fun);font-weight:700;padding:8px 13px;border-radius:14px;border:3px solid #06231d;box-shadow:0 4px 0 rgba(0,0,0,.2)}"
      + ".ktag{display:inline-block;font-family:var(--font-fun);font-weight:800;font-size:12px;padding:4px 11px;border-radius:999px;border:2px solid #06231d;background:var(--accent);color:#06231d}"
      + ".kpop{filter:drop-shadow(0 5px 0 rgba(0,0,0,.22))}"
      + "@media (prefers-reduced-motion:reduce){*{transition-duration:.01ms!important;animation-duration:.01ms!important}}";
    const host = '(function(){var ID=' + JSON.stringify(id) + ';'
      // --- auto-resize: report height to parent ---
      + 'function report(){try{var b=document.body,e=document.documentElement;'
      + 'var h=Math.max(b?b.scrollHeight:0,b?b.offsetHeight:0,e?e.scrollHeight:0,e?e.offsetHeight:0);'
      + "parent.postMessage({__kapp:true,id:ID,h:h},'*');}catch(err){}}"
      + "window.addEventListener('load',report);"
      + 'if(window.ResizeObserver){try{new ResizeObserver(report).observe(document.documentElement);'
      + 'if(document.body)new ResizeObserver(report).observe(document.body);}catch(err){}}'
      + 'var _n=0,_t=setInterval(function(){report();if(++_n>30)clearInterval(_t);},200);report();'
      // --- standard animation RUNTIME: host owns the loop + controls (only if the widget defined window.kdraw) ---
      + 'try{if(typeof window.kdraw==="function"){'
      +   'var S={t:0,speed:1,playing:true},last=0;'
      +   'var bar=document.createElement("div");bar.className="krow";bar.style.marginTop="14px";'
      +   'bar.innerHTML=\'<button id="__kpp" class="primary">⏸ Pause</button><button id="__kst">⏭ Step</button><button id="__krs">↺ Reset</button><label style="margin-left:4px">Speed <input id="__ksp" type="range" min="0.1" max="3" step="0.1" value="1"></label><span class="kreadout" id="__kro">1.0×</span>\';'
      +   'var cap=document.createElement("div");cap.className="kcaption";cap.style.marginTop="8px";'
      +   'document.body.appendChild(bar);document.body.appendChild(cap);'
      +   'function g(i){return document.getElementById(i);}'
      +   'function frame(){var c;try{c=window.kdraw(S.t,{playing:S.playing,speed:S.speed});}catch(e){}if(typeof c==="string")cap.textContent=c;}'
      +   'function loop(ts){var dt=Math.min(0.05,(ts-last)/1000||0);last=ts;if(S.playing)S.t+=S.speed*dt;frame();requestAnimationFrame(loop);}'
      +   'g("__kpp").onclick=function(){S.playing=!S.playing;this.textContent=S.playing?"⏸ Pause":"▶ Play";};'
      +   'g("__kst").onclick=function(){S.playing=false;g("__kpp").textContent="▶ Play";S.t+=(typeof window.kstep==="number"?window.kstep:0.5);frame();};'
      +   'g("__krs").onclick=function(){S.t=0;frame();};'
      +   'g("__ksp").oninput=function(e){S.speed=+e.target.value;g("__kro").textContent=S.speed.toFixed(1)+"×";};'
      +   'frame();requestAnimationFrame(loop);'      // GUARANTEED start — the widget can never be "stuck"
      + '}}catch(err){}'
      + '})();';
    return '<!doctype html><html><head><meta charset="utf-8">'
      + '<meta http-equiv="Content-Security-Policy" content="'
      + "default-src 'none'; img-src data: blob:; media-src data: blob:; "
      + "style-src 'unsafe-inline'; script-src 'unsafe-inline' 'unsafe-eval'; "
      + "font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none';\">"
      + '<style>' + css + '</style></head><body>' + frag
      + '<script>' + host + '<\/script></body></html>';
  }

  function buildInteractiveApp(code) {
    const id = "kapp_" + (++_kappSeq);
    const card = el("div", "kw kapp");
    const bar = el("div", "kapp-bar");
    bar.innerHTML = '<span class="kapp-badge">✨ Interactive model</span>'
      + '<div class="kapp-tools">'
      + '<button class="kapp-btn" data-act="reload" title="Restart">↻</button>'
      + '<button class="kapp-btn" data-act="full" title="Fullscreen">⛶</button></div>';
    const frame = document.createElement("iframe");
    frame.className = "kapp-frame";
    frame.setAttribute("sandbox", "allow-scripts allow-pointer-lock");   // NO allow-same-origin
    frame.setAttribute("referrerpolicy", "no-referrer");
    frame.setAttribute("loading", "lazy");
    frame.title = "Interactive visual";
    frame.style.height = "300px";
    const srcdoc = _kappSrcdoc(code, id);
    frame.srcdoc = srcdoc;
    card.appendChild(bar);
    card.appendChild(frame);
    _kappFrames.set(id, frame);
    bar.querySelector('[data-act="reload"]').addEventListener("click", () => {
      frame.srcdoc = srcdoc;                                  // reassign reloads & restarts it
    });
    bar.querySelector('[data-act="full"]').addEventListener("click", () => {
      (card.requestFullscreen ? card.requestFullscreen() : Promise.reject()).catch(() => {});
    });
    return card;
  }

  // Shown while the answer (and thus the widget's code) is still streaming in.
  function interactivePlaceholder() {
    const card = el("div", "kw kapp kapp-loading");
    card.innerHTML = '<div class="kapp-load-row"><div>'
      + '<div class="kapp-load-title">Generating interactive visual…</div>'
      + '<div class="kapp-load-sub">Structuring code… this may take a moment</div>'
      + '</div><div class="kapp-spinner"></div></div>';
    return card;
  }

  function enhanceWidgets(scope, opts) {
    const live = !!(opts && opts.live);
    scope.querySelectorAll('pre > code[class*="language-k"]').forEach((code) => {
      const kind = (code.className.match(/language-(k\w+)/) || [])[1];
      if (kind === "kapp") {                                  // interactive iframe widget
        let node;
        try { node = live ? interactivePlaceholder() : buildInteractiveApp(code.textContent); }
        catch (e) { return; }
        if (node && code.parentElement) code.parentElement.replaceWith(node);
        return;
      }
      const fn = KWIDGETS[kind];
      if (!fn) return;
      let data;
      try { data = JSON.parse(code.textContent); } catch (e) { return; }  // incomplete mid-stream
      let node;
      try { node = fn(data); } catch (e) { return; }
      if (node && code.parentElement) code.parentElement.replaceWith(node);
    });
  }

  const chat = $("#chat");
  const welcome = $("#welcome");
  const input = $("#input");
  const sendBtn = $("#send");
  let streaming = false;
  let mode = "assistant";
  const history = [];

  // ---------------- helpers ----------------
  function scrollDown() { chat.scrollTop = chat.scrollHeight; }

  function renderMarkdown(node, text, opts) {
    node.innerHTML = DOMPurify.sanitize(marked.parse(text || ""));
    enhanceWidgets(node, opts);     // opts.live=true while streaming -> defer interactive build
    node.querySelectorAll("pre code").forEach((b) => {
      try { hljs.highlightElement(b); } catch (e) { /* noop */ }
    });
  }

  function addUserMsg(text) {
    const row = el("div", "msg-row user");
    row.appendChild(el("div", "avatar user", "🧑"));
    const bubble = el("div", "bubble");
    bubble.textContent = text;
    row.appendChild(bubble);
    chat.appendChild(row);
    scrollDown();
  }

  function addAiRow() {
    const row = el("div", "msg-row ai");
    row.appendChild(el("div", "avatar ai", "🛡️"));
    const bubble = el("div", "bubble");
    const activity = el("div", "activity");
    const thinking = el("div", "typing", "<span></span><span></span><span></span>");
    activity.appendChild(thinking);
    const reasoningSlot = el("div", "reasoning-slot");
    const answer = el("div", "md answer");
    bubble.append(activity, reasoningSlot, answer);
    row.appendChild(bubble);
    chat.appendChild(row);
    scrollDown();
    return {
      row, activity, thinking, reasoningSlot, answer, currentCard: null,
      answerText: "", reasoningText: "", reasoningBox: null,
    };
  }

  // ---------------- tool cards ----------------
  const TOOL_META = {
    scan_website: { icon: "🔍", label: "Scanning website", sub: (a) => a.url || "" },
    lookup_cves: { icon: "🧬", label: "Looking up known CVEs", sub: (a) => [a.product, a.version].filter(Boolean).join(" ") },
    analyze_auth_log: { icon: "🚨", label: "Analyzing login log", sub: () => "brute-force detection" },
    search_research: { icon: "📚", label: "Searching research", sub: (a) => a.query || "" },
    generate_blocklist: { icon: "🛡️", label: "Generating block rules", sub: (a) => `${(a.ips || []).length} IPs` },
    search_resources: { icon: "📚", label: "Searching your library", sub: (a) => a.keywords || "" },
    get_resource_page: { icon: "📄", label: "Reading a page", sub: (a) => `${a.book_id || ""}${a.page ? " · p." + a.page : ""}` },
    list_resources: { icon: "📚", label: "Listing your library", sub: () => "" },
  };

  function buildToolCard(name, args) {
    const meta = TOOL_META[name] || { icon: "⚙️", label: name, sub: () => "" };
    const card = el("div", "tool-card");
    card.innerHTML = `
      <div class="ti">${meta.icon}</div>
      <div class="tt"><b>${esc(meta.label)}</b><small>${esc(meta.sub(args))}</small></div>
      <div class="spinner"></div>`;
    return card;
  }

  function finishToolCard(card, summary, name, result) {
    card.classList.add("done");
    const sp = card.querySelector(".spinner");
    if (sp) sp.outerHTML = '<div class="checkmark">✓</div>';
    const small = card.querySelector(".tt small");
    if (small) small.textContent = summary || "done";
    if (result && !result.error) {
      if (name === "scan_website") { card.after(buildReport(result)); saveScan(result); }
      else if (name === "analyze_auth_log") card.after(buildBruteforce(result));
      else if (name === "search_research") card.after(buildResearch(result));
      else if (name === "generate_blocklist") card.after(buildMitigation(result));
      else if (name === "search_resources") card.after(buildResourceResults(result));
      else if (name === "get_resource_page") card.after(buildResourcePage(result));
    }
  }

  // ---------------- report card ----------------
  function gradeClass(g) {
    if (!g) return "f";
    const c = g[0].toLowerCase();
    return ["a", "b", "c", "d", "f"].includes(c) ? c : "f";
  }

  function scoreRing(grade, score) {
    const cls = gradeClass(grade);
    const r = 26, circ = 2 * Math.PI * r;
    const pct = Math.max(0, Math.min(100, Number(score) || 0));
    const ring = el("div", `score-ring ${cls}`);
    ring.innerHTML = `
      <svg viewBox="0 0 64 64" width="64" height="64">
        <circle class="ring-track" cx="32" cy="32" r="${r}"></circle>
        <circle class="ring-arc" cx="32" cy="32" r="${r}"
          stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${circ.toFixed(1)}"></circle>
      </svg>
      <div class="ring-label"><b>${esc(grade || "?")}</b><span>${esc(score)}</span></div>`;
    requestAnimationFrame(() => {
      const arc = ring.querySelector(".ring-arc");
      if (arc) arc.style.strokeDashoffset = (circ * (1 - pct / 100)).toFixed(1);
    });
    return ring;
  }

  function sevBar(counts) {
    const order = ["critical", "high", "medium", "low", "info"];
    const total = order.reduce((sum, k) => sum + (counts[k] || 0), 0);
    if (!total) return null;
    const bar = el("div", "sevbar");
    order.forEach((k) => {
      if (!counts[k]) return;
      const seg = el("span", `seg ${k}`);
      seg.style.width = (counts[k] / total) * 100 + "%";
      seg.title = `${counts[k]} ${k}`;
      bar.appendChild(seg);
    });
    return bar;
  }

  function buildReport(r) {
    const wrap = el("div", "report");
    const findingsN = (r.findings || []).length;
    const tgt = r.target || "";
    const href = /^https?:\/\//i.test(tgt) ? tgt : "https://" + tgt;

    const head = el("div", "report-head");
    head.appendChild(scoreRing(r.grade, r.score));
    head.appendChild(el("div", "rh-text", `
      <h4><a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(tgt)} ↗</a></h4>
      <span>Security score ${esc(r.score)}/100 · ${findingsN} finding${findingsN === 1 ? "" : "s"}${r.ip ? " · " + esc(r.ip) : ""}</span>`));
    const pdfBtn = el("button", "rep-pdf", "📄 PDF");
    pdfBtn.addEventListener("click", () => exportReportPDF(r));
    head.appendChild(pdfBtn);
    wrap.appendChild(head);

    const counts = r.counts || {};
    const bar = sevBar(counts);
    if (bar) wrap.appendChild(bar);

    const pills = el("div", "sev-pills");
    ["critical", "high", "medium", "low", "info"].forEach((sv) => {
      if (counts[sv]) pills.appendChild(el("span", `pill ${sv}`, `<span class="pd"></span>${counts[sv]} ${sv}`));
    });
    if (pills.children.length) wrap.appendChild(pills);

    const list = el("div", "findings");
    (r.findings || []).forEach((f) => list.appendChild(buildFinding(f)));
    if (!findingsN) {
      list.appendChild(el("div", "tool-card done", '<div class="ti">✓</div><div class="tt"><b>No issues detected</b><small>by the passive checks</small></div>'));
    }
    wrap.appendChild(list);

    if (r.errors && r.errors.length) {
      wrap.appendChild(el("div", "finding-body", `<span class="lbl">Scan notes</span>${esc(r.errors.join("; "))}`));
    }
    return wrap;
  }

  function buildFinding(f) {
    const sev = (f.severity || "info").toLowerCase();
    const node = el("div", "finding");
    const head = el("div", "finding-head");
    head.innerHTML = `
      <div class="sev-bar ${sev}"></div>
      <span class="ft">${esc(f.title)}</span>
      <span class="sev-tag ${sev}">${esc(sev)}</span>
      <span class="chev">›</span>`;
    const body = el("div", "finding-body");
    let h = "";
    if (f.description) h += `<span class="lbl">What it is</span>${esc(f.description)}`;
    if (f.evidence) h += `<span class="lbl">Evidence</span><code>${esc(f.evidence)}</code>`;
    if (f.recommendation) h += `<span class="lbl">How to fix</span>${esc(f.recommendation)}`;
    body.innerHTML = h;
    head.addEventListener("click", () => node.classList.toggle("open"));
    node.append(head, body);
    return node;
  }

  // ---------------- brute-force widget ----------------
  function bfRisk(s) {
    if ((s.attacks || 0) > 0) return { cls: "high", label: "High risk" };
    if ((s.suspicious || 0) > 0) return { cls: "med", label: "Elevated" };
    return { cls: "low", label: "Low risk" };
  }

  function animateCounts(scope) {
    scope.querySelectorAll("[data-count]").forEach((node) => {
      const target = Number(node.getAttribute("data-count")) || 0;
      const t0 = performance.now(), dur = 750;
      const step = (t) => {
        const p = Math.min(1, (t - t0) / dur);
        node.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    });
  }

  function bfRow(x, i, maxAtt) {
    const status = (x.status || "normal").toLowerCase();
    const row = el("div", `bf-row ${status}`);
    const conf = x.ai_confidence;
    const users = (x.targeted_usernames || [])
      .map((u) => `<span class="uchip">👤 ${esc(u)}</span>`).join("");
    row.innerHTML = `
      <div class="bf-row-top">
        <span class="bf-rank">#${i + 1}</span>
        <span class="bf-ip">${esc(x.ip)}</span>
        <span class="badge st-${status}">${esc(status)}</span>
        ${x.anomaly ? '<span class="badge anom">⚠ anomaly</span>' : ""}
        <span class="bf-att">${esc(x.attempts)} attempts</span>
      </div>
      <div class="bf-bar-track"><div class="bf-bar-fill st-${status}" style="width:0%"></div></div>
      <div class="bf-row-bot">
        ${conf == null ? "" :
          `<div class="bf-conf"><span class="lbl">AI confidence</span>
             <div class="meter"><i style="width:0%"></i></div><span class="cv">${esc(conf)}%</span></div>`}
        <div class="bf-users">${users || '<span class="uchip muted">no username</span>'}</div>
      </div>`;
    requestAnimationFrame(() => {
      const fill = row.querySelector(".bf-bar-fill");
      if (fill) fill.style.width = (((x.attempts || 0) / maxAtt) * 100).toFixed(0) + "%";
      const meter = row.querySelector(".meter i");
      if (meter && conf != null) meter.style.width = Math.max(0, Math.min(100, conf)) + "%";
    });
    return row;
  }

  function buildBruteforce(r) {
    const wrap = el("div", "bf-report");
    const s = r.summary || {};
    const risk = bfRisk(s);
    const head = el("div", "bf-head");
    head.innerHTML = `
      <div class="bf-icon">🚨</div>
      <div class="bf-head-text">
        <h4>Brute-force analysis</h4>
        <span>${esc(r.log_path || "auth log")} · threshold ${esc(r.threshold)}</span>
      </div>
      <div class="bf-risk ${risk.cls}">${risk.label}</div>`;
    wrap.appendChild(head);

    const stats = el("div", "bf-stats");
    [["total_failed_logins", "failed logins", ""],
     ["unique_ips", "source IPs", ""],
     ["attacks", "attacks", "danger"],
     ["suspicious", "suspicious", "warn"],
     ["anomalies", "anomalies", "accent"]].forEach(([k, label, cls]) => {
      stats.appendChild(el("div", `bf-stat ${cls}`,
        `<b data-count="${esc(s[k] ?? 0)}">0</b><span>${label}</span>`));
    });
    wrap.appendChild(stats);

    const results = r.results || [];
    const maxAtt = Math.max(1, ...results.map((x) => x.attempts || 0));
    const list = el("div", "bf-list");
    results.slice(0, 12).forEach((x, i) => list.appendChild(bfRow(x, i, maxAtt)));
    if (results.length > 12) {
      list.appendChild(el("div", "bf-more", `+ ${results.length - 12} more source IPs`));
    }
    wrap.appendChild(list);

    const attackIps = (r.results || []).filter((x) => x.status === "attack").map((x) => x.ip);
    if (attackIps.length) {
      const mit = el("div", "bf-mit");
      const btn = el("button", "bf-mit-btn", `🛡️ Generate block rules for ${attackIps.length} attacking IP(s)`);
      btn.addEventListener("click", async () => {
        btn.disabled = true; btn.textContent = "Generating…";
        try {
          const d = await (await fetch("/api/mitigation", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...(await authHeaders()) },
            body: JSON.stringify({ ips: attackIps, threshold: r.threshold || 5 }),
          })).json();
          mit.appendChild(buildMitigation(d));
          btn.remove();
        } catch (e) { btn.textContent = "Failed — retry"; btn.disabled = false; }
      });
      mit.appendChild(btn);

      const alertBtn = el("button", "bf-alert-btn", "🔔 Send me an alert");
      alertBtn.addEventListener("click", async () => {
        alertBtn.disabled = true; alertBtn.textContent = "Sending…";
        const msg = `Brute-force alert: ${s.attacks || 0} attacking IP(s) — ${attackIps.slice(0, 5).join(", ")}. ${s.total_failed_logins || 0} failed logins across ${s.unique_ips || 0} IP(s).`;
        try {
          const d = await (await fetch("/api/alert", { method: "POST", headers: { "Content-Type": "application/json", ...(await authHeaders()) }, body: JSON.stringify({ message: msg, subject: "Talos brute-force alert" }) })).json();
          const chans = Object.entries(d.channels || {}).filter(([, v]) => v === "sent").map(([k]) => k);
          alertBtn.replaceWith(el("div", "bf-alert-result" + (d.sent ? " ok" : ""), d.sent ? ("✓ Alert sent via " + chans.join(", ")) : ("⚠ " + (d.note || "No alert channel configured."))));
        } catch (e) { alertBtn.textContent = "Failed — retry"; alertBtn.disabled = false; }
      });
      mit.appendChild(alertBtn);

      wrap.appendChild(mit);
    }

    requestAnimationFrame(() => animateCounts(stats));
    return wrap;
  }

  // ---------------- research widget ----------------
  function rsCard(p) {
    const card = el("div", "rs-card");
    const rawSum = p.summary || p.tldr || p.abstract || "";
    const sum = rawSum.length > 280 ? rawSum.slice(0, 280) + "…" : rawSum;
    const auth = (p.authors || []).slice(0, 3).join(", ") +
      ((p.authors || []).length > 3 ? " et al." : "");
    const url = p.url || (p.doi ? "https://doi.org/" + p.doi : null);
    const title = url
      ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(p.title)}</a>`
      : esc(p.title);
    card.innerHTML = `
      <div class="rs-card-top">
        <div class="rs-title">${title}</div>
        <span class="rs-src">${esc(p.source || "")}</span>
      </div>
      <div class="rs-meta">
        ${p.year ? `<span>📅 ${esc(p.year)}</span>` : ""}
        ${auth ? `<span>✍️ ${esc(auth)}</span>` : ""}
        ${p.journal ? `<span>📰 ${esc(p.journal)}</span>` : ""}
        <span>❝ ${esc(p.cited_by || 0)} citations</span>
        ${p.is_oa ? '<span class="rs-oa">⬇ Open Access</span>' : ""}
      </div>
      ${sum ? `<div class="rs-sum">${esc(sum)}</div>` : ""}`;
    return card;
  }

  function buildResearch(r) {
    const wrap = el("div", "rs-report");
    const head = el("div", "rs-head");
    head.innerHTML = `
      <div class="rs-icon">📚</div>
      <div class="rs-head-text">
        <h4>Research — “${esc(r.query)}”</h4>
        <span>${esc(r.count)} papers · ${esc(r.source)}</span>
      </div>`;
    wrap.appendChild(head);
    const list = el("div", "rs-list");
    (r.papers || []).slice(0, 12).forEach((p) => list.appendChild(rsCard(p)));
    if (!(r.papers || []).length) list.appendChild(el("div", "rs-empty", "No papers found."));
    wrap.appendChild(list);
    return wrap;
  }

  // ---------------- resource library results (in chat) ----------------
  function resHitCard(m) {
    const card = el("div", "rs-card");
    card.innerHTML = `
      <div class="rs-card-top">
        <div class="rs-title">${esc(m.book_title || m.book_id || "")}</div>
        <span class="rs-src">PAGE ${esc(m.page)}</span>
      </div>
      ${m.snippet ? `<div class="rs-sum">${esc(m.snippet)}</div>` : ""}`;
    return card;
  }

  function buildResourceResults(r) {
    const wrap = el("div", "rs-report");
    const head = el("div", "rs-head");
    head.innerHTML = `
      <div class="rs-icon">📚</div>
      <div class="rs-head-text">
        <h4>Library — “${esc(r.query || "")}”</h4>
        <span>${esc(r.showing || 0)} of ${esc(r.match_count || 0)} matching paragraph(s)</span>
      </div>`;
    wrap.appendChild(head);
    const list = el("div", "rs-list");
    (r.results || []).forEach((m) => list.appendChild(resHitCard(m)));
    if (!(r.results || []).length) list.appendChild(el("div", "rs-empty", esc(r.note || "No matches.")));
    wrap.appendChild(list);
    return wrap;
  }

  function buildResourcePage(r) {
    const wrap = el("div", "rs-report");
    const head = el("div", "rs-head");
    head.innerHTML = `
      <div class="rs-icon">📄</div>
      <div class="rs-head-text">
        <h4>${esc(r.book_title || "")} — page ${esc(r.page)}</h4>
        <span>${esc(r.chars || 0)} chars · page ${esc(r.page)} of ${esc(r.page_count || "?")}</span>
      </div>`;
    wrap.appendChild(head);
    const body = el("div", "rs-pagetext");
    body.textContent = (r.text || "").slice(0, 4000);
    wrap.appendChild(body);
    return wrap;
  }

  // ---------------- mitigation (block rules) ----------------
  function downloadMitigation(r) {
    const txt = `# Talos mitigation — block ${r.ip_count} IP(s)\n\n` +
      `## fail2ban (jail.local)\n${r.fail2ban_jail}\n# Ban offenders:\n${r.fail2ban_commands}\n\n` +
      `## iptables\n${r.iptables}\n\n## ufw\n${r.ufw}\n\n## Windows firewall\n${r.windows_firewall}\n\n` +
      `## IP list\n${r.blocklist}\n\n${r.note}\n`;
    const blob = new Blob([txt], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "talos-blocklist.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function buildMitigation(r) {
    const wrap = el("div", "mit-report");
    if (r.error) { wrap.appendChild(el("div", "rs-empty", esc(r.error))); return wrap; }
    wrap.appendChild(el("div", "mit-head", `🛡️ Block rules · ${esc(r.ip_count)} IP(s)`));
    const tabs = [
      ["fail2ban", r.fail2ban_jail + "\n# Ban offenders:\n" + (r.fail2ban_commands || "")],
      ["iptables", r.iptables],
      ["ufw", r.ufw],
      ["Windows", r.windows_firewall],
      ["IP list", r.blocklist],
    ];
    const tabBar = el("div", "mit-tabs");
    const pre = el("pre", "mit-pre");
    const code = el("code");
    pre.appendChild(code);
    tabs.forEach(([label, content], i) => {
      const b = el("button", "mit-tab" + (i === 0 ? " active" : ""), esc(label));
      b.addEventListener("click", () => {
        tabBar.querySelectorAll(".mit-tab").forEach((t) => t.classList.remove("active"));
        b.classList.add("active");
        code.textContent = content || "";
      });
      tabBar.appendChild(b);
    });
    code.textContent = tabs[0][1] || "";
    const actions = el("div", "mit-actions");
    const copyBtn = el("button", "mit-act", "📋 Copy");
    copyBtn.addEventListener("click", () => {
      if (navigator.clipboard) navigator.clipboard.writeText(code.textContent);
      copyBtn.textContent = "✓ Copied";
      setTimeout(() => (copyBtn.textContent = "📋 Copy"), 1500);
    });
    const dlBtn = el("button", "mit-act", "⬇ Download all");
    dlBtn.addEventListener("click", () => downloadMitigation(r));
    actions.append(copyBtn, dlBtn);
    wrap.append(tabBar, pre, actions);
    if (r.note) wrap.appendChild(el("div", "mit-note", esc(r.note)));
    return wrap;
  }

  // ---------------- scan history + PDF export ----------------
  const SCAN_KEY = "talos-scans";
  function loadLocalScans() { try { return JSON.parse(localStorage.getItem(SCAN_KEY) || "[]"); } catch (e) { return []; } }
  async function saveScan(r) {
    if (!r || !r.target) return;
    const scans = loadLocalScans();
    scans.unshift({ target: r.target, grade: r.grade, score: r.score, report: r });
    try { localStorage.setItem(SCAN_KEY, JSON.stringify(scans.slice(0, 40))); } catch (e) { /* quota */ }
    renderScanHistory();
  }
  async function renderScanHistory() {
    const scans = loadLocalScans();
    const sec = $("#scanHistorySection"), list = $("#scanHistoryList");
    if (!sec || !list) return;
    sec.hidden = scans.length === 0;
    list.innerHTML = "";
    scans.forEach((s, i) => {
      const item = el("div", "history-item scan-item");
      item.innerHTML = `<span class="si-grade g-${gradeClass(s.grade)}">${esc(s.grade || "?")}</span><span class="hi-title">${esc(s.target)}</span><button class="hi-del" title="Remove">🗑</button>`;
      const open = () => openScan(s.report);
      item.querySelector(".si-grade").addEventListener("click", open);
      item.querySelector(".hi-title").addEventListener("click", open);
      item.querySelector(".hi-del").addEventListener("click", async (e) => {
        e.stopPropagation();
        const all = loadLocalScans();
        all.splice(i, 1);
        try { localStorage.setItem(SCAN_KEY, JSON.stringify(all)); } catch (e2) { /* noop */ }
        renderScanHistory();
      });
      list.appendChild(item);
    });
  }
  function openScan(report) {
    selectMode(mode);                 // make sure we're in chat view, not research
    if (welcome) welcome.style.display = "none";
    const ctx = addAiRow();
    if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
    ctx.answer.appendChild(buildReport(report));
    scrollDown();
  }

  function exportReportPDF(r) {
    const w = window.open("", "_blank", "width=820,height=900");
    if (!w) { ctxAlert("Allow pop-ups to export the PDF."); return; }
    const sev = (s) => (s || "info").toUpperCase();
    const findings = (r.findings || []).map((f) =>
      `<div class="f f-${f.severity || "info"}"><div class="ft"><span class="tag">${esc(sev(f.severity))}</span> ${esc(f.title || "")}</div>${f.description ? `<p>${esc(f.description)}</p>` : ""}${f.evidence ? `<pre>${esc(f.evidence)}</pre>` : ""}${f.recommendation ? `<p class="fix"><b>Fix:</b> ${esc(f.recommendation)}</p>` : ""}</div>`).join("");
    const counts = r.counts || {};
    const pills = ["critical", "high", "medium", "low", "info"].filter((k) => counts[k]).map((k) => `<span class="pill">${counts[k]} ${k}</span>`).join(" ");
    w.document.write(`<!doctype html><html><head><meta charset="utf-8"><title>Talos scan — ${esc(r.target || "")}</title>
      <style>body{font-family:Arial,Helvetica,sans-serif;color:#111;margin:32px;}h1{font-size:20px;margin:0 0 4px;}.sub{color:#666;font-size:13px;margin-bottom:10px;}
      .grade{display:inline-block;min-width:42px;text-align:center;font-weight:700;font-size:22px;color:#fff;border-radius:8px;padding:8px 10px;margin-right:12px;}
      .ga{background:#1aa179}.gb{background:#27ae60}.gc{background:#d9a400}.gd{background:#e0772a}.gf{background:#d63d57}
      .head{display:flex;align-items:center;border-bottom:2px solid #eee;padding-bottom:14px;margin-bottom:14px;}
      .pill{display:inline-block;font-size:11px;padding:3px 9px;border-radius:20px;border:1px solid #ddd;margin:2px;}
      .f{border:1px solid #eee;border-left-width:4px;border-radius:6px;padding:10px 12px;margin:8px 0;}
      .f-critical{border-left-color:#d63d57}.f-high{border-left-color:#e0772a}.f-medium{border-left-color:#d9a400}.f-low{border-left-color:#3a93d6}.f-info{border-left-color:#999}
      .ft{font-weight:700;font-size:13.5px;}.tag{font-size:10px;background:#f0f0f0;padding:2px 6px;border-radius:4px;color:#555;}
      .f p{font-size:12.5px;color:#333;margin:6px 0;}.fix{color:#127a5c;}pre{background:#f6f6f6;padding:8px;border-radius:5px;font-size:11px;overflow:auto;}
      .foot{margin-top:20px;color:#999;font-size:11px;border-top:1px solid #eee;padding-top:10px;}@media print{body{margin:14mm;}}</style></head><body>
      <div class="head"><div class="grade g${gradeClass(r.grade)}">${esc(r.grade || "?")}</div>
      <div><h1>${esc(r.target || "Security scan")}</h1><div class="sub">Security score ${esc(r.score)}/100 · ${(r.findings || []).length} findings${r.ip ? ` · ${esc(r.ip)}` : ""}</div><div>${pills}</div></div></div>
      ${findings || "<p>No issues detected by the passive checks.</p>"}
      <div class="foot">Generated by Talos AI Security Assistant · passive, non-destructive checks. Not a substitute for a full penetration test.</div></body></html>`);
    w.document.close();
    setTimeout(() => { try { w.focus(); w.print(); } catch (e) { /* noop */ } }, 400);
  }
  function ctxAlert(m) { try { alert(m); } catch (e) { /* noop */ } }

  // ---------------- event handling ----------------
  function handleEvent(ev, ctx) {
    switch (ev.type) {
      case "status":
        break; // typing indicator already shown
      case "tool_call": {
        if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
        const card = buildToolCard(ev.data.name, ev.data.arguments || {});
        ctx.activity.appendChild(card);
        ctx.currentCard = { card, name: ev.data.name };
        scrollDown();
        break;
      }
      case "tool_result": {
        if (ctx.currentCard) {
          finishToolCard(ctx.currentCard.card, ev.data.summary, ev.data.name, ev.data.result);
          ctx.currentCard = null;
        }
        scrollDown();
        break;
      }
      case "reasoning_delta": {
        if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
        if (!ctx.reasoningBox) {
          ctx.reasoningBox = el("details", "reasoning");
          ctx.reasoningBox.innerHTML = '<summary>💭 Show reasoning</summary><div class="rbody"></div>';
          ctx.reasoningSlot.appendChild(ctx.reasoningBox);
        }
        ctx.reasoningText += ev.data;
        ctx.reasoningBox.querySelector(".rbody").textContent = ctx.reasoningText;
        scrollDown();
        break;
      }
      case "answer_delta": {
        if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
        ctx.answerText += ev.data;
        renderMarkdown(ctx.answer, ctx.answerText, { live: true });  // defer interactive build until done
        scrollDown();
        break;
      }
      case "message_done": {
        if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
        const finalText = ev.data || ctx.answerText;
        renderMarkdown(ctx.answer, finalText);
        if (ev.model) updateModelChip(ev.model);
        history.push({ role: "assistant", content: finalText });
        speak(finalText);
        scrollDown();
        break;
      }
      // backward-compat: a non-streamed single message
      case "message": {
        if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
        ctx.answerText = ev.data || "";
        renderMarkdown(ctx.answer, ctx.answerText);
        if (ev.model) updateModelChip(ev.model);
        history.push({ role: "assistant", content: ctx.answerText });
        scrollDown();
        break;
      }
      case "error": {
        if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
        ctx.answer.appendChild(el("div", "error-box", esc(ev.data)));
        scrollDown();
        break;
      }
      case "done":
        break;
    }
  }

  // ---------------- local session ----------------
  let activeChatId = null;

  async function authHeaders() {
    return {};
  }

  async function initAuth() {
    activeChatId = null;
    const historySection = $("#historySection");
    if (historySection) historySection.hidden = true;
    renderScanHistory();
  }

  function newChat() {
    activeChatId = null;
    history.length = 0;
    chat.innerHTML = "";
    if (welcome) { welcome.style.display = ""; chat.appendChild(welcome); }
  }

  // ---------------- mode (Assistant / Learn) ----------------
  const WELCOME = {
    assistant: {
      title: "Let's check your security.",
      sub: "Paste a website URL or ask a question. I'll run safe, non-destructive checks and explain any vulnerabilities in plain language — with exactly how to fix them.",
      chips: [
        ["Scan example.com and explain what's wrong in simple terms.", "Scan example.com"],
        ["Analyze my server's login log for brute-force attacks.", "Check for brute-force attacks"],
        ["What's the difference between HTTPS and HTTP?", "Explain HTTPS simply"],
      ],
    },
    study: {
      title: "Let's learn, together. 🎓",
      sub: "Ask me to teach you anything in security — I'll explain it step by step and back it with real research. No question is too basic.",
      chips: [
        ["Build me an interactive visual that shows how a brute-force attack races a lockout, with controls I can play with.", "Interactive: brute-force vs lockout"],
        ["Teach me how the TLS handshake works and embed an interactive animation of the steps.", "Interactive: TLS handshake"],
        ["Explain HTTPS and TLS like I'm completely new to it.", "Explain HTTPS & TLS"],
      ],
    },
  };

  function applyWelcome() {
    if (!welcome) return;
    const mark = welcome.querySelector(".welcome-mark");
    if (mark && !mark.dataset.built) { mark.innerHTML = talosMascot(); mark.dataset.built = "1"; }
    const w = WELCOME[mode];
    const h = welcome.querySelector("h2"); if (h) h.textContent = w.title;
    const p = welcome.querySelector("p"); if (p) p.textContent = w.sub;
    const chips = welcome.querySelector(".welcome-chips");
    if (chips) {
      chips.innerHTML = "";
      w.chips.forEach(([prompt, label]) => {
        const b = el("button", null, esc(label));
        b.dataset.prompt = prompt;
        b.addEventListener("click", () => send(prompt));
        chips.appendChild(b);
      });
    }
  }

  function setMode(m) {
    if (m === mode) return;
    mode = m;
    document.querySelectorAll(".mode-opt").forEach((b) =>
      b.classList.toggle("active", b.dataset.mode === m));
    document.body.classList.toggle("study-mode", m === "study");
    const t = $(".topbar-title");
    if (t) t.textContent = m === "study" ? "Learn with Talos" : "Security Assistant";
    input.placeholder = m === "study"
      ? "Ask me to teach you anything…"
      : "Ask anything, or paste a website URL to scan…";
    applyWelcome();
    newChat();
  }

  function selectMode(m) {
    document.querySelectorAll(".mode-opt").forEach((b) =>
      b.classList.toggle("active", b.dataset.mode === m));
    document.body.classList.toggle("research-view", m === "research");
    document.body.classList.toggle("tools-view", m === "tools");
    document.body.classList.toggle("library-view", m === "library");
    document.body.classList.toggle("arcade-view", m === "arcade");
    const t = $(".topbar-title");
    if (m === "research") {
      if (t) t.textContent = "Research papers";
      const hint = $("#rvHint");
      if (hint && !hint.dataset.mascot) { hint.insertAdjacentHTML("afterbegin", talosMascot()); hint.dataset.mascot = "1"; }
      const ri = $("#researchInput"); if (ri) ri.focus();
      return;
    }
    if (m === "tools") {
      if (t) t.textContent = "Security Tools";
      renderTools();
      return;
    }
    if (m === "library") {
      if (t) t.textContent = "Resource Library";
      renderLibrary();
      return;
    }
    if (m === "arcade") {
      if (t) t.textContent = "Talos Arcade";
      try { if (window.Arcade) window.Arcade.render(); } catch (e) { /* noop */ }
      return;
    }
    if (m !== mode) { setMode(m); }
    else if (t) { t.textContent = mode === "study" ? "Learn with Talos" : "Security Assistant"; }
  }

  // ---------------- security tools page ----------------
  let _toolSpecs = null;
  const _toolFilter = { cat: "all" };
  async function loadToolSpecs() {
    if (_toolSpecs) return _toolSpecs;
    try { _toolSpecs = (await (await fetch("/api/tools")).json()).tools || []; }
    catch (e) { _toolSpecs = []; }
    return _toolSpecs;
  }
  const CAT_META = {
    "Crypto & Encoding":     { c: "#2ee6c4", glow: "rgba(46,230,196,.4)",   ico: "🔑" },
    "Network & Recon":       { c: "#6d8bff", glow: "rgba(109,139,255,.42)", ico: "📡" },
    "Web App Testing":       { c: "#ff8a3d", glow: "rgba(255,138,61,.4)",   ico: "🐛" },
    "OSINT & Threat Intel":  { c: "#b08bff", glow: "rgba(176,139,255,.42)", ico: "🌐" },
    "Forensics & Analysis":  { c: "#ff6f9c", glow: "rgba(255,111,156,.4)",  ico: "🔬" },
    "Defensive / Blue-team": { c: "#36d399", glow: "rgba(54,211,153,.4)",   ico: "🛡️" },
  };
  function catMeta(cat) { return CAT_META[cat] || { c: "#8696b5", glow: "rgba(134,150,181,.3)", ico: "🧰" }; }
  function buddySVG() {
    return `<svg viewBox="0 0 48 48" fill="none" aria-hidden="true">
      <rect x="6" y="9" width="36" height="33" rx="13" fill="currentColor" opacity=".16"/>
      <rect x="6" y="9" width="36" height="33" rx="13" stroke="currentColor" stroke-width="2"/>
      <circle class="eye" cx="18" cy="24" r="4" fill="#e8eefb"/><circle cx="19" cy="25" r="1.7" fill="#070b16"/>
      <circle class="eye" cx="30" cy="24" r="4" fill="#e8eefb"/><circle cx="31" cy="25" r="1.7" fill="#070b16"/>
      <path d="M19 32 q5 4 10 0" stroke="currentColor" stroke-width="2.2" fill="none" stroke-linecap="round"/>
      <path d="M24 9 V4.5" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="24" cy="3.5" r="2" fill="currentColor"/>
    </svg>`;
  }
  function talosMascot() {
    return `<svg viewBox="0 0 76 76" fill="none" aria-hidden="true">
      <path d="M38 6 L64 15 V38 C64 56 52 66 38 71 C24 66 12 56 12 38 V15 Z" fill="#0e1525" stroke="#2ee6c4" stroke-width="2.5"/>
      <g class="blinker"><circle cx="30" cy="34" r="5.2" fill="#e8eefb"/><circle cx="31" cy="35" r="2.4" fill="#070b16"/></g>
      <g class="blinker"><circle cx="48" cy="34" r="5.2" fill="#e8eefb"/><circle cx="49" cy="35" r="2.4" fill="#070b16"/></g>
      <path d="M31 46 q7 7 14 0" stroke="#2ee6c4" stroke-width="2.6" fill="none" stroke-linecap="round"/>
      <circle cx="22" cy="44" r="3" fill="#ff8a3d" opacity=".55"/><circle cx="54" cy="44" r="3" fill="#ff8a3d" opacity=".55"/>
    </svg>`;
  }
  function tierBadge(t) {
    const map = { green: ["safe", "tier-green"], yellow: ["active", "tier-yellow"], edu: ["edu / CTF", "tier-edu"] };
    const v = map[t]; return v ? `<span class="tc-tier ${v[1]}">${v[0]}</span>` : "";
  }
  function toolInputHtml(spec, i, cls) {
    cls = cls || "tc-in";
    if (i.type === "textarea") return `<textarea class="${cls}" data-k="${esc(i.key)}" rows="2" placeholder="${esc(i.placeholder || i.label || "")}"></textarea>`;
    if (i.type === "select") return `<select class="${cls}" data-k="${esc(i.key)}">${(i.options || []).map((o) => `<option>${esc(o)}</option>`).join("")}</select>`;
    return `<input class="${cls}" data-k="${esc(i.key)}" type="${i.type === "number" ? "number" : "text"}" placeholder="${esc(i.placeholder || i.label || "")}"/>`;
  }
  function toolCard(spec) {
    const card = el("div", "tool-card2");
    card.dataset.name = (spec.label + " " + spec.description + " " + spec.name).toLowerCase();
    card.dataset.cat = spec.category;
    const m = catMeta(spec.category);
    card.style.setProperty("--cat", m.c);
    card.style.setProperty("--catglow", m.glow);
    card.innerHTML = `<div class="tc-head">
        <div class="tc-avatar">${buddySVG()}</div>
        <div class="tc-headtext"><b>${esc(spec.label)}</b></div>
        ${tierBadge(spec.tier)}
      </div>
      <p class="tc-desc">${esc(spec.description)}</p>
      <div class="tc-open">Open tool <span>▸</span></div>`;
    card.tabIndex = 0;
    card.setAttribute("role", "button");
    card.setAttribute("aria-label", "Open " + spec.label);
    const open = () => openToolInfo(spec);
    card.addEventListener("click", open);
    card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    return card;
  }
  async function runTool(spec, card) {
    const btn = card.querySelector(".tc-run"), out = card.querySelector(".tc-result");
    const args = {};
    card.querySelectorAll(".tc-in").forEach((e) => { args[e.dataset.k] = (e.type === "number") ? Number(e.value) : e.value; });
    const oldNb = card.querySelector(".tc-needbin"); if (oldNb) oldNb.remove();
    btn.disabled = true; btn.textContent = "Running…";
    card.classList.add("running");
    out.hidden = true; out.className = "tc-result";
    const loading = el("div", "tc-loading");
    loading.innerHTML = `<div class="tc-dots"><i></i><i></i><i></i></div><span>working…</span>`;
    out.parentNode.insertBefore(loading, out);
    try {
      const d = await (await fetch("/api/tools/run", { method: "POST", headers: { "Content-Type": "application/json", ...(await authHeaders()) }, body: JSON.stringify({ name: spec.name, args }) })).json();
      const res = d.result !== undefined ? d.result : d;
      if (res && res.needs_binary) {
        const nb = el("div", "tc-needbin");
        nb.innerHTML = `<span style="flex:0 0 auto">🧩</span><span>Needs the <b>${esc(res.needs_binary)}</b> binary installed — see <span style="opacity:.85">INSTALL_BINARIES.md</span>.</span>`;
        out.parentNode.insertBefore(nb, out);
      } else {
        out.textContent = JSON.stringify(res, null, 2);
        if (!(res && res.error)) out.classList.add("ok");
        out.hidden = false;
      }
    } catch (e) { out.textContent = "Error: " + e.message; out.hidden = false; }
    finally {
      const l = card.querySelector(".tc-loading"); if (l) l.remove();
      card.classList.remove("running");
      btn.disabled = false; btn.textContent = "▶ Run";
    }
  }

  // ---------- tool info modal: animated "how it works" ----------
  function _sceneTransform(inL, coreL, outL) {
    return `<svg viewBox="0 0 360 200" preserveAspectRatio="xMidYMid meet">
      <rect x="26" y="80" width="86" height="42" rx="11" fill="none" stroke="currentColor" stroke-opacity=".55"/>
      <text x="69" y="106" text-anchor="middle" fill="#e8eefb" font-family="monospace" font-size="14">${inL}</text>
      <line x1="114" y1="101" x2="244" y2="101" stroke="currentColor" stroke-opacity=".22" stroke-dasharray="3 6"/>
      <g class="s-flow"><circle cx="118" cy="101" r="3.3" fill="currentColor"/></g>
      <g class="s-flow" style="animation-delay:.63s"><circle cx="118" cy="101" r="3.3" fill="currentColor"/></g>
      <g class="s-flow" style="animation-delay:1.26s"><circle cx="118" cy="101" r="3.3" fill="currentColor"/></g>
      <g class="s-spin" style="transform-origin:180px 101px"><circle cx="180" cy="101" r="17" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="7 7"/></g>
      <circle cx="180" cy="101" r="6" fill="currentColor" class="s-pulse" style="transform-origin:180px 101px"/>
      <text x="180" y="148" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="9" letter-spacing="1">${coreL}</text>
      <rect x="248" y="80" width="86" height="42" rx="11" fill="currentColor" fill-opacity=".13" stroke="currentColor"/>
      <text x="291" y="106" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="12">${outL}</text></svg>`;
  }
  function _sceneHash() {
    return `<svg viewBox="0 0 360 200">
      <rect x="24" y="82" width="80" height="38" rx="10" fill="none" stroke="currentColor" stroke-opacity=".55"/><text x="64" y="106" text-anchor="middle" fill="#e8eefb" font-family="monospace" font-size="12">data</text>
      <g class="s-flow"><circle cx="108" cy="101" r="3.2" fill="currentColor"/></g>
      <g class="s-spin" style="transform-origin:180px 101px"><circle cx="180" cy="101" r="22" fill="none" stroke="currentColor" stroke-width="2.4" stroke-dasharray="9 8"/></g>
      <text x="180" y="105" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="13">#</text>
      ${[0,1,2,3,4,5].map(i=>`<rect x="${236+i*16}" y="93" width="12" height="16" rx="2" fill="currentColor" fill-opacity=".2" stroke="currentColor" class="s-rise" style="animation-delay:${.5+i*.12}s"/>`).join('')}
      <text x="280" y="128" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="8" letter-spacing="1">DIGEST</text></svg>`;
  }
  function _sceneScan() {
    const ports=[22,80,443,3306,8080];
    const rows=ports.map((p,i)=>{const y=44+i*30,open=i%2===0;return `<text x="44" y="${y+4}" text-anchor="end" fill="#8696b5" font-family="monospace" font-size="11">:${p}</text><rect x="56" y="${y-10}" width="244" height="20" rx="5" fill="currentColor" fill-opacity=".05"/><text x="292" y="${y+4}" text-anchor="end" fill="${open?'currentColor':'#5e6f90'}" font-family="monospace" font-size="9">${open?'OPEN':'····'}</text><circle cx="70" cy="${y}" r="4" fill="${open?'currentColor':'#39507a'}" class="${open?'s-blink':''}" style="${open?`animation-delay:${i*.2}s`:''}"/>`;}).join('');
    return `<svg viewBox="0 0 360 200">${rows}<g class="s-sweepX"><rect x="56" y="28" width="3" height="150" fill="currentColor" fill-opacity=".85"/></g></svg>`;
  }
  function _sceneDNS() {
    const recs=['A','MX','NS','TXT'];
    const chips=recs.map((r,i)=>{const ang=(-52+i*35)*Math.PI/180,cx=180+Math.cos(ang)*118,cy=100+Math.sin(ang)*64;return `<line x1="180" y1="100" x2="${cx.toFixed(0)}" y2="${cy.toFixed(0)}" stroke="currentColor" stroke-opacity=".3" class="s-draw" style="animation-delay:${i*.2}s"/><g class="s-rise" style="animation-delay:${(.3+i*.2).toFixed(2)}s"><rect x="${(cx-20).toFixed(0)}" y="${(cy-12).toFixed(0)}" width="40" height="22" rx="7" fill="currentColor" fill-opacity=".14" stroke="currentColor"/><text x="${cx.toFixed(0)}" y="${(cy+4).toFixed(0)}" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="10">${r}</text></g>`;}).join('');
    return `<svg viewBox="0 0 360 200">${chips}<circle cx="180" cy="100" r="22" fill="currentColor" fill-opacity=".16" stroke="currentColor" class="s-pulse" style="transform-origin:180px 100px"/><text x="180" y="104" text-anchor="middle" fill="#e8eefb" font-family="monospace" font-size="10">DNS</text></svg>`;
  }
  function _sceneHops() {
    const nodes=[44,134,224,314];
    const ns=nodes.map((x,i)=>`<circle cx="${x}" cy="100" r="13" fill="currentColor" fill-opacity=".12" stroke="currentColor"/><text x="${x}" y="104" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="8">${i===0?'YOU':i===nodes.length-1?'DST':'R'+i}</text>`).join('');
    const lines=nodes.slice(0,-1).map((x,i)=>`<line x1="${x+13}" y1="100" x2="${nodes[i+1]-13}" y2="100" stroke="currentColor" stroke-opacity=".25" stroke-dasharray="3 5"/>`).join('');
    return `<svg viewBox="0 0 360 200">${lines}${ns}<g class="s-sweepX"><circle cx="44" cy="100" r="5" fill="currentColor"/></g></svg>`;
  }
  function _sceneTLS() {
    return `<svg viewBox="0 0 360 200">
      <rect x="120" y="58" width="120" height="86" rx="12" fill="currentColor" fill-opacity=".07" stroke="currentColor"/>
      <text x="180" y="84" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="9" letter-spacing="1">CERTIFICATE</text>
      <line x1="135" y1="100" x2="225" y2="100" stroke="currentColor" stroke-opacity=".4"/><line x1="135" y1="113" x2="205" y2="113" stroke="currentColor" stroke-opacity=".22"/><line x1="135" y1="126" x2="222" y2="126" stroke="currentColor" stroke-opacity=".22"/>
      <g class="s-sweepY"><rect x="120" y="58" width="120" height="2.5" fill="currentColor"/></g>
      <g transform="translate(180,44)"><rect x="-11" y="-2" width="22" height="16" rx="3" fill="currentColor"/><path d="M-6 -2 v-5 a6 6 0 0 1 12 0 v5" fill="none" stroke="currentColor" stroke-width="2.4"/></g>
      <circle cx="252" cy="134" r="13" fill="#0c1326" stroke="#36d399" class="s-rise" style="animation-delay:.9s"/><path d="M246 134 l4 4 l8 -9" stroke="#36d399" stroke-width="2.6" fill="none" class="s-rise" style="animation-delay:1s"/></svg>`;
  }
  function _sceneWeb() {
    return `<svg viewBox="0 0 360 200">
      <rect x="24" y="80" width="64" height="42" rx="9" fill="currentColor" fill-opacity=".1" stroke="currentColor"/><text x="56" y="105" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="9">CLIENT</text>
      <rect x="272" y="80" width="64" height="42" rx="9" fill="currentColor" fill-opacity=".1" stroke="currentColor"/><text x="304" y="105" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="9">SERVER</text>
      <line x1="90" y1="92" x2="270" y2="92" stroke="currentColor" stroke-opacity=".2" stroke-dasharray="3 5"/><line x1="90" y1="110" x2="270" y2="110" stroke="currentColor" stroke-opacity=".2" stroke-dasharray="3 5"/>
      <text x="180" y="86" text-anchor="middle" fill="#8696b5" font-family="monospace" font-size="8">GET /</text>
      <g class="s-flow"><rect x="92" y="88" width="14" height="8" rx="2" fill="currentColor"/></g>
      <g class="s-flow" style="animation-direction:reverse;animation-delay:.7s"><rect x="92" y="106" width="14" height="8" rx="2" fill="currentColor"/></g>
      <g class="s-rise" style="animation-delay:1.1s"><rect x="118" y="140" width="124" height="22" rx="6" fill="#ff8a3d" fill-opacity=".14" stroke="#ff8a3d"/><text x="180" y="155" text-anchor="middle" fill="#ff8a3d" font-family="monospace" font-size="9">&#9888; HEADER MISSING</text></g></svg>`;
  }
  function _sceneShield() {
    const atks=[0,1,2].map(i=>`<g style="animation:tk-deflect 2.2s ease-in infinite;animation-delay:${i*.6}s"><rect x="118" y="${92+i*16}" width="13" height="9" rx="2" fill="#ff4d6a"/></g>`).join('');
    return `<svg viewBox="0 0 360 200">${atks}<g class="s-pulse" style="transform-origin:248px 100px"><path d="M248 54 l40 14 v34 c0 28 -18 42 -40 50 c-22 -8 -40 -22 -40 -50 V68 Z" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="2"/></g><path d="M234 100 l9 9 l20 -22" stroke="currentColor" stroke-width="3" fill="none"/><text x="248" y="150" text-anchor="middle" fill="currentColor" font-family="monospace" font-size="9" letter-spacing="1">BLOCKED</text></svg>`;
  }
  function _sceneMagnify() {
    const dots=[]; for(let i=0;i<5;i++)for(let j=0;j<3;j++){const x=72+i*48,y=66+j*36;dots.push(`<circle cx="${x}" cy="${y}" r="4" fill="currentColor" fill-opacity=".3" class="s-blink" style="animation-delay:${((i+j)*.18).toFixed(2)}s"/>`);}
    return `<svg viewBox="0 0 360 200">${dots.join('')}<g class="s-sweepX"><circle cx="62" cy="100" r="26" fill="none" stroke="currentColor" stroke-width="2.5"/><line x1="82" y1="120" x2="98" y2="136" stroke="currentColor" stroke-width="3.5" stroke-linecap="round"/></g></svg>`;
  }
  // SVG primitives for building per-tool scenes
  const SC = {
    box:(x,y,w,h,t,o={})=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${o.r||9}" fill="${o.c||'currentColor'}" fill-opacity="${o.f??.08}" stroke="${o.c||'currentColor'}"${o.dash?` stroke-dasharray="${o.dash}"`:''}/>`+(t!=null?`<text x="${x+w/2}" y="${y+h/2+4}" text-anchor="middle" fill="${o.tc||'#dbe4f7'}" font-family="monospace" font-size="${o.fs||11}">${t}</text>`:''),
    chip:(x,y,t,d=0,c='currentColor')=>{const w=Math.round(String(t).length*6.6+16);return `<g class="s-rise" style="animation-delay:${d}s"><rect x="${x}" y="${y}" width="${w}" height="20" rx="6" fill="${c}" fill-opacity=".14" stroke="${c}"/><text x="${x+w/2}" y="${y+14}" text-anchor="middle" fill="${c}" font-family="monospace" font-size="10">${t}</text></g>`;},
    link:(x1,y1,x2,y2,o={})=>`<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${o.c||'currentColor'}" stroke-opacity="${o.o??.25}"${o.solid?'':` stroke-dasharray="${o.dash||'3 5'}"`}${o.cls?` class="${o.cls}"`:''}/>`,
    arrow:(x1,x2,y,o={})=>SC.link(x1,y,x2,y,o)+`<path d="M${x2-6} ${y-4} L${x2} ${y} L${x2-6} ${y+4}" fill="${o.c||'currentColor'}"/>`,
    flow:(x,y,d=0)=>`<g class="s-flow" style="animation-delay:${d}s"><circle cx="${x}" cy="${y}" r="3.2" fill="currentColor"/></g>`,
    bar:(x,y,w,h,d=0,c='currentColor',f=.7)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="2" fill="${c}" fill-opacity="${f}" class="s-grow" style="transform-origin:${x}px ${y+h}px;animation-delay:${d}s"/>`,
    node:(cx,cy,r,t,o={})=>`<circle cx="${cx}" cy="${cy}" r="${r}" fill="${o.c||'currentColor'}" fill-opacity="${o.f??.14}" stroke="${o.c||'currentColor'}"${o.cls?` class="${o.cls}" style="transform-origin:${cx}px ${cy}px"`:''}/>`+(t!=null?`<text x="${cx}" y="${cy+4}" text-anchor="middle" fill="${o.tc||'#dbe4f7'}" font-family="monospace" font-size="${o.fs||10}">${t}</text>`:''),
    txt:(x,y,t,o={})=>`<text x="${x}" y="${y}"${o.a?` text-anchor="${o.a}"`:''} fill="${o.c||'#8696b5'}" font-family="${o.ff||'monospace'}" font-size="${o.fs||10}"${o.ls?` letter-spacing="${o.ls}"`:''}>${t}</text>`,
    svg:b=>`<svg viewBox="0 0 360 200" preserveAspectRatio="xMidYMid meet">${b}</svg>`,
  };
  const _G="#36d399", _R="#ff4d6a", _Y="#ffce3d", _O="#ff8a3d";
  const _pipe=(inT,coreT,outT)=>SC.box(22,80,82,40,inT,{f:.04})+SC.link(106,100,236,100)+SC.flow(108,100,0)+SC.flow(108,100,.63)+SC.flow(108,100,1.26)+`<g class="s-spin" style="transform-origin:171px 100px"><circle cx="171" cy="100" r="16" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="6 6"/></g>`+SC.txt(171,140,coreT,{a:"middle",c:"currentColor",ls:1})+SC.box(238,80,98,40,outT,{f:.16});

  const SCENE_BY_NAME = {
    // ---------- Crypto & Encoding ----------
    multi_encoder: () => ["TEXT → ENCODE → OUT", _pipe("Hi","BASE64","SGk=")],
    multi_decoder: () => ["DETECT → DECODE", SC.box(20,80,94,40,"SGk=",{f:.04})+SC.arrow(118,150,100)+`<g class="s-flash" style="animation-delay:0s">${SC.box(150,70,44,15,"b64",{f:.2,fs:9,r:5})}</g><g class="s-flash" style="animation-delay:.3s">${SC.box(150,90,44,15,"hex",{f:.12,fs:9,r:5})}</g><g class="s-flash" style="animation-delay:.6s">${SC.box(150,110,44,15,"url",{f:.12,fs:9,r:5})}</g>`+SC.arrow(200,238,100)+SC.box(242,80,80,40,"Hi",{f:.16})],
    caesar_cipher: () => ["SHIFT EACH LETTER +N", SC.txt(40,72,"A B C D E",{c:"#8696b5",fs:20,ff:"monospace"})+`<g class="s-slide">${SC.txt(40,150,"D E F G H",{c:"currentColor",fs:20})}</g>`+SC.arrow(60,300,108,{o:.3})+SC.txt(180,128,"+3 shift",{a:"middle",c:"currentColor",fs:11})],
    rot_n: () => ["ROTATION WHEEL", SC.node(180,100,46,null,{f:.05,cls:"s-spin"})+`<g class="s-spin" style="transform-origin:180px 100px">${SC.txt(180,66,"A",{a:"middle",c:"currentColor",fs:14})}${SC.txt(180,142,"N",{a:"middle",c:"currentColor",fs:14})}</g>`+SC.node(180,100,7,null,{f:.9})+SC.txt(180,178,"A ⇄ N (ROT13)",{a:"middle",fs:10})],
    vigenere_cipher: () => ["TEXT ⊕ KEY", SC.txt(30,70,"H E L L O",{c:"#8696b5",fs:16})+SC.txt(30,98,"K E Y K E",{c:_Y,fs:16})+SC.link(28,112,170,112,{o:.3,solid:1})+SC.txt(30,140,"R I J V S",{c:"currentColor",fs:16})+SC.txt(250,90,"text",{c:"#8696b5"})+SC.txt(250,110,"+ key",{c:_Y})+SC.txt(250,140,"= cipher",{c:"currentColor"})],
    atbash: () => ["MIRROR ALPHABET", SC.txt(40,80,"A B C D E",{c:"#8696b5",fs:18})+SC.txt(40,140,"Z Y X W V",{c:"currentColor",fs:18})+`<g class="s-pulse" style="transform-origin:180px 110px">`+SC.arrow(180,180,95,{o:.5})+SC.arrow(180,180,125,{o:.5})+`</g>`+SC.txt(250,113,"A↔Z",{c:"currentColor",fs:13})],
    rail_fence: () => ["ZIG-ZAG RAILS", `<path d="M30 70 L70 130 L110 70 L150 130 L190 70 L230 130 L270 70 L310 130" fill="none" stroke="currentColor" stroke-opacity=".4" class="s-draw"/>`+[70,110,150,190,230,270,310].map((x,i)=>`<circle cx="${x}" cy="${i%2?130:70}" r="5" fill="currentColor" class="s-rise" style="animation-delay:${i*.12}s"/>`).join("")+SC.txt(180,175,"write down, read across",{a:"middle",fs:10})],
    xor_bruteforce: () => ["TRY 256 KEYS", `<g class="s-spin" style="transform-origin:90px 100px">`+SC.node(90,100,30,null,{f:.06})+`</g>`+SC.txt(90,104,"0x??",{a:"middle",c:_Y,fs:12})+SC.arrow(124,210,100)+SC.box(214,82,128,18,"·#@!x9$kq",{f:.05,fs:10,r:5})+SC.box(214,108,128,18,"the secret",{f:.16,c:_G,fs:10,r:5})+SC.txt(278,138,"key 0x42 ✓",{a:"middle",c:_G,fs:10})],
    xor_cipher: () => ["BYTE ⊕ KEY = OUT", SC.box(40,82,54,36,"48",{f:.05})+SC.txt(108,108,"⊕",{a:"middle",c:"currentColor",fs:20})+SC.box(124,82,54,36,"2A",{f:.05,c:_Y,tc:_Y})+SC.txt(196,108,"=",{a:"middle",c:"#8696b5",fs:20})+SC.box(214,82,54,36,"62",{f:.18})+`<g class="s-flow"><circle cx="284" cy="100" r="3.2" fill="currentColor"/></g>`+SC.txt(180,150,"data XOR repeating key",{a:"middle",fs:10})],
    cipher_identifier: () => ["FINGERPRINT", SC.box(24,84,96,32,"a1b2c3...",{f:.04,fs:10})+SC.arrow(124,158,100)+SC.chip(168,66,"HEX 80%",0,_G)+SC.chip(168,90,"BASE64 40%",.3,_Y)+SC.chip(168,114,"ROT13 10%",.6,"#8696b5")],
    frequency_analysis: () => ["LETTER FREQUENCY", [["E",70,_G],["T",54],["A",46],["O",40],["I",34],["N",30],["S",26],["H",22]].map((d,i)=>SC.bar(40+i*38,150-d[1],22,d[1],i*.09,d[2]||"currentColor")+SC.txt(51+i*38,168,d[0],{a:"middle"})).join("")],
    hash_everything: () => ["DATA → DIGESTS", SC.box(20,84,72,32,"data",{f:.04})+SC.arrow(96,140,100)+`<g class="s-spin" style="transform-origin:160px 100px"><circle cx="160" cy="100" r="18" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="8 7"/></g>`+SC.txt(160,104,"#",{a:"middle",c:"currentColor",fs:13})+["md5","sha1","sha256","sha512"].map((h,i)=>SC.chip(216,58+i*30,h,.4+i*.12)).join("")],
    crc32_tool: () => ["CHECKSUM REGISTER", [0,1,2,3,4,5,6,7].map(i=>SC.box(28+i*34,80,28,28,i%2?"1":"0",{f:.05,fs:11})).join("")+`<g class="s-flow"><circle cx="30" cy="94" r="3.2" fill="currentColor"/></g>`+SC.arrow(308,338,94)+SC.txt(180,150,"shift + XOR → CRC-32",{a:"middle",fs:10})+SC.box(120,124,120,22,"0x9B2F4C1A",{f:.16,fs:11})],
    hmac_tool: () => ["MESSAGE + KEY → TAG", SC.box(24,70,70,28,"message",{f:.04,fs:9})+SC.box(24,104,70,28,"secret",{f:.05,c:_Y,tc:_Y,fs:9})+SC.arrow(98,150,86)+SC.arrow(98,150,118)+SC.node(176,102,22,"H",{f:.1,cls:"s-pulse"})+SC.arrow(200,250,102)+SC.box(254,86,86,32,"tag ✓",{f:.16,c:_G,tc:_G})],
    aes_demo: () => ["ENCRYPT WITH KEY", SC.box(20,82,68,36,"plain",{f:.04})+SC.arrow(92,128,100)+`<g class="s-pulse" style="transform-origin:160px 100px"><rect x="146" y="92" width="28" height="22" rx="3" fill="currentColor"/><path d="M152 92 v-6 a8 8 0 0 1 16 0 v6" fill="none" stroke="currentColor" stroke-width="2.4"/></g>`+SC.arrow(196,228,100)+[0,1,2,3].map(i=>SC.box(232+i*26,84,22,32,null,{f:.16,r:3})+`<g class="s-rise" style="animation-delay:${.4+i*.12}s"></g>`).join("")+SC.txt(180,150,"AES-128 blocks",{a:"middle",fs:10})],
    totp_tool: () => ["TIME-BASED CODE", `<circle cx="180" cy="96" r="42" fill="none" stroke="currentColor" stroke-opacity=".15" stroke-width="5"/><circle cx="180" cy="96" r="42" fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="round" class="s-count" transform="rotate(-90 180 96)"/>`+SC.txt(180,103,"840 271",{a:"middle",c:"currentColor",fs:20})+SC.txt(180,168,"refreshes every 30s",{a:"middle",fs:10})],
    // ---------- Network & Recon ----------
    port_scanner: () => ["PROBE PORTS", _scanBody([22,80,443,3306,8080])],
    masscan_scan: () => ["FAST PORT SWEEP", [22,80,443,21,25,3389,8080,53,110,143].map((p,i)=>{const x=40+(i%5)*64,y=70+Math.floor(i/5)*44,open=i%3===0;return SC.box(x,y,52,30,":"+p,{f:open?.18:.04,c:open?"currentColor":"#39507a",fs:10})+(open?`<circle cx="${x+44}" cy="${y+8}" r="3" fill="currentColor" class="s-flash" style="animation-delay:${i*.08}s"/>`:"");}).join("")+SC.txt(180,180,"thousands of ports / sec",{a:"middle",fs:10})],
    banner_grabber: () => ["READ SERVICE BANNER", SC.box(20,84,64,32,"you",{f:.06})+SC.arrow(86,272,80,{o:.3})+SC.box(276,84,64,32,":22",{f:.1})+`<g class="s-flow" style="animation-direction:reverse"><rect x="100" y="106" width="14" height="8" rx="2" fill="currentColor"/></g>`+SC.box(96,128,168,30,"SSH-2.0-OpenSSH_8.9",{f:.05,fs:9.5})],
    dns_enum: () => ["DNS RECORDS BURST", _dnsBody(["A","AAAA","MX","NS","TXT"])],
    reverse_dns: () => ["IP → HOSTNAME", SC.box(24,84,92,34,"1.2.3.4",{f:.06})+SC.arrow(214,120,101,{o:.4})+SC.txt(180,90,"◂ PTR ◂",{a:"middle",c:"currentColor",fs:11})+SC.box(220,84,118,34,"host.example.com",{f:.16,fs:9.5})],
    whois_lookup: () => ["REGISTRY RECORD", SC.node(64,100,24,"dom",{f:.1})+SC.arrow(90,140,100)+SC.box(150,52,188,96,null,{f:.05})+SC.txt(164,76,"registrar: NameCo",{c:"currentColor"})+SC.txt(164,98,"created: 2014-03-09")+SC.txt(164,120,"expires: 2027-03-09")+SC.txt(164,140,"status: clientHold",{c:_Y})],
    ip_whois: () => ["IP NETBLOCK", SC.node(64,100,24,"IP",{f:.1})+SC.arrow(90,140,100)+SC.box(150,56,188,90,null,{f:.05})+SC.txt(164,80,"org: Cloudflare",{c:"currentColor"})+SC.txt(164,102,"range: 1.1.1.0/24")+SC.txt(164,124,"country: US")],
    asn_lookup: () => ["AUTONOMOUS SYSTEM", SC.box(20,86,70,30,"IP",{f:.06})+SC.arrow(94,140,101)+SC.node(180,100,30,"AS13335",{f:.12,fs:9,cls:"s-pulse"})+["1.1.1.0/24","104.16.0.0/12"].map((p,i)=>SC.chip(232,76+i*32,p,.4+i*.2)).join("")],
    subdomain_enum: () => ["DISCOVER SUBDOMAINS", SC.node(70,100,22,"●",{f:.12})+SC.txt(70,128,"example.com",{a:"middle",fs:9})+["www","api","mail","dev"].map((s,i)=>{const y=46+i*36;return SC.link(92,100,160,y,{o:.3,cls:"s-draw"})+SC.chip(168,y-10,s+".example.com",.3+i*.2);}).join("")],
    ssl_tls_info: () => ["TLS HANDSHAKE", SC.box(20,84,66,32,"client",{f:.06})+SC.box(274,84,66,32,"server",{f:.06})+SC.txt(180,74,"ClientHello →",{a:"middle",fs:9})+`<g class="s-flow"><rect x="92" y="86" width="14" height="7" rx="2" fill="currentColor"/></g>`+SC.txt(180,128,"← Cert + cipher",{a:"middle",fs:9})+`<g class="s-flow" style="animation-direction:reverse;animation-delay:.6s"><rect x="92" y="120" width="14" height="7" rx="2" fill="currentColor"/></g>`+SC.node(180,160,12,"🔒",{f:.0,fs:12})],
    mac_vendor: () => ["OUI → VENDOR", SC.box(18,84,128,32,"00:1A:2B:..",{f:.05,fs:10})+SC.arrow(150,196,100)+SC.node(232,100,22,"OUI",{f:.12,cls:"s-pulse"})+SC.arrow(256,290,100)+SC.box(286,84,56,32,"Cisco",{f:.16,fs:10})],
    http_headers_grab: () => ["FETCH HEADERS", SC.txt(24,70,"GET /",{c:"currentColor"})+SC.arrow(70,260,66,{o:.3})+["Server: nginx","Content-Type","X-Frame-Options","Set-Cookie"].map((h,i)=>SC.box(150,82+i*26,190,20,h,{f:.05,fs:9,r:5})+`<g class="s-rise" style="animation-delay:${i*.15}s"></g>`).join("")],
    nmap_scan: () => ["PORT / SERVICE SCAN", _scanBody([22,80,443,3306,8080])],
    traceroute: () => ["TRACE HOPS", _hopBody()],
    ping_host: () => ["ECHO REQUEST / REPLY", SC.box(20,84,64,32,"you",{f:.06})+SC.box(276,84,64,32,"host",{f:.06})+`<g class="s-hop"><circle cx="92" cy="92" r="5" fill="currentColor"/></g>`+SC.txt(180,80,"echo →",{a:"middle",fs:9})+`<g class="s-hop" style="animation-direction:reverse;animation-delay:.7s"><circle cx="240" cy="112" r="5" fill="${_G}"/></g>`+SC.txt(180,124,"← reply 12ms",{a:"middle",fs:9,c:_G})],
    nslookup_dns: () => ["RESOLVE NAME", SC.box(18,84,84,32,"example.com",{f:.05,fs:9})+SC.arrow(106,150,100)+SC.node(180,100,24,"DNS",{f:.12,cls:"s-pulse",fs:9})+SC.arrow(206,250,100)+SC.box(254,84,86,32,"93.184.x.x",{f:.16,fs:9})],
    arp_neighbors: () => ["LOCAL ARP TABLE", [["192.168.0.1","aa:bb:..:01"],["192.168.0.5","aa:bb:..:42"],["192.168.0.9","aa:bb:..:7f"]].map((r,i)=>{const y=64+i*36;return `<g class="s-rise" style="animation-delay:${i*.2}s">`+SC.box(40,y,130,26,r[0],{f:.05,fs:9.5})+SC.txt(178,y+17,"⇄",{c:"currentColor",fs:13})+SC.box(196,y,130,26,r[1],{f:.05,fs:9.5})+`</g>`;}).join("")],
    openssl_cert: () => ["INSPECT CERT CHAIN", _tlsBody()],
    yara_scan: () => ["RULE PATTERN MATCH", SC.box(20,52,150,96,null,{f:.04})+["...benign data...","evil_marker_x90","...more bytes..."].map((l,i)=>SC.txt(32,76+i*24,l,{c:i===1?_R:"#6f7fa0",fs:9.5})).join("")+`<g class="s-sweepY"><rect x="20" y="52" width="150" height="2.5" fill="currentColor"/></g>`+SC.arrow(176,212,100)+SC.box(216,84,124,32,"⚑ MATCH: evil",{f:.16,c:_R,tc:_R,fs:10})],
    nikto_scan: () => ["WEB SERVER CHECKS", ["/admin exposed","outdated server","missing headers","dir listing"].map((c,i)=>{const y=58+i*32;return `<g class="s-rise" style="animation-delay:${i*.25}s">`+SC.node(48,y+8,8,(i<3?"!":"✓"),{c:i<3?_O:_G,f:.18,fs:9})+SC.txt(66,y+12,c,{c:"#cdd7ee",fs:10})+`</g>`;}).join("")],
    sslscan_audit: () => ["CIPHER AUDIT", [["TLS1.3 AES-GCM",_G,58],["TLS1.2 CHACHA",_G,50],["TLS1.0 legacy",_Y,30],["RC4 weak",_R,18]].map((d,i)=>SC.bar(50+i*72,150-d[2],40,d[2],i*.12,d[1])+SC.txt(70+i*72,168,String(d[0]).split(" ")[0],{a:"middle",fs:8})).join("")],
    // ---------- Web App Testing ----------
    security_header_grader: () => ["HEADER GRADE", [["CSP","✓",_G],["HSTS","✓",_G],["X-Frame","✓",_G],["Referrer","✗",_R],["Permissions","✗",_R]].map((h,i)=>{const y=52+i*28;return `<g class="s-rise" style="animation-delay:${i*.12}s">`+SC.box(60,y,180,22,null,{f:.04,r:6})+SC.txt(72,y+15,h[0],{c:"#cdd7ee",fs:10})+SC.txt(228,y+15,h[1],{a:"end",c:h[2],fs:12})+`</g>`;}).join("")+SC.node(300,100,26,"B+",{f:.16,fs:16})],
    cookie_analyzer: () => ["COOKIE FLAGS", SC.node(80,100,30,"🍪",{f:.0,fs:24})+["HttpOnly ✓","Secure ✓","SameSite ✗"].map((f,i)=>SC.chip(160,62+i*30,f,.3+i*.2,f.includes("✗")?_R:_G)).join("")],
    cors_check: () => ["CROSS-ORIGIN POLICY", SC.box(18,84,80,32,"evil.com",{f:.06,c:_O,tc:_O,fs:9})+SC.arrow(102,240,100,{o:.35})+SC.box(248,84,92,32,"api.site",{f:.06,fs:9})+SC.box(96,128,168,26,"ACAO: * ⚠",{f:.1,c:_R,tc:_R,fs:10})],
    http_methods_check: () => ["ALLOWED METHODS", SC.txt(30,72,"OPTIONS →",{c:"currentColor"})+["GET","POST","PUT","DELETE","TRACE"].map((m,i)=>SC.chip(40+i*62,96,m,.15*i,m==="TRACE"||m==="DELETE"?_O:_G)).join("")+SC.txt(180,160,"PUT/DELETE/TRACE = risky",{a:"middle",fs:10})],
    waf_detector: () => ["WAF FINGERPRINT", SC.box(20,84,64,32,"req",{f:.06})+SC.flow(96,100,0)+`<rect x="150" y="46" width="14" height="108" rx="3" fill="currentColor" fill-opacity=".2" class="s-pulse" style="transform-origin:157px 100px"/>`+SC.txt(157,170,"WALL",{a:"middle",fs:9})+SC.arrow(176,260,100,{o:.3})+SC.box(258,84,82,32,"Cloudflare",{f:.16,fs:9})],
    tech_detector: () => ["TECH STACK", SC.box(24,60,80,80,null,{f:.04})+SC.txt(64,104,"</>",{a:"middle",c:"currentColor",fs:18})+["nginx","React","PHP","jQuery"].map((t,i)=>SC.chip(150,52+i*26,t,.2*i)).join("")],
    robots_sitemap: () => ["robots.txt + SITEMAP", SC.box(24,56,120,90,null,{f:.04})+SC.txt(36,80,"User-agent: *",{fs:9})+SC.txt(36,100,"Disallow: /admin",{c:_O,fs:9})+SC.txt(36,120,"Sitemap: /sm.xml",{fs:9})+["/","/blog","/shop"].map((u,i)=>SC.chip(200,56+i*32,u,.3+i*.2)).join("")],
    open_redirect_check: () => ["REDIRECT FOLLOW", SC.box(16,84,118,32,"?url=evil.com",{f:.06,fs:9})+SC.arrow(138,196,100,{o:.35})+SC.node(224,100,22,"302",{f:.12,c:_O,tc:_O,cls:"s-pulse"})+SC.arrow(248,300,100,{c:_R,o:.5})+SC.box(296,84,46,32,"evil",{f:.14,c:_R,tc:_R,fs:9})],
    graphql_introspection: () => ["SCHEMA INTROSPECT", SC.node(64,100,22,"{}",{f:.12})+["Query","Mutation","User","Secret"].map((f,i)=>{const y=46+i*36;return SC.link(86,100,150,y,{o:.3,cls:"s-draw"})+SC.chip(158,y-10,f,.2+i*.2,f==="Secret"?_O:"currentColor");}).join("")],
    sri_check: () => ["INTEGRITY HASH", SC.box(20,76,150,30,"<script src=cdn>",{f:.05,fs:9})+SC.box(20,112,150,26,"integrity=sha384",{f:.05,fs:9,c:_G,tc:_G})+SC.arrow(176,228,108,{o:.35})+SC.node(264,108,24,"✓",{f:.16,c:_G,tc:_G,fs:16,cls:"s-pulse"})],
    admin_finder: () => ["PROBE ADMIN PATHS", ["/admin → 200","/login → 404","/panel → 403","/wp-admin → 301"].map((p,i)=>{const y=58+i*32;const ok=p.includes("200");return `<g class="s-rise" style="animation-delay:${i*.22}s">`+SC.box(80,y,200,24,p,{f:ok?.16:.04,c:ok?_G:"#5e6f90",tc:ok?_G:"#9fb0d0",fs:10,r:6})+`</g>`;}).join("")],
    // ---------- OSINT & Threat Intel ----------
    cert_transparency: () => ["CT LOG → SUBDOMAINS", SC.box(20,52,120,96,null,{f:.04})+SC.txt(32,76,"cert log",{c:"currentColor",fs:9})+`<g class="s-sweepY"><rect x="20" y="52" width="120" height="2.5" fill="currentColor"/></g>`+["mail.x.com","vpn.x.com","api.x.com"].map((s,i)=>SC.chip(168,60+i*34,s,.3+i*.2)).join("")],
    wayback_history: () => ["ARCHIVE TIMELINE", SC.link(30,120,330,120,{o:.3,solid:1})+["2009","2014","2019","2024"].map((yr,i)=>{const x=50+i*86;return `<g class="s-rise" style="animation-delay:${i*.2}s"><circle cx="${x}" cy="120" r="6" fill="currentColor"/>`+SC.txt(x,148,yr,{a:"middle",fs:9})+SC.box(x-22,72,44,30,null,{f:.06,r:5})+`</g>`;}).join("")],
    phishing_url_score: () => ["RISK SCORE", SC.box(16,60,150,30,"paypa1-login.tk",{f:.05,c:_O,tc:_O,fs:9})+["lookalike","new TLD .tk","no HTTPS"].map((r,i)=>SC.txt(20,112+i*20,"• "+r,{c:_R,fs:9.5})).join("")+`<path d="M250 140 A50 50 0 0 1 350 140" fill="none" stroke="currentColor" stroke-opacity=".15" stroke-width="7"/><path d="M250 140 A50 50 0 0 1 338 110" fill="none" stroke="${_R}" stroke-width="7" stroke-linecap="round" class="s-draw"/>`+SC.txt(300,134,"86",{a:"middle",c:_R,fs:20})+SC.txt(300,158,"HIGH",{a:"middle",c:_R,fs:9})],
    google_dork_generator: () => ["DORK QUERIES", SC.node(60,100,24,"🔎",{f:.0,fs:20})+["site:x.com filetype:pdf","intitle:index.of","inurl:admin"].map((d,i)=>SC.chip(118,58+i*34,d,.2+i*.2,_Y)).join("")],
    username_enum: () => ["CHECK ACCOUNTS", ["GitHub ✓","Twitter ✓","Reddit ✗","Steam ✓"].map((s,i)=>{const x=44+(i%2)*150,y=64+Math.floor(i/2)*48;const ok=s.includes("✓");return `<g class="s-rise" style="animation-delay:${i*.18}s">`+SC.box(x,y,134,32,s,{f:ok?.14:.04,c:ok?_G:_R,tc:ok?_G:"#9fb0d0",fs:10})+`</g>`;}).join("")],
    domain_profiler: () => ["FULL DOMAIN REPORT", ["WHOIS","DNS","SUBDOMAINS"].map((p,i)=>{const x=24+i*112;return `<g class="s-rise" style="animation-delay:${i*.2}s">`+SC.box(x,56,100,90,null,{f:.05})+SC.txt(x+50,80,p,{a:"middle",c:"currentColor",fs:10})+SC.txt(x+50,106,"●●●",{a:"middle",fs:12})+`</g>`;}).join("")],
    // ---------- Forensics & Analysis ----------
    hash_identifier: () => ["IDENTIFY HASH TYPE", SC.box(18,70,180,28,"5f4dcc3b5aa...",{f:.05,fs:10})+SC.txt(20,118,"length: 32 hex",{fs:9.5})+SC.txt(20,136,"charset: [0-9a-f]",{fs:9.5})+SC.arrow(206,250,100,{o:.35})+SC.box(256,84,84,32,"MD5?",{f:.16,c:_Y,tc:_Y,cls:""})],
    magic_bytes_id: () => ["FILE SIGNATURE", [["FF","D8","FF","E0"].map((b,i)=>SC.box(30+i*42,82,34,32,b,{f:.06,fs:11})).join("")]+SC.arrow(204,250,100,{o:.35})+SC.box(258,82,82,32,"JPEG",{f:.16,c:_G,tc:_G})],
    entropy_analyzer: () => ["ENTROPY MAP", `<polyline points="30,140 70,135 110,90 150,60 190,55 230,120 270,70 310,58" fill="none" stroke="currentColor" stroke-width="2.5" class="s-draw"/>`+SC.link(30,80,330,80,{o:.2,solid:1,dash:"2 4"})+SC.txt(34,74,"high = encrypted / packed",{fs:9,c:_O})+SC.txt(34,156,"low = text",{fs:9})],
    strings_extractor: () => ["EXTRACT STRINGS", SC.box(18,52,110,96,null,{f:.04})+SC.txt(28,72,"\\x90\\x4f..",{c:"#5e6f90",fs:9})+SC.txt(28,92,"\\xff\\x00..",{c:"#5e6f90",fs:9})+SC.arrow(134,176,100,{o:.35})+["/bin/sh","PASSWORD=","http://c2"].map((s,i)=>SC.chip(184,58+i*32,s,.2+i*.2,i===2?_O:"currentColor")).join("")],
    email_header_analyzer: () => ["AUTH + HOP TRACE", ["SPF ✓","DKIM ✓","DMARC ✗"].map((a,i)=>SC.chip(24,56+i*32,a,.15*i,a.includes("✗")?_R:_G)).join("")+SC.txt(190,70,"hops:",{fs:9})+[0,1,2].map(i=>SC.node(210+i*44,100,11,String(i+1),{f:.1,fs:9})+(i<2?SC.arrow(221+i*44,243+i*44,100,{o:.3}):"")).join("")],
    log_analyzer: () => ["AGGREGATE LOGS", [0,1,2,3].map(i=>SC.txt(24,58+i*16,"192.168."+i+".x  GET /  40"+i,{c:"#5e6f90",fs:8})).join("")+SC.arrow(176,210,90,{o:.35})+[["1.2.3.4",420,_R],["5.6.7.8",260,_O],["9.0.1.2",120]].map((d,i)=>SC.bar(224+i*36,150-d[1]/4,24,d[1]/4,i*.15,d[2]||"currentColor")+SC.txt(236+i*36,166,"hits",{a:"middle",fs:7})).join("")],
    jwt_weak_secret_check: () => ["CRACK JWT SECRET", SC.box(16,84,120,32,"eyJhbG..sig",{f:.05,fs:9})+`<g class="s-spin" style="transform-origin:200px 100px"><circle cx="200" cy="100" r="20" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="6 6"/></g>`+SC.txt(200,104,"🔑",{a:"middle",fs:13})+SC.arrow(226,272,100,{o:.35})+SC.box(276,84,64,32,"'secret'",{f:.16,c:_R,tc:_R,fs:9})],
    hash_lookup: () => ["REVERSE LOOKUP", SC.box(16,84,120,32,"e10adc...",{f:.05,fs:9})+SC.arrow(140,182,100,{o:.35})+SC.node(214,100,24,"DB",{f:.12,cls:"s-pulse"})+SC.arrow(238,288,100,{o:.35})+SC.box(290,84,52,32,"123456",{f:.16,c:_G,tc:_G,fs:10})],
    timeline_builder: () => ["ORDER EVENTS", SC.link(30,118,330,118,{o:.3,solid:1})+[["09:01","login"],["09:14","escalate"],["09:40","exfil"]].map((e,i)=>{const x=70+i*100;return `<g class="s-rise" style="animation-delay:${i*.2}s"><circle cx="${x}" cy="118" r="6" fill="currentColor"/>`+SC.txt(x,140,e[0],{a:"middle",fs:8.5})+SC.box(x-34,74,68,26,e[1],{f:.08,fs:9,r:6})+`</g>`;}).join("")],
    // ---------- Defensive / Blue-team ----------
    mitre_attack_mapper: () => ["MAP TO ATT&CK", SC.box(18,84,120,32,"brute force",{f:.05,fs:9})+SC.arrow(142,188,100,{o:.35})+["T1110 Brute Force","T1078 Valid Accts"].map((t,i)=>SC.chip(196,72+i*34,t,.2+i*.2,"currentColor")).join("")],
    sigma_rule_generator: () => ["GENERATE SIGMA", SC.box(18,70,120,60,null,{f:.05})+SC.txt(28,90,"field: EventID",{fs:8.5})+SC.txt(28,110,"value: 4625",{fs:8.5})+SC.arrow(146,190,100,{o:.35})+SC.box(200,58,140,84,null,{f:.06,c:_G})+SC.txt(212,80,"detection:",{c:_G,fs:9})+SC.txt(212,100,"  sel: 4625",{c:_G,fs:9})+SC.txt(212,120,"  cond: sel",{c:_G,fs:9})],
    firewall_rule_generator: () => ["BLOCK RULES", ["1.2.3.4","5.6.7.8","9.0.1.2"].map((ip,i)=>SC.chip(20,56+i*32,ip,.12*i,_R)).join("")+SC.arrow(120,176,100,{o:.35})+["iptables -A DROP","ufw deny from","netsh add rule"].map((r,i)=>SC.box(190,56+i*32,150,24,r,{f:.06,c:_G,tc:_G,fs:8.5,r:6})).join("")],
    incident_report_generator: () => ["BUILD REPORT", SC.box(120,40,150,128,null,{f:.05})+["INCIDENT #42","severity: HIGH","summary ......","timeline ......","actions ......"].map((l,i)=>SC.txt(134,66+i*22,l,{c:i===0?"currentColor":i===1?_O:"#9fb0d0",fs:i===0?10:9})).join("")+`<g class="s-rise" style="animation-delay:.6s"></g>`],
    vuln_prioritizer: () => ["RANK BY SEVERITY", [["CVE-A",9.8,_R],["CVE-B",7.5,_O],["CVE-C",5.1,_Y],["CVE-D",3.2,"#8696b5"]].map((v,i)=>{const y=54+i*30;return `<g class="s-rise" style="animation-delay:${i*.12}s">`+SC.txt(24,y+13,v[0],{fs:9,c:"#cdd7ee"})+SC.bar(86,y,Number(v[1])*22,18,i*.1,v[2])+SC.txt(92+Number(v[1])*22,y+13,String(v[1]),{c:v[2],fs:9})+`</g>`;}).join("")],
    compliance_checker: () => ["OWASP TOP 10", [0,1,2,3,4,5,6,7,8,9].map(i=>{const x=40+(i%5)*64,y=64+Math.floor(i/5)*48,ok=i%3!==0;return `<g class="s-rise" style="animation-delay:${i*.07}s">`+SC.node(x,y,15,"A"+(i+1),{f:ok?.14:.05,c:ok?_G:_R,fs:8})+`</g>`;}).join("")],
    password_policy_generator: () => ["POLICY RULES", ["≥ 14 chars","upper + lower","digit + symbol","no reuse ×5","rotate 90d"].map((r,i)=>{const y=50+i*28;return `<g class="s-rise" style="animation-delay:${i*.12}s">`+SC.node(60,y+8,8,"✓",{c:_G,f:.18,fs:9})+SC.txt(78,y+12,r,{c:"#cdd7ee",fs:10})+`</g>`;}).join("")],
    cve_lookup: () => ["CVE RECORD + EXPLOIT", SC.box(20,80,68,38,"CVE",{f:.05,fs:11})+SC.arrow(92,146,99,{o:.35})+`<g class="s-spin" style="transform-origin:174px 99px"><circle cx="174" cy="99" r="17" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="6 6"/></g><circle cx="174" cy="99" r="6" fill="currentColor" class="s-pulse" style="transform-origin:174px 99px"/>`+SC.arrow(200,230,99,{o:.35})+SC.txt(272,72,"CVSS",{a:"middle",fs:8})+SC.bar(242,108,16,40,0,_R)+SC.bar(262,108,16,28,.12,_O)+SC.bar(282,108,16,18,.24,_Y)+SC.chip(238,150,"KEV",.5,_R)],
    cve_search: () => ["RANK BY EXPLOIT RISK", SC.box(22,38,80,24,"product",{f:.05,fs:9})+[["CVE-44228",58,_R],["CVE-45046",46,_O],["CVE-5645",34,_Y],["CVE-45105",24,"#8696b5"]].map((d,i)=>{const y=80+i*27;return `<g class="s-rise" style="animation-delay:${i*.12}s">`+SC.txt(38,y+10,d[0],{fs:9,c:"#cdd7ee"})+SC.bar(120,y,d[1]*2.2,16,i*.1,d[2])+`</g>`;}).join("")],
    kev_check: () => ["EXPLOITED IN THE WILD", `<circle cx="180" cy="96" r="48" fill="none" stroke="${_R}" stroke-opacity=".4" class="s-draw"/><g class="s-pulse" style="transform-origin:180px 96px"><path d="M180 54 l36 13 v28 c0 25 -15 38 -36 46 c-21 -8 -36 -21 -36 -46 V67 Z" fill="${_R}" fill-opacity=".15" stroke="${_R}" stroke-width="2"/></g>`+SC.txt(180,101,"!",{a:"middle",c:_R,fs:24})+SC.txt(180,162,"CISA KEV",{a:"middle",c:_R,fs:10,ls:1})],
    osv_package: () => ["PACKAGE → ADVISORIES", SC.node(62,96,22,"{ }",{f:.12,fs:10})+SC.txt(62,128,"pkg@ver",{a:"middle",fs:8})+["GHSA","PYSEC","CVE"].map((s,i)=>{const y=56+i*34;return SC.link(84,96,156,y+8,{o:.3,cls:"s-draw"})+SC.chip(164,y,s,.3+i*.2,i===0?_O:"currentColor");}).join("")+SC.chip(164,150,"fix: 2.10.1",.9,_G)],
    osv_dependency_audit: () => ["SCAN DEPENDENCIES", [["flask==0.12",_R,"7"],["jinja2==2.4",_R,"14"],["urllib3==1.26",_G,"0"],["click==8.1",_G,"0"]].map((d,i)=>{const y=52+i*32;return `<g class="s-rise" style="animation-delay:${i*.15}s">`+SC.box(44,y,196,24,null,{f:.04,r:6})+SC.txt(56,y+16,d[0],{c:"#cdd7ee",fs:9.5})+SC.node(224,y+12,9,(d[1]===_G?"✓":"✗"),{c:d[1],f:.18,fs:9})+SC.txt(206,y+16,d[2],{a:"end",c:d[1],fs:9})+`</g>`;}).join("")+`<g class="s-sweepY"><rect x="44" y="44" width="196" height="2" fill="currentColor"/></g>`],
    osv_vuln: () => ["ADVISORY RECORD", SC.box(106,38,148,128,null,{f:.05})+SC.txt(120,62,"GHSA-462w-…",{c:"currentColor",fs:10})+SC.txt(120,86,"severity: HIGH",{c:_O,fs:9})+SC.txt(120,108,"affected: jinja2",{fs:9})+SC.txt(120,130,"fixed: 2.10.1",{c:_G,fs:9})+SC.txt(120,152,"references: 3",{fs:9})],
  };
  function _scanBody(ports){ return ports.map((p,i)=>{const y=46+i*30,open=i%2===0;return SC.txt(44,y+4,":"+p,{a:"end",c:"#8696b5",fs:11})+`<rect x="56" y="${y-10}" width="244" height="20" rx="5" fill="currentColor" fill-opacity=".05"/>`+SC.txt(292,y+4,open?"OPEN":"····",{a:"end",c:open?"currentColor":"#5e6f90",fs:9})+`<circle cx="70" cy="${y}" r="4" fill="${open?'currentColor':'#39507a'}"${open?` class="s-blink" style="animation-delay:${i*.2}s"`:""}/>`;}).join("")+`<g class="s-sweepX"><rect x="56" y="28" width="3" height="150" fill="currentColor" fill-opacity=".85"/></g>`; }
  function _dnsBody(recs){ return recs.map((r,i)=>{const ang=(-54+i*30)*Math.PI/180,cx=180+Math.cos(ang)*116,cy=100+Math.sin(ang)*62;return SC.link(180,100,Math.round(cx),Math.round(cy),{o:.3,cls:"s-draw"})+`<g class="s-rise" style="animation-delay:${(.3+i*.18).toFixed(2)}s">`+SC.box(Math.round(cx-20),Math.round(cy-11),40,22,r,{f:.14,r:7,fs:10})+`</g>`;}).join("")+SC.node(180,100,22,"DNS",{f:.16,cls:"s-pulse",tc:"#e8eefb",fs:10}); }
  function _hopBody(){ const nodes=[44,134,224,314];return nodes.slice(0,-1).map((x,i)=>SC.link(x+13,100,nodes[i+1]-13,100,{o:.25})).join("")+nodes.map((x,i)=>SC.node(x,100,13,i===0?"YOU":i===nodes.length-1?"DST":"R"+i,{f:.12,fs:8})).join("")+`<g class="s-sweepX"><circle cx="44" cy="100" r="5" fill="currentColor"/></g>`; }
  function _tlsBody(){ return SC.box(120,58,120,86,null,{f:.07})+SC.txt(180,84,"CERTIFICATE",{a:"middle",c:"currentColor",fs:9,ls:1})+SC.link(135,100,225,100,{o:.4,solid:1})+SC.link(135,113,205,113,{o:.22,solid:1})+SC.link(135,126,222,126,{o:.22,solid:1})+`<g class="s-sweepY"><rect x="120" y="58" width="120" height="2.5" fill="currentColor"/></g>`+`<circle cx="252" cy="134" r="13" fill="#0c1326" stroke="${_G}" class="s-rise" style="animation-delay:.9s"/><path d="M246 134 l4 4 l8 -9" stroke="${_G}" stroke-width="2.6" fill="none" class="s-rise" style="animation-delay:1s"/>`; }
  function pickScene(spec) {
    const c = spec.category;
    const wrap = (label, body) => `<div class="stage-tag">${label}</div><div class="stage-live">LIVE</div>${SC.svg(body)}`;
    const entry = SCENE_BY_NAME[spec.name];
    if (entry) { try { const [tag, body] = entry(); return wrap(tag, body); } catch (e) { /* fall through */ } }
    if (c === "Crypto & Encoding") return wrap("PROCESS", _pipe("IN", "PROCESS", "OUT"));
    if (c === "Network & Recon") return wrap("RECON", _dnsBody(["A", "MX", "NS", "TXT"]));
    if (c === "Web App Testing") return wrap("HTTP", _scanBody([80, 443]));
    if (c === "Defensive / Blue-team") return wrap("DEFENSE", _tlsBody());
    return wrap("ANALYSIS", _dnsBody(["A", "MX", "NS"]));
  }
  const CAT_HOW = {
    "Crypto & Encoding": "It transforms your input character-by-character using the scheme or key you pick — all in your session, nothing is stored.",
    "Network & Recon": "It probes the target over the network and reports what responds. Only run it against hosts you own or are authorized to test.",
    "Web App Testing": "It sends crafted but non-destructive HTTP requests and inspects the responses for misconfigurations and weaknesses.",
    "OSINT & Threat Intel": "It gathers publicly-available intelligence from open sources and correlates it into one readable report.",
    "Forensics & Analysis": "It parses the data you provide and surfaces hidden structure, metadata, and indicators of compromise.",
    "Defensive / Blue-team": "It turns detections into concrete, ready-to-apply defensive rules — it never executes changes for you.",
  };
  function toolExplain(spec) { return `${spec.description || ""} ${CAT_HOW[spec.category] || ""}`.trim(); }
  const INPUT_HELP = {
    text: "The text you want to process.", data: "The data to operate on (text or hex, per the option).",
    domain: "A domain name, e.g. example.com.", url: "A full URL or domain, e.g. https://example.com/page.",
    target: "The host or IP to test — only ones you own or are authorized to test.", ip: "An IPv4 or IPv6 address, e.g. 8.8.8.8.",
    host: "A hostname or IP address.", port: "A TCP port number (1–65535).", ports: "A port range or list, e.g. 1-1000 or 22,80,443.",
    count: "How many probes to send.", scheme: "Which encoding to apply (base64, hex, url, …).", key: "The secret key used for the transform.",
    shift: "How many positions to shift each letter.", n: "The rotation amount (e.g. 13 for ROT13).", mode: "Whether to encrypt or decrypt.",
    rule: "A YARA rule to match the sample against.", sample: "The text / sample to scan.", record_type: "DNS record type (A, MX, NS, TXT, …).",
    username: "The username / handle to look up.", email: "An email address.", password: "The password to analyze (checked privately).",
    query: "Your search terms.", max_hops: "Maximum number of network hops to trace.", include_expired: "Whether to include expired certificates.",
    limit: "Maximum number of results to return.", resource: "A domain, IP, URL, or file hash.", max_age_days: "How far back (in days) to look.",
  };
  function inputHelp(i) {
    const k=(i.key||"").toLowerCase();
    if (INPUT_HELP[k]) return INPUT_HELP[k];
    if (i.type==="select" && i.options) return `Choose one: ${i.options.join(", ")}.`;
    if (i.type==="number") return `A number for ${i.label || i.key}.`;
    return `The ${i.label || i.key} for this tool.`;
  }
  function _inputsSection(spec) {
    const ins = spec.inputs || [];
    if (!ins.length) return `<div class="tm-section"><div class="tm-lbl">INPUTS</div><p style="color:var(--muted)">No inputs needed — just hit Run.</p></div>`;
    const rows = ins.map((i) => `<div class="tm-inp"><span class="ti-key">${esc(i.label || i.key)}</span><span class="ti-desc">${esc(inputHelp(i))}</span></div>`).join("");
    return `<div class="tm-section"><div class="tm-lbl">INPUTS · WHAT TO TYPE</div><div class="tm-inputs">${rows}</div></div>`;
  }
  function _tierFoot(t) { return t==="green" ? "● SAFE · non-destructive" : t==="yellow" ? "● ACTIVE · authorized targets only" : t==="edu" ? "● EDU / CTF · learning use" : "● non-destructive"; }
  function _formSection(spec) {
    const ins = spec.inputs || [];
    const rows = ins.length
      ? ins.map((i) => `<div class="tm-frow"><label class="tm-flbl">${esc(i.label || i.key)}</label>${toolInputHtml(spec, i, "tm-in")}<div class="tm-fhint">${esc(inputHelp(i))}</div></div>`).join("")
      : `<div class="tm-fhint">No inputs needed — just hit Run.</div>`;
    return `<div class="tm-section tm-runwrap"><div class="tm-lbl">RUN THIS TOOL</div><div class="tm-form">${rows}</div><button class="tm-run">▶ Run</button><div class="tm-out" hidden></div></div>`;
  }
  async function runToolModal(spec, ov) {
    const wrap = ov.querySelector(".tm-runwrap"), btn = ov.querySelector(".tm-run"), out = ov.querySelector(".tm-out");
    const args = {};
    ov.querySelectorAll(".tm-in").forEach((e) => { args[e.dataset.k] = (e.type === "number") ? Number(e.value) : e.value; });
    const oldNb = wrap.querySelector(".tm-needbin"); if (oldNb) oldNb.remove();
    btn.disabled = true; btn.textContent = "Running…";
    out.hidden = true; out.className = "tm-out";
    const loading = el("div", "tm-loading");
    loading.innerHTML = `<div class="tc-dots"><i></i><i></i><i></i></div><span>working…</span>`;
    wrap.insertBefore(loading, out);
    try {
      const d = await (await fetch("/api/tools/run", { method: "POST", headers: { "Content-Type": "application/json", ...(await authHeaders()) }, body: JSON.stringify({ name: spec.name, args }) })).json();
      const res = d.result !== undefined ? d.result : d;
      if (res && res.needs_binary) {
        const nb = el("div", "tm-needbin");
        nb.innerHTML = `<span style="flex:0 0 auto">🧩</span><span>Needs the <b>${esc(res.needs_binary)}</b> binary installed — see INSTALL_BINARIES.md.</span>`;
        wrap.insertBefore(nb, out);
      } else {
        renderToolResult(out, res);
        out.hidden = false;
      }
    } catch (e) {
      out.className = "tm-out err";
      out.innerHTML = `<div class="tr-err">⚠ Request failed: ${esc(e.message)}</div>`;
      out.hidden = false;
    }
    finally {
      const l = wrap.querySelector(".tm-loading"); if (l) l.remove();
      btn.disabled = false; btn.textContent = "▶ Run";
    }
  }

  // ---------- pretty result renderer (turns tool JSON into readable UI) ----------
  const _CODEY = /^(output|decoded|encoded|payload|hash|hash_value|digest|input|cipher|code|token|jwt|e164|vector|cvss_vector|command|stdout|stderr|asn|asn_cidr|cidr|netmask|hostmask|broadcast|network|mac|secret|sha256|sha1|md5|sha512|crc32|fingerprint|serial)$/i;
  function _rlabel(k) {
    return String(k).replace(/_/g, " ").replace(/\b([a-z])/g, (m, c) => c.toUpperCase())
      .replace(/\b(Cve|Cvss|Epss|Kev|Dns|Ip|Url|Mx|Ns|Tls|Ssl|Http|Asn|Id|Os|Ttl|Json|Ptr|Soa|Hmac|Aes|Rsa|Jwt|Sri|Cors|Waf|Osv)\b/g, (m) => m.toUpperCase());
  }
  function _rval(k, v) {
    if (v === null || v === undefined || v === "") return '<span class="tr-muted">—</span>';
    if (typeof v === "boolean") return v ? '<span class="tr-badge ok">✓ yes</span>' : '<span class="tr-badge no">✗ no</span>';
    if (typeof v === "number") return `<span class="tr-num">${v}</span>`;
    if (typeof v === "string") {
      if (/^https?:\/\/\S+$/i.test(v)) return `<a class="tr-link" href="${esc(v)}" target="_blank" rel="noopener">${esc(v)}</a>`;
      if (_CODEY.test(k) || (v.length > 26 && !/\s/.test(v.trim()))) return `<code class="tr-code">${esc(v)}</code>`;
      return esc(v);
    }
    if (Array.isArray(v)) return _rarr(v);
    if (typeof v === "object") return `<div class="tr-obj">${_robj(v)}</div>`;
    return esc(String(v));
  }
  function _rarr(arr) {
    if (!arr.length) return '<span class="tr-muted">none</span>';
    const prim = arr.every((x) => x === null || typeof x !== "object");
    if (prim) {
      if (arr.length <= 14 && arr.every((x) => String(x).length < 30))
        return '<div class="tr-chips">' + arr.map((x) => `<span class="tr-chip">${esc(String(x))}</span>`).join("") + "</div>";
      return '<ul class="tr-list">' + arr.slice(0, 50).map((x) => `<li><code class="tr-code">${esc(String(x))}</code></li>`).join("") + "</ul>"
        + (arr.length > 50 ? `<div class="tr-muted">+${arr.length - 50} more</div>` : "");
    }
    return '<div class="tr-cards">' + arr.slice(0, 30).map((o) => `<div class="tr-card">${_robj(o)}</div>`).join("") + "</div>"
      + (arr.length > 30 ? `<div class="tr-muted">+${arr.length - 30} more</div>` : "");
  }
  function _robj(o) {
    return Object.entries(o).filter(([, v]) => v !== null && v !== undefined)
      .map(([k, v]) => `<div class="tr-row"><span class="tr-key">${esc(_rlabel(k))}</span><span class="tr-val">${_rval(k, v)}</span></div>`).join("")
      || '<span class="tr-muted">(empty)</span>';
  }
  function renderResult(res) {
    if (res === null || typeof res !== "object") return `<div class="tr-val">${_rval("", res)}</div>`;
    if (res.error) {
      const rest = Object.fromEntries(Object.entries(res).filter(([k]) => k !== "error"));
      return `<div class="tr-err">⚠ ${esc(res.error)}</div>` + (Object.keys(rest).length ? `<div class="tr-obj" style="margin-top:8px">${_robj(rest)}</div>` : "");
    }
    return `<div class="tr-obj">${_robj(res)}</div>`;
  }
  function renderToolResult(out, res) {
    out.className = "tm-out" + (res && res.error ? " err" : " ok");
    out.innerHTML = `<div class="tr-head"><span class="tr-tag">${res && res.error ? "⚠ ERROR" : "✓ RESULT"}</span><button class="tr-raw" type="button" title="Toggle raw JSON">{ } raw</button></div><div class="tr-body">${renderResult(res)}</div>`;
    let raw = false;
    out.querySelector(".tr-raw").addEventListener("click", (e) => {
      raw = !raw;
      out.querySelector(".tr-body").innerHTML = raw
        ? `<pre class="tr-rawjson">${esc(JSON.stringify(res, null, 2))}</pre>` : renderResult(res);
      e.target.textContent = raw ? "≣ formatted" : "{ } raw";
    });
  }
  function openToolInfo(spec) {
    const m = catMeta(spec.category);
    const ov = el("div", "tool-modal-ov");
    ov.innerHTML = `<div class="tool-modal" style="--cat:${m.c};--catglow:${m.glow}">
        <div class="tm-corners"><i></i><i></i><i></i><i></i></div>
        <button class="tm-close" aria-label="Close">×</button>
        <div class="tm-head"><div class="tm-ava">${buddySVG()}</div><div><div class="tm-kicker">${esc(spec.category)}</div><h3>${esc(spec.label)}</h3></div></div>
        <div class="tm-stage">${pickScene(spec)}</div>
        ${_formSection(spec)}
        <div class="tm-section"><div class="tm-lbl">HOW IT WORKS</div><p>${esc(toolExplain(spec))}</p></div>
        <div class="tm-foot"><span>${_tierFoot(spec.tier)}</span><span>Esc to close</span></div>
      </div>`;
    document.body.appendChild(ov);
    requestAnimationFrame(() => ov.classList.add("show"));
    const close = () => { ov.classList.remove("show"); setTimeout(() => ov.remove(), 220); document.removeEventListener("keydown", onKey); };
    ov.addEventListener("click", (e) => { if (e.target === ov) close(); });
    ov.querySelector(".tm-close").addEventListener("click", close);
    const runBtn = ov.querySelector(".tm-run");
    if (runBtn) runBtn.addEventListener("click", () => runToolModal(spec, ov));
    const firstIn = ov.querySelector(".tm-in"); if (firstIn) setTimeout(() => { firstIn.focus(); }, 280);
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
  }

  function applyToolFilter() {
    const q = ($("#toolSearch") ? $("#toolSearch").value : "").toLowerCase().trim();
    let visible = 0;
    document.querySelectorAll("#toolGrid .tool-card2").forEach((c) => {
      const okCat = _toolFilter.cat === "all" || c.dataset.cat === _toolFilter.cat;
      const show = okCat && (!q || c.dataset.name.includes(q));
      c.style.display = show ? "" : "none";
      if (show) visible++;
    });
    const grid = $("#toolGrid");
    let empty = grid ? grid.querySelector(".tp-empty") : null;
    if (grid && visible === 0) {
      if (!empty) { empty = el("div", "tp-empty"); grid.appendChild(empty); }
      empty.innerHTML = `${talosMascot()}<h4>No tools match that</h4><div>Try another keyword or pick a different category — I've got plenty more.</div>`;
      empty.style.display = "";
    } else if (empty) { empty.style.display = "none"; }
  }
  async function renderTools() {
    const grid = $("#toolGrid"); if (!grid) return;
    const specs = await loadToolSpecs();
    const cnt = $("#toolCount"); if (cnt) cnt.textContent = specs.length ? `(${specs.length})` : "";
    const mascotBox = $("#tpMascot"); if (mascotBox && !mascotBox.dataset.built) { mascotBox.innerHTML = talosMascot(); mascotBox.dataset.built = "1"; }
    const bubble = $("#tpBubble"); if (bubble && specs.length) bubble.textContent = `✨ Talos · ${specs.length} tools ready to roll`;
    const chipBar = $("#toolCats");
    if (chipBar && !chipBar.dataset.built && specs.length) {
      chipBar.innerHTML = "";
      ["all", ...Array.from(new Set(specs.map((s) => s.category)))].forEach((c) => {
        const b = el("button", "tp-chip" + (c === "all" ? " active" : ""));
        const isAll = c === "all";
        const m = isAll ? { c: "#2ee6c4", ico: "🧰" } : catMeta(c);
        const n = isAll ? specs.length : specs.filter((s) => s.category === c).length;
        b.innerHTML = `<span class="chip-ico" style="background:${m.c}24;color:${m.c}">${m.ico}</span>${isAll ? "All" : esc(c)} <span class="chip-n">${n}</span>`;
        b.addEventListener("click", () => { _toolFilter.cat = c; chipBar.querySelectorAll(".tp-chip").forEach((x) => x.classList.toggle("active", x === b)); applyToolFilter(); });
        chipBar.appendChild(b);
      });
      chipBar.dataset.built = "1";
    }
    if (!specs.length) { grid.innerHTML = '<div class="tp-hint">No tools loaded yet — the build may still be finishing. Switch tabs and back to refresh.</div>'; return; }
    grid.innerHTML = "";
    specs.forEach((s) => grid.appendChild(toolCard(s)));
    applyToolFilter();
  }

  // ---------------- research view (full paper browser) ----------------
  async function runResearch() {
    const q = $("#researchInput").value.trim();
    if (!q) return;
    const results = $("#researchResults");
    results.innerHTML = '<div class="rv-loading"><span class="spinner"></span> Searching the literature…</div>';
    const body = {
      query: q,
      source: $("#researchSource").value,
      year_from: $("#researchYear").value ? Number($("#researchYear").value) : null,
      open_access: $("#researchOA").checked,
      limit: 24,
    };
    try {
      const d = await (await fetch("/api/research/search", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(await authHeaders()) },
        body: JSON.stringify(body),
      })).json();
      results.innerHTML = "";
      if (d.error) { results.appendChild(el("div", "rv-hint", esc(d.error))); return; }
      results.appendChild(el("div", "rv-resulthead", `${esc(d.count)} papers · ${esc(d.source)}`));
      (d.papers || []).forEach((p) => results.appendChild(rsCard(p)));
      if (!(d.papers || []).length) results.appendChild(el("div", "rv-hint", "No papers found — try a different query."));
    } catch (e) {
      results.innerHTML = "";
      results.appendChild(el("div", "rv-hint", "Search failed. Please try again."));
    }
  }

  // ---------------- resource library page ----------------
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(0) + " KB";
    return (n / 1048576).toFixed(1) + " MB";
  }
  function fmtDate(ts) {
    if (!ts) return "";
    try { return new Date(ts * 1000).toLocaleDateString(); } catch (e) { return ""; }
  }

  function updateOcrHint() {
    const t = $("#libOcrToggle"), h = $("#libOcrHint");
    if (t && h) h.textContent = t.checked
      ? "On — image-only PDFs are read with OCR (slower)"
      : "Off — only the embedded text layer is used";
  }

  async function renderLibrary() {
    const body = $("#libBody");
    if (!body) return;
    body.innerHTML = '<div class="lib-hint">Loading…</div>';
    try {
      const d = await (await fetch("/api/resources", { headers: await authHeaders() })).json();
      const books = d.books || [];
      const cnt = $("#libCount");
      if (cnt) {
        cnt.hidden = !books.length;
        cnt.textContent = books.length ? `📚 ${books.length} book${books.length > 1 ? "s" : ""}` : "";
      }
      body.innerHTML = "";
      if (!books.length) { body.appendChild(libEmpty()); return; }
      const grid = el("div", "lib-grid");
      books.forEach((b) => grid.appendChild(libCard(b)));
      body.appendChild(grid);
    } catch (e) {
      body.innerHTML = "";
      body.appendChild(el("div", "lib-hint", "Couldn't load the library."));
    }
  }

  function libEmpty() {
    const d = el("div", "lib-empty");
    d.innerHTML = `<div class="lib-empty-mascot">${talosMascot()}</div>
      <div class="lib-empty-title">Your library is empty</div>
      <div class="lib-empty-sub">Upload a book above and Talos will read it for you — searchable by page, right inside chat.</div>`;
    return d;
  }

  const _BOOK_PALETTE = ["#2ee6c4", "#6d8bff", "#b08bff", "#ff8a3d", "#36d399", "#ff6f9c"];
  function bookAccent(b) {
    const key = String(b.book_id || b.title || "");
    let h = 0; for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) >>> 0;
    return _BOOK_PALETTE[h % _BOOK_PALETTE.length];
  }
  function bookInitials(t) {
    const w = String(t || "?").replace(/[^a-zA-Z0-9 ]/g, " ").trim().split(/\s+/).filter(Boolean);
    if (!w.length) return "?";
    return (w.length === 1 ? w[0].slice(0, 2) : w[0][0] + w[1][0]).toUpperCase();
  }

  function libCard(b) {
    const card = el("div", "lib-card");
    card.style.setProperty("--c", bookAccent(b));
    const type = (b.ext === ".pdf" ? "PDF" : (b.ext || "").replace(".", "").toUpperCase()) || "DOC";
    card.innerHTML = `
      <div class="lib-cover" aria-hidden="true">
        <span class="lib-cover-spine"></span>
        <span class="lib-cover-init">${esc(bookInitials(b.title || b.book_id))}</span>
        <span class="lib-cover-type">${esc(type)}</span>
      </div>
      <div class="lib-card-main">
        <div class="lib-card-title" title="${esc(b.title || b.book_id)}">${esc(b.title || b.book_id)}</div>
        <div class="lib-chips">
          <span class="lib-chip">📄 ${esc(b.pages || 0)} pages</span>
          <span class="lib-chip">¶ ${esc(b.paragraphs || 0)}</span>
          <span class="lib-chip">${esc(fmtBytes(b.bytes))}</span>
          ${b.ocr_pages ? `<span class="lib-chip ocr">🔎 ${esc(b.ocr_pages)} OCR'd</span>` : ""}
        </div>
        ${b.created_at ? `<div class="lib-card-date">🕓 ${esc(fmtDate(b.created_at))}</div>` : ""}
      </div>
      <div class="lib-card-actions">
        <a class="lib-act" href="/api/resources/${encodeURIComponent(b.book_id)}/markdown" target="_blank" rel="noopener" title="Download markdown (.md)">⬇</a>
        <button class="lib-act danger" title="Delete">🗑</button>
      </div>`;
    card.querySelector(".lib-act.danger").addEventListener("click", () => deleteResource(b.book_id, b.title || b.book_id));
    return card;
  }

  async function deleteResource(id, title) {
    if (!confirm(`Delete “${title}” from the library?`)) return;
    try {
      await fetch("/api/resources/" + encodeURIComponent(id), { method: "DELETE", headers: await authHeaders() });
    } catch (e) { /* noop */ }
    renderLibrary();
  }

  async function uploadResource(files) {
    const status = $("#libUpStatus");
    const list = Array.from(files || []).filter(Boolean);
    if (!list.length) return;
    for (const file of list) {
      if (status) { status.hidden = false; status.className = "lib-upstatus working"; status.textContent = `Uploading & converting “${file.name}”…`; }
      const fd = new FormData();
      fd.append("file", file);
      const ocrEl = $("#libOcrToggle");
      if (ocrEl) fd.append("ocr", ocrEl.checked ? "true" : "false");
      try {
        const res = await fetch("/api/resources/upload", { method: "POST", headers: await authHeaders(), body: fd });
        const d = await res.json();
        if (!res.ok || d.error) {
          if (status) { status.className = "lib-upstatus error"; status.textContent = `⚠ ${file.name}: ${d.error || res.statusText}`; }
        } else if (status) {
          status.className = "lib-upstatus ok";
          status.textContent = d.duplicate
            ? `“${d.title}” is already in your library (${d.pages} pages).`
            : `✓ Added “${d.title}” — ${d.pages} pages, ${d.paragraphs} paragraphs${d.ocr_pages ? `, ${d.ocr_pages} OCR'd` : ""}.`;
        }
      } catch (e) {
        if (status) { status.className = "lib-upstatus error"; status.textContent = `⚠ Upload failed for ${file.name}.`; }
      }
    }
    renderLibrary();
  }

  async function librarySearch() {
    const input = $("#libSearchInput");
    const q = ((input && input.value) || "").trim();
    const body = $("#libBody");
    if (!body) return;
    if (!q) { renderLibrary(); return; }
    body.innerHTML = '<div class="lib-hint">Searching…</div>';
    try {
      const d = await (await fetch("/api/resources/search", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(await authHeaders()) },
        body: JSON.stringify({ keywords: q, limit: 20 }),
      })).json();
      body.innerHTML = "";
      if (d.error) { body.appendChild(el("div", "lib-hint", esc(d.error))); return; }
      body.appendChild(el("div", "lib-reshead", `${esc(d.showing || 0)} of ${esc(d.match_count || 0)} matching paragraph(s) for “${esc(q)}”`));
      const listEl = el("div", "lib-results");
      (d.results || []).forEach((m) => listEl.appendChild(libResultCard(m)));
      if (!(d.results || []).length) listEl.appendChild(el("div", "lib-hint", esc(d.note || "No matches.")));
      body.appendChild(listEl);
    } catch (e) {
      body.innerHTML = "";
      body.appendChild(el("div", "lib-hint", "Search failed."));
    }
  }

  function libResultCard(m) {
    const card = el("div", "lib-result");
    card.innerHTML = `
      <div class="lib-result-top">
        <span class="lib-result-book">${esc(m.book_title || m.book_id)}</span>
        <a class="lib-result-page" href="/api/resources/${encodeURIComponent(m.book_id)}/page/${esc(m.page)}" target="_blank" rel="noopener">PAGE ${esc(m.page)} ↗</a>
      </div>
      <div class="lib-result-snip">${esc(m.snippet || "")}</div>`;
    return card;
  }

  // ---------------- voice (browser text-to-speech) ----------------
  let voiceOn = false;
  let preferredVoice = null;

  function pickVoice() {
    if (!window.speechSynthesis) return;
    const vs = speechSynthesis.getVoices();
    preferredVoice =
      vs.find((v) => /^en/i.test(v.lang) && /natural|samantha|zira|aria|jenny|google/i.test(v.name)) ||
      vs.find((v) => /^en/i.test(v.lang)) || vs[0] || null;
  }

  function cleanForSpeech(md) {
    return String(md || "")
      .replace(/```[\s\S]*?```/g, ". ")               // skip code/widget blocks
      .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")          // link text only
      .replace(/[#*_`>|~]/g, "")
      .replace(/\s+/g, " ").trim().slice(0, 1600);
  }

  function speak(text) {
    if (!voiceOn || !window.speechSynthesis) return;
    const clean = cleanForSpeech(text);
    if (!clean) return;
    speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(clean);
    if (preferredVoice) u.voice = preferredVoice;
    u.rate = 1.03; u.pitch = 1;
    speechSynthesis.speak(u);
  }

  function setVoice(on) {
    voiceOn = on;
    try { localStorage.setItem("talos-voice", on ? "1" : "0"); } catch (e) { /* noop */ }
    const b = $("#voiceToggle");
    if (b) {
      b.textContent = on ? "🔊" : "🔇";
      b.classList.toggle("on", on);
      b.title = on ? "Voice on — answers are spoken aloud" : "Voice off — click to have answers spoken";
    }
    if (!on && window.speechSynthesis) speechSynthesis.cancel();
  }

  // ---------------- send ----------------
  async function send(text) {
    text = (text || "").trim();
    if (!text || streaming) return;
    if (input.value.trim() === text) { input.value = ""; autoGrow(); }  // clear composer on any send path
    if (welcome) welcome.style.display = "none";

    setStreaming(true);
    if (window.speechSynthesis) speechSynthesis.cancel();
    addUserMsg(text);
    const payload = { message: text, history: history.slice(), chat_id: activeChatId, mode };
    history.push({ role: "user", content: text });
    const ctx = addAiRow();

    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(await authHeaders()) },
        body: JSON.stringify(payload),
      });
      if (!res.ok || !res.body) throw new Error("Server error " + res.status);

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buffer.indexOf("\n\n")) >= 0) {
          const raw = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          if (raw.startsWith("data:")) {
            const j = raw.slice(5).trim();
            if (j) { try { handleEvent(JSON.parse(j), ctx); } catch (e) { console.error("parse", e, j); } }
          }
        }
      }
    } catch (e) {
      if (ctx.thinking) { ctx.thinking.remove(); ctx.thinking = null; }
      ctx.answer.appendChild(el("div", "error-box", "Connection failed: " + esc(e.message)));
    } finally {
      setStreaming(false);
    }
  }

  function setStreaming(v) {
    streaming = v;
    sendBtn.disabled = v;
    input.disabled = v;
    if (!v) input.focus();
  }

  // ---------------- chrome ----------------
  function updateModelChip(m) { $("#modelChip").textContent = m; }

  async function checkHealth() {
    const pill = $("#statusPill"), txt = $("#statusText");
    try {
      const r = await fetch("/api/health");
      const d = await r.json();
      if (d.ai_enabled) {
        pill.classList.add("online");
        txt.textContent = "AI online";
        updateModelChip(d.default_model);
      } else {
        pill.classList.add("offline");
        txt.textContent = "AI key missing";
      }
    } catch (e) {
      pill.classList.add("offline");
      txt.textContent = "server offline";
    }
  }

  function autoGrow() {
    input.style.height = "auto";
    const full = input.scrollHeight;
    input.style.height = Math.min(full, 180) + "px";
    input.style.overflowY = full > 180 ? "auto" : "hidden";  // no scrollbar until max
  }

  // ---------------- wire up ----------------
  sendBtn.addEventListener("click", () => send(input.value));
  input.addEventListener("input", autoGrow);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(input.value); input.value = ""; autoGrow(); }
  });

  document.querySelectorAll("[data-prompt]").forEach((b) =>
    b.addEventListener("click", () => send(b.dataset.prompt)));

  $("#quickScanBtn").addEventListener("click", () => {
    const u = $("#quickScanUrl").value.trim();
    if (u) { send(`Please scan ${u} and summarize the security issues in plain language.`); $("#quickScanUrl").value = ""; }
  });
  $("#quickScanUrl").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#quickScanBtn").click(); });

  $("#newChat").addEventListener("click", () => newChat());

  document.querySelectorAll(".mode-opt").forEach((b) =>
    b.addEventListener("click", () => selectMode(b.dataset.mode)));
  $("#researchBtn").addEventListener("click", runResearch);
  $("#researchInput").addEventListener("keydown", (e) => { if (e.key === "Enter") runResearch(); });
  if ($("#toolSearch")) $("#toolSearch").addEventListener("input", applyToolFilter);
  // library wiring
  if ($("#libSearchBtn")) $("#libSearchBtn").addEventListener("click", librarySearch);
  if ($("#libSearchInput")) $("#libSearchInput").addEventListener("keydown", (e) => { if (e.key === "Enter") librarySearch(); });
  if ($("#libFile")) $("#libFile").addEventListener("change", (e) => uploadResource(e.target.files));
  (() => {
    const drop = $("#libDrop");
    if (!drop) return;
    ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("drag"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("drag"); }));
    drop.addEventListener("drop", (e) => { if (e.dataTransfer && e.dataTransfer.files) uploadResource(e.dataTransfer.files); });
  })();
  if ($("#libOcrToggle")) {
    const ot = $("#libOcrToggle");
    try { const sv = localStorage.getItem("talos-ocr"); if (sv !== null) ot.checked = sv === "1"; } catch (e) { /* noop */ }
    updateOcrHint();
    ot.addEventListener("change", () => {
      try { localStorage.setItem("talos-ocr", ot.checked ? "1" : "0"); } catch (e) { /* noop */ }
      updateOcrHint();
    });
  }
  initAuth();
  if (window.speechSynthesis) { pickVoice(); speechSynthesis.onvoiceschanged = pickVoice; }
  setVoice((() => { try { return localStorage.getItem("talos-voice") === "1"; } catch (e) { return false; } })());
  $("#voiceToggle").addEventListener("click", () => setVoice(!voiceOn));

  // mobile menu
  const sidebar = $("#sidebar");
  const backdrop = el("div", "backdrop");
  document.body.appendChild(backdrop);
  $("#menuBtn").addEventListener("click", () => { sidebar.classList.add("open"); backdrop.classList.add("show"); });
  backdrop.addEventListener("click", () => { sidebar.classList.remove("open"); backdrop.classList.remove("show"); });

  // ---------------- Security Toolkit (sidebar) ----------------
  (() => {
    const panels = {};
    document.querySelectorAll('.tk-panel').forEach(p => { panels[p.id.replace('tk-', '')] = p; });
    document.querySelectorAll('.tk-tab').forEach(b => b.addEventListener('click', () => {
      document.querySelectorAll('.tk-tab').forEach(t => t.classList.remove('active'));
      b.classList.add('active');
      Object.values(panels).forEach(p => p.style.display = 'none');
      const key = b.dataset.tk;
      if (panels[key]) panels[key].style.display = '';
    }));

    function tkResult(el, data) {
      el.hidden = false;
      el.innerHTML = Object.entries(data).map(([k,v]) =>
        v == null || v === '' ? '' :
        `<div class="tk-kv"><span class="tk-k">${esc(k)}</span><span class="tk-v">${esc(String(v).slice(0,120))}</span></div>`
      ).join('');
    }

    // --- Password (live entropy, API breach check) ---
    const pwIn = $('#tkPwInput'), pwBar = $('#tkPwBar'), pwLbl = $('#tkPwLabel');
    const pwEnt = $('#tkPwEntropy'), pwCrk = $('#tkPwCrack'), pwIss = $('#tkPwIssues');
    const COMMON = new Set(['password','123456','qwerty','admin','letmein','iloveyou','111111','123123','welcome']);
    pwIn.addEventListener('input', () => {
      const pw = pwIn.value;
      if (!pw) { pwBar.style.width='0'; pwLbl.textContent='—'; pwEnt.textContent=''; pwCrk.textContent=''; pwIss.textContent=''; return; }
      const pool = (pw.match(/[a-z]/)?26:0)+(pw.match(/[A-Z]/)?26:0)+(pw.match(/\d/)?10:0)+(pw.match(/[^\w]/)?33:0);
      const bits = pool ? +(pw.length * Math.log2(pool)).toFixed(1) : 0;
      const score = Math.min(100, bits*1.25);
      const col = score<35?'#ff4d6a':score<55?'#ff8a3d':score<75?'#ffce3d':'#2ee6c4';
      const lbl = score<35?'Very weak':score<55?'Weak':score<75?'Fair':score<90?'Strong':'Very strong';
      pwBar.style.width=score+'%'; pwBar.style.background=col; pwLbl.textContent=lbl; pwLbl.style.color=col;
      pwEnt.textContent='⚡ '+bits+' bits'; pwCrk.textContent='⏱ '+(bits<28?'instant':bits<40?'minutes':bits<60?'years':'centuries');
      const issues=[];
      if(pw.length<12)issues.push('Too short');
      if(COMMON.has(pw.toLowerCase()))issues.push('Common password');
      if(pw.match(/(.)\1\1/))issues.push('Repeated chars');
      pwIss.textContent=issues.join(' · ');
    });
    $('#tkPwCheck').addEventListener('click', async () => {
      const pw = pwIn.value.trim(); if (!pw) return;
      const r = document.querySelector('#tkPwResult'); r.hidden=false; r.textContent='Checking breach databases…';
      try {
        const d = await (await fetch('/api/security/check-password', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({password:pw}) })).json();
        r.innerHTML = d.error ? esc(d.error) :
          `<div class="tk-kv"><span class="tk-k">Strength</span><span class="tk-v">${esc(d.strength)} (${d.score}/100)</span></div>
           <div class="tk-kv ${d.pwned_count>0?'tk-danger':''}"><span class="tk-k">Breaches</span><span class="tk-v">${d.pwned_count<0?'offline':'found in '+d.pwned_count.toLocaleString()+' breaches'}</span></div>
           ${d.issues.map(i=>`<div class="tk-issue">⚠ ${esc(i)}</div>`).join('')}`;
      } catch(e) { r.textContent='Error — is the server running?'; }
    });
    pwIn.addEventListener('keydown', e => { if(e.key==='Enter') $('#tkPwCheck').click(); });
    const pwRoast = $('#tkPwRoast');
    if (pwRoast) pwRoast.addEventListener('click', async () => {
      const pw = pwIn.value; if (!pw) { pwIn.focus(); return; }
      const r = document.querySelector('#tkPwResult'); r.hidden=false; r.textContent='🔥 Roasting…';
      try {
        const d = await (await fetch('/api/security/roast-password', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({password:pw}) })).json();
        r.innerHTML = d.error ? esc(d.error)
          : `<div style="line-height:1.5;border-left:3px solid var(--high);padding-left:9px">🎭 ${esc(d.roast||'(speechless)')}</div>`;
        try { if (window.Academy) window.Academy.award(5, 'Password roast'); } catch(e) { /* noop */ }
      } catch(e) { r.textContent='Roast service offline — is the server running?'; }
    });

    // --- Hash ---
    $('#tkHashRun').addEventListener('click', async () => {
      const t = $('#tkHashInput').value, a = $('#tkHashAlgo').value;
      const r = document.querySelector('#tkHashResult'); r.hidden=false; r.textContent='Hashing…';
      try {
        const d = await (await fetch('/api/security/hash', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({text:t, algo:a}) })).json();
        r.innerHTML = d.error ? esc(d.error) :
          `<div class="tk-kv"><span class="tk-k">${esc(d.algorithm)}</span><span class="tk-v tk-mono tk-break">${esc(d.hash)}</span></div>`;
      } catch(e) { r.textContent='Error.'; }
    });
    $('#tkHashInput').addEventListener('keydown', e => { if(e.key==='Enter') $('#tkHashRun').click(); });

    // --- JWT ---
    $('#tkJwtRun').addEventListener('click', async () => {
      const t = $('#tkJwtInput').value.trim();
      const r = document.querySelector('#tkJwtResult'); r.hidden=false; r.textContent='Decoding…';
      try {
        const d = await (await fetch('/api/security/jwt', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({token:t}) })).json();
        if(d.error) { r.textContent=d.error; return; }
        r.innerHTML = `<div class="tk-kv"><span class="tk-k">Header</span><span class="tk-v tk-mono tk-break">${esc(JSON.stringify(d.header))}</span></div>
          <div class="tk-kv"><span class="tk-k">Payload</span><span class="tk-v tk-mono tk-break">${esc(JSON.stringify(d.payload))}</span></div>
          <div class="tk-kv"><span class="tk-k">Signed</span><span class="tk-v">${d.signature_present?'✓ present (unverified)':'✕ missing'}</span></div>
          <div class="tk-warn">${esc(d.note)}</div>`;
      } catch(e) { r.textContent='Error.'; }
    });

    // --- IP lookup ---
    $('#tkIpRun').addEventListener('click', async () => {
      const ip = $('#tkIpInput').value.trim();
      const r = document.querySelector('#tkIpResult'); r.hidden=false; r.textContent='Looking up…';
      try {
        const d = await (await fetch('/api/security/ip', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ip}) })).json();
        if(d.error) { r.textContent=d.error; return; }
        if(d.note && !d.country) { r.textContent=d.note; return; }
        tkResult(r, { '🌍 Country': d.country, '🏙 City': (d.city||'')+(d.region?', '+d.region:''), '🏢 ISP': d.isp||d.org, '📡 ASN': d.asn, '🔄 Reverse DNS': d.reverse_dns||'—', '🕵️ Proxy/VPN': d.is_proxy_or_vpn==null?'—':(d.is_proxy_or_vpn?'⚠ Yes':'No'), '🖥 Datacenter': d.is_hosting_datacenter==null?'—':(d.is_hosting_datacenter?'⚠ Yes':'No') });
      } catch(e) { r.textContent='Error.'; }
    });
    $('#tkIpInput').addEventListener('keydown', e => { if(e.key==='Enter') $('#tkIpRun').click(); });
  })();

  // inject the Talos mascot into the welcome screen on first paint
  (() => { const mk = document.querySelector('#welcome .welcome-mark'); if (mk && !mk.dataset.built) { mk.innerHTML = talosMascot(); mk.dataset.built = '1'; } })();
  renderScanHistory();
  checkHealth();
  input.focus();
})();
