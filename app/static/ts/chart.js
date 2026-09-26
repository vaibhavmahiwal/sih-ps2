/* TraceSeal — shared client helpers: API calls, icons, chart drawings.
   No network beyond this server; no libraries. */
(function () {
  "use strict";
  const TS = (window.TS = {});

  TS.$ = (sel, root) => (root || document).querySelector(sel);
  TS.$$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  TS.esc = (v) =>
    String(v == null ? "" : v).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // ------------------------------------------------------------------ API
  class ApiError extends Error {
    constructor(status, detail) {
      super(detail || "request failed (" + status + ")");
      this.status = status;
    }
  }
  TS.ApiError = ApiError;

  async function parse(r) {
    let j = null;
    try { j = await r.json(); } catch (_) { j = null; }
    if (!r.ok) {
      let d = j && (j.detail || j.error);
      if (Array.isArray(d)) d = d.map((x) => x.msg).join("; ");
      throw new ApiError(r.status, d || r.statusText);
    }
    return j;
  }
  TS.post = async (path, body) =>
    parse(await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
                              body: JSON.stringify(body || {}) }));
  TS.form = async (path, fd) => parse(await fetch(path, { method: "POST", body: fd }));
  TS.get = async (path, params) => {
    const q = params ? "?" + new URLSearchParams(params).toString() : "";
    return parse(await fetch(path + q));
  };

  // busy-state wrapper for buttons: disables, spins, restores
  TS.busy = async (btn, fn) => {
    if (btn) btn.setAttribute("aria-busy", "true");
    try { return await fn(); } finally { if (btn) btn.removeAttribute("aria-busy"); }
  };

  // ------------------------------------------------------------------ toasts
  TS.toast = (msg, kind) => {
    let host = TS.$(".toasts");
    if (!host) {
      host = document.createElement("div");
      host.className = "toasts";
      host.setAttribute("role", "status");
      host.setAttribute("aria-live", "polite");
      document.body.appendChild(host);
    }
    const t = document.createElement("div");
    t.className = "toast " + (kind || "");
    t.innerHTML = TS.icon(kind === "bad" ? "alert" : "check") + "<span></span>";
    t.lastChild.textContent = msg;
    host.appendChild(t);
    setTimeout(() => { t.style.transition = "opacity .3s"; t.style.opacity = "0"; }, kind === "bad" ? 6500 : 3800);
    setTimeout(() => t.remove(), kind === "bad" ? 7000 : 4300);
  };

  // ------------------------------------------------------------------ icons
  // one stroke family, drawn for this product (no glyph substitutes)
  const P = {
    seal: '<path d="M12 2.8 4.5 5.6v5.6c0 4.6 3.1 8.3 7.5 9.9 4.4-1.6 7.5-5.3 7.5-9.9V5.6Z"/><path d="M12 7.2v9.4M7.3 11.9h9.4"/><path d="m12 7.2 1.3 3.4 3.4 1.3-3.4 1.3L12 16.6l-1.3-3.4-3.4-1.3 3.4-1.3Z"/>',
    send: '<path d="M21 3 10.5 13.5"/><path d="M21 3 14.5 21l-4-7.5L3 9.5Z"/>',
    inbox: '<path d="M3 13h5l1.5 2.5h5L16 13h5"/><path d="M5.5 5h13L21 13v6H3v-6Z"/>',
    doc: '<path d="M14 3H6.5v18h11V6.5Z"/><path d="M14 3v3.5h3.5M9 11h6M9 14.5h6M9 18h3.5"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="1.5"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>',
    unlock: '<rect x="5" y="10.5" width="14" height="10" rx="1.5"/><path d="M8 10.5V7.5a4 4 0 0 1 7.6-1.7"/>',
    key: '<circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M16.5 6.5l2.5 2.5M14 9l2 2"/>',
    sign: '<path d="M4 20c2.5 0 3.5-7 5.5-7s1.5 4 3.5 4 2-3 3.5-3S18 16 20 16"/><path d="M15 3.5 19.5 8 11 16.5H6.5V12Z"/>',
    ledger: '<path d="M4 5.5h16M4 12h16M4 18.5h16"/><circle cx="7.5" cy="5.5" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="16.5" cy="18.5" r="1.3"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4.5 21c.8-4 3.8-6 7.5-6s6.7 2 7.5 6"/>',
    users: '<circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 20c.6-3.5 3.1-5.3 6.5-5.3s5.9 1.8 6.5 5.3"/><path d="M15.5 5.2a3.5 3.5 0 0 1 0 6.6M17.5 14.9c2.2.6 3.6 2.3 4 5.1"/>',
    trace: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 5 5M11 7.5v7M7.5 11h7"/>',
    light: '<circle cx="12" cy="19" r="1.6"/><path d="M12 17.4c-1.2-3.4-1.2-7.8 0-13.2 1.2 5.4 1.2 9.8 0 13.2Z"/>',
    anchor: '<circle cx="12" cy="5" r="2"/><path d="M12 7v14M8.5 10.5h7M4.5 13.5c0 4.2 3.4 7.5 7.5 7.5s7.5-3.3 7.5-7.5"/>',
    check: '<path d="m4.5 12.5 5 5 10-11"/>',
    x: '<path d="M6 6l12 12M18 6 6 18"/>',
    alert: '<path d="M12 3.5 2.5 20h19Z"/><path d="M12 10v4.5M12 17.2v.3"/>',
    refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4.5V11h-6.5"/>',
    download: '<path d="M12 3.5v12M7 11l5 5 5-5M4.5 20.5h15"/>',
    upload: '<path d="M12 16V4M7 8.5l5-5 5 5M4.5 20.5h15"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    power: '<path d="M12 3v8"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/>',
    heal: '<path d="M12 20.5s-8-4.6-8-10.4A4.4 4.4 0 0 1 12 7.6a4.4 4.4 0 0 1 8 2.5c0 5.8-8 10.4-8 10.4Z"/><path d="M12 10.5v5M9.5 13h5"/>',
    out: '<path d="M14 4.5h5.5v15H14"/><path d="M10 8.5 6.5 12l3.5 3.5M6.5 12h9"/>',
    chevron: '<path d="m9 6 6 6-6 6"/>',
    scale: '<path d="M12 3.5v17M7 20.5h10M5 7.5h14"/><path d="M5 7.5 2.5 13a2.5 2.5 0 0 0 5 0Zm14 0L16.5 13a2.5 2.5 0 0 0 5 0Z"/>',
    folder: '<path d="M3 6.5h6.5l2 2.5H21v10.5H3Z"/>',
    flask: '<path d="M9.5 3.5h5M10.5 3.5v6L4.8 18.6A1.3 1.3 0 0 0 6 20.5h12a1.3 1.3 0 0 0 1.2-1.9L13.5 9.5v-6"/><path d="M7.5 14.5h9"/>',
    book: '<path d="M4 5.5A2 2 0 0 1 6 3.5h14v14H6a2 2 0 0 0-2 2Z"/><path d="M4 19.5A2 2 0 0 0 6 21.5h14v-4"/>',
    clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    ban: '<circle cx="12" cy="12" r="8.5"/><path d="m6 6 12 12"/>',
  };
  TS.icon = (name, cls) =>
    '<svg class="i ' + (cls || "") + '" viewBox="0 0 24 24" aria-hidden="true">' + (P[name] || "") + "</svg>";
  TS.mark = (size) =>
    '<span class="mark"><svg width="' + (size || 30) + '" height="' + (size || 30) +
    '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true">' +
    P.seal + "</svg></span>";

  // ------------------------------------------------------------------ lights
  // A chart light: position dot + magenta flare. state: on | off | bad
  TS.flare = (h) =>
    '<svg width="' + (h ? h * 0.55 : 14) + '" height="' + (h || 26) + '" viewBox="0 0 12 26" aria-hidden="true">' +
    '<path class="flare" d="M6 22.5C4.1 16.5 4.1 9.2 6 1.5c1.9 7.7 1.9 15 0 21Z"/>' +
    '<circle class="dot" cx="6" cy="23" r="2.2"/></svg>';

  TS.lights = (health) => {
    // health: /api/ledger/health response, or /api/status ledger map
    const names = ["A", "B", "C"];
    return names.map((n, i) => {
      const v = (health && (health["node" + i])) || {};
      const state = v.online === false ? "off" : (v.chain_ok === false || v.note) ? "bad" : v.online ? "on" : "off";
      const txt = state === "on" ? "Fl " + (i + 2) + "s" : state === "off" ? "extinguished" : "fault";
      return '<span class="light ' + state + '" title="Ledger node ' + n + ': ' + txt + '">' + TS.flare(26) +
        '<span class="lbl"><b>Node ' + n + "</b><i>" + txt + "</i></span></span>";
    }).join("");
  };

  // ------------------------------------------------------------------ chart art
  // A harbour plate drawn in chart grammar: depth tints, contours, soundings,
  // a coastline in land buff, and a magenta track. Deterministic.
  function rng(seed) {
    let s = seed >>> 0;
    return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296);
  }
  function blob(cx, cy, r, wobble, n, rnd) {
    const pts = [];
    for (let k = 0; k < n; k++) {
      const a = (k / n) * Math.PI * 2;
      const rr = r * (1 + (rnd() - 0.5) * wobble);
      pts.push([cx + Math.cos(a) * rr, cy + Math.sin(a) * rr * 0.72]);
    }
    // closed quadratic smoothing: curve through the midpoints, pulled by each point
    const mid = (a, b) => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
    const f = (p) => p[0].toFixed(1) + " " + p[1].toFixed(1);
    let d = "M" + f(mid(pts[n - 1], pts[0]));
    for (let k = 0; k < n; k++) d += " Q" + f(pts[k]) + " " + f(mid(pts[k], pts[(k + 1) % n]));
    return d + "Z";
  }
  TS.harbour = (opts) => {
    const o = Object.assign({ w: 1000, h: 640, seed: 26237, soundings: 70, grid: true, align: "xMidYMid",
                               compass: { x: 0.84, y: 0.7, r: 0.12 }, avoid: [] }, opts || {});
    const keep = o.avoid.slice();
    if (o.compass) keep.push([o.w * o.compass.x, o.h * o.compass.y, Math.min(o.w, o.h) * o.compass.r + 18]);
    const rnd = rng(o.seed);
    const W = o.w, H = o.h;
    // coast: land mass along the left/bottom edge
    let coast = "M0 0 L" + (W * 0.2) + " 0 ";
    const steps = 14;
    for (let k = 1; k <= steps; k++) {
      const t = k / steps;
      const x = W * (0.2 + 0.08 * Math.sin(t * 5.3) + 0.05 * rnd()) - (t > 0.55 ? (t - 0.55) * W * 0.25 : 0);
      coast += "L" + x.toFixed(1) + " " + (H * t * 0.78).toFixed(1) + " ";
    }
    coast += "L" + (W * 0.42) + " " + (H * 0.8) + " L" + (W * 0.7) + " " + (H * 0.845) + " L" + W + " " + (H * 0.8) + " L" + W + " " + H + " L0 " + H + "Z";
    const shoal2 = blob(W * 0.3, H * 0.62, W * 0.26, 0.35, 11, rnd);
    const shoal1 = blob(W * 0.33, H * 0.58, W * 0.4, 0.3, 12, rnd);
    const bank = blob(W * 0.78, H * 0.28, W * 0.09, 0.5, 9, rnd);
    let s = '<svg class="chartart" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="' + o.align + ' slice" aria-hidden="true">';
    s += '<rect width="' + W + '" height="' + H + '" fill="var(--paper)"/>';
    s += '<path d="' + shoal1 + '" fill="var(--shoal)"/>';
    s += '<path d="' + shoal2 + '" fill="var(--shoal-2)"/>';
    s += '<path d="' + bank + '" fill="var(--shoal)" stroke="var(--rule-2)" stroke-width="1" stroke-dasharray="5 3"/>';
    s += '<path d="' + shoal1 + '" fill="none" stroke="var(--rule-2)" stroke-width="1"/>';
    s += '<path d="' + shoal2 + '" fill="none" stroke="var(--rule-2)" stroke-width="1" stroke-dasharray="6 4"/>';
    if (o.grid) {
      for (let x = W / 8; x < W; x += W / 8) s += '<line x1="' + x + '" y1="0" x2="' + x + '" y2="' + H + '" stroke="var(--rule)" stroke-width=".7"/>';
      for (let y = H / 6; y < H; y += H / 6) s += '<line x1="0" y1="' + y + '" x2="' + W + '" y2="' + y + '" stroke="var(--rule)" stroke-width=".7"/>';
    }
    s += '<path d="' + coast + '" fill="var(--land)" stroke="var(--ink)" stroke-width="1.4"/>';
    // soundings in italic, deeper offshore
    s += '<g font-family="Barlow" font-style="italic" font-size="13" fill="var(--ink-3)" opacity=".8">';
    const placed = [];
    for (let k = 0; k < o.soundings; k++) {
      const x = W * (0.3 + rnd() * 0.68), y = H * (0.05 + rnd() * 0.78);
      if (keep.some((z) => z.length === 3 ? Math.hypot(x - z[0], y - z[1]) < z[2]
                                           : x > z[0] && x < z[2] && y > z[1] && y < z[3])) { rnd(); rnd(); continue; }
      // soundings never print on each other either
      if (placed.some((q) => Math.abs(q[0] - x) < 34 && Math.abs(q[1] - y) < 20)) { rnd(); rnd(); continue; }
      placed.push([x, y]);
      const depth = Math.max(2, Math.round((x / W) * 38 + rnd() * 9 - (y / H) * 6));
      s += '<text x="' + x.toFixed(0) + '" y="' + y.toFixed(0) + '">' + depth + (rnd() > 0.7 ? "<tspan font-size='9' dy='3'>" + Math.floor(rnd() * 9) + "</tspan>" : "") + "</text>";
    }
    s += "</g>";
    // compass rose
    if (!o.compass) return s + "</svg>";
    const cx = W * o.compass.x, cy = H * o.compass.y, R = Math.min(W, H) * o.compass.r;
    s += '<g stroke="var(--magenta)" fill="none" opacity=".75">';
    s += '<circle cx="' + cx + '" cy="' + cy + '" r="' + R + '" stroke-width="1"/>';
    s += '<circle cx="' + cx + '" cy="' + cy + '" r="' + (R * 0.78) + '" stroke-width=".7"/>';
    for (let d = 0; d < 360; d += 10) {
      const a = (d * Math.PI) / 180, r1 = d % 30 === 0 ? R * 0.86 : R * 0.92;
      s += '<line x1="' + (cx + Math.sin(a) * r1).toFixed(1) + '" y1="' + (cy - Math.cos(a) * r1).toFixed(1) + '" x2="' + (cx + Math.sin(a) * R).toFixed(1) + '" y2="' + (cy - Math.cos(a) * R).toFixed(1) + '" stroke-width=".8"/>';
    }
    s += '<path d="M' + cx + " " + (cy - R * 0.74) + " L" + (cx + R * 0.1) + " " + cy + " L" + cx + " " + (cy + R * 0.74) + " L" + (cx - R * 0.1) + " " + cy + 'Z" fill="var(--magenta)" fill-opacity=".85" stroke="none"/>';
    s += '<path d="M' + (cx - R * 0.74) + " " + cy + " L" + cx + " " + (cy - R * 0.1) + " L" + (cx + R * 0.74) + " " + cy + " L" + cx + " " + (cy + R * 0.1) + 'Z" fill="none" stroke-width="1"/>';
    s += '<text x="' + cx + '" y="' + (cy - R - 8) + '" text-anchor="middle" font-family="Barlow Condensed" font-weight="600" font-size="14" fill="var(--magenta)" stroke="none">N</text>';
    s += "</g></svg>";
    return s;
  };

  // ------------------------------------------------------------------ soundings plot
  // Trace result as a strip of soundings against the 6σ safety contour.
  // Water shallower than the contour is tinted: no accusation is possible there.
  TS.soundings = (t) => {
    const T = t.threshold || 6;
    const rows = (t.ranking || []).slice(0, 8);
    if (!rows.length) return '<div class="empty"><h3>No candidates</h3><p>No enrolled decryption sessions exist for this document yet.</p></div>';
    const zmax = Math.max(T * 1.6, ...rows.map((r) => r.z)) * 1.08;
    const W = 760, rowH = 44, top = 46, left = 150, right = 30;
    const H = top + rows.length * rowH + 40;
    const X = (z) => left + (Math.max(0, z) / zmax) * (W - left - right);
    const best = t.best || {};
    const verdict = t.verdict;
    let s = '<svg class="soundplot" viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Trace scores against the 6 sigma threshold">';
    s += '<rect x="' + left + '" y="' + (top - 16) + '" width="' + (X(T) - left) + '" height="' + (rows.length * rowH + 16) + '" fill="var(--shoal)"/>';
    s += '<rect x="' + left + '" y="' + (top - 16) + '" width="' + (X(Math.min(t.null_max_abs_z || 0, T)) - left) + '" height="' + (rows.length * rowH + 16) + '" fill="var(--shoal-2)"/>';
    // axis ticks
    for (let z = 0; z <= zmax; z += zmax > 40 ? 10 : 2) {
      s += '<line x1="' + X(z) + '" y1="' + (top - 16) + '" x2="' + X(z) + '" y2="' + (top + rows.length * rowH) + '" stroke="var(--rule)" stroke-width=".8"/>';
      s += '<text x="' + X(z) + '" y="' + (top + rows.length * rowH + 20) + '" text-anchor="middle" font-family="Barlow" font-size="12" fill="var(--ink-3)">' + z + "σ</text>";
    }
    // the safety contour
    s += '<line class="contour" x1="' + X(T) + '" y1="' + (top - 26) + '" x2="' + X(T) + '" y2="' + (top + rows.length * rowH + 4) + '" stroke="var(--magenta)" stroke-width="2" stroke-dasharray="7 4"/>';
    s += '<text x="' + (X(T) + 8) + '" y="' + (top - 26) + '" font-family="Barlow Condensed" font-weight="600" font-size="14" letter-spacing="1.5" fill="var(--magenta)">' + T + "σ SAFETY CONTOUR</text>";
    s += '<text x="' + (left + 8) + '" y="' + (top - 26) + '" font-family="Barlow" font-style="italic" font-size="13" fill="var(--ink-3)">no accusation possible</text>';
    rows.forEach((r, i) => {
      const y = top + i * rowH + rowH / 2;
      const isBest = r === rows[0] && verdict === "ATTRIBUTED";
      const rad = 3 + Math.min(9, Math.max(0, r.z) / zmax * 12);
      s += '<text x="' + (left - 14) + '" y="' + (y + 5) + '" text-anchor="end" font-family="Barlow" font-weight="600" font-size="15" fill="var(--ink)">' + TS.esc(r.recipient) +
        '<tspan font-family="JetBrains Mono" font-weight="400" font-size="12" fill="var(--ink-3)"> · ' + TS.esc(r.session) + "</tspan></text>";
      s += '<line x1="' + left + '" y1="' + y + '" x2="' + X(r.z) + '" y2="' + y + '" stroke="' + (isBest ? "var(--magenta)" : "var(--rule-2)") + '" stroke-width="' + (isBest ? 2 : 1) + '"' + (isBest ? "" : ' stroke-dasharray="2 3"') + "/>";
      if (isBest) s += '<circle class="ring" cx="' + X(r.z) + '" cy="' + y + '" r="' + (rad + 9) + '" fill="none" stroke="var(--magenta)" stroke-width="2"/>';
      s += '<circle cx="' + X(r.z) + '" cy="' + y + '" r="' + rad + '" fill="' + (isBest ? "var(--magenta)" : "var(--ink)") + '"/>';
      const tx = X(r.z) + rad + (isBest ? 16 : 8);
      const anchorEnd = tx > W - 70;
      s += '<text x="' + (anchorEnd ? X(r.z) - rad - 10 : tx) + '" y="' + (y + 5) + '"' + (anchorEnd ? ' text-anchor="end"' : "") + ' font-family="Barlow" font-style="italic" font-weight="600" font-size="15" fill="' + (isBest ? "var(--magenta)" : "var(--ink-2)") + '">' + r.z.toFixed(1) + "</text>";
    });
    s += "</svg>";
    return s;
  };

  // ------------------------------------------------------------------ fingerprint field
  // An illustration of a session mark, seeded by the session id: black/white
  // coefficient bars. The real mark is invisible and never shown.
  TS.fingerprint = (canvas, hex) => {
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    const g = canvas.getContext("2d");
    g.scale(dpr, dpr);
    g.fillStyle = "#FBFCFA"; g.fillRect(0, 0, w, h);
    let seed = 0;
    for (let k = 0; k < hex.length; k++) seed = (seed * 31 + hex.charCodeAt(k)) >>> 0;
    const r = rng(seed);
    let x = 0;
    g.fillStyle = "#101820";
    while (x < w) {
      const bw = 1 + Math.floor(r() * 4);
      if (r() > 0.5) g.fillRect(x, 0, bw, h * (0.55 + r() * 0.45));
      x += bw + (r() > 0.6 ? 1 : 0);
    }
    g.fillStyle = "#A3106C";
    const n = 256;
    for (let k = 0; k < n; k++) {
      if (r() > 0.5) g.fillRect((k / n) * w, h - 5, Math.max(1, w / n - 0.6), 5);
    }
  };

  // ------------------------------------------------------------------ time
  TS.ago = (ts) => {
    if (!ts) return "—";
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short" });
  };
  TS.initials = (name) => String(name || "?").split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
})();
