"use strict";
(function () {
  let PAGE = document.body.dataset.page;
  const $ = (s, r) => (r || document).querySelector(s);

  function h(tag, attrs, ...kids) {
    if (attrs && typeof attrs === "object" && !(attrs instanceof Node) && !Array.isArray(attrs) && "perm" in attrs) {
      if (!can(attrs.perm)) return null;
      attrs = Object.assign({}, attrs);
      delete attrs.perm;
    }
    const [name, ...cls] = tag.split(".");
    const el = document.createElement(name || "div");
    if (cls.length) el.className = cls.join(" ");
    if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) { kids.unshift(attrs); attrs = null; }
    for (const k in attrs || {}) {
      const v = attrs[k];
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith("on")) on(el, k.slice(2), v);
      else if (k === "class") el.className += " " + v;
      else if (k === "value") el.value = v;
      else if (k === "style") el.style.cssText = v;
      else if (k === "checked" || k === "disabled" || k === "selected") el[k] = !!v;
      else el.setAttribute(k, v === true ? "" : v);
    }
    const add = (c) => {
      if (c === null || c === undefined || c === false) return;
      if (Array.isArray(c)) c.forEach(add);
      else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    };
    kids.forEach(add);
    return el;
  }

  let ME = { admin: false, perms: [] };
  function can(p) {
    if (Array.isArray(p)) return p.every(can);
    return ME.admin || (p !== "admin" && ME.perms.includes(p));
  }
  async function settingsOrStatus() { return ME.admin ? api("/api/settings") : { status: await api("/api/status") }; }

  function on(el, type, fn) {
    if (!el._on) el._on = {};
    if (!el._on[type]) el.addEventListener(type, (e) => el._on[type] && el._on[type](e));
    el._on[type] = fn;
  }
  const keyOf = (n) => n.nodeType === 1 ? n.getAttribute("data-key") : null;
  const typingIn = (old, nu) => old === document.activeElement && old.id && old.id === nu.id && old.type === nu.type;
  function morph(old, nu) {
    if (old === nu) return old;
    if (old.nodeType !== nu.nodeType || old.nodeName !== nu.nodeName || keyOf(old) !== keyOf(nu) || old.nodeName === "CANVAS" || (/^(INPUT|SELECT|TEXTAREA)$/.test(old.nodeName) && !typingIn(old, nu)) || (nu.nodeType === 1 && nu.hasAttribute("data-ref"))) { old.replaceWith(nu); return nu; }
    if (old.nodeType === 3) { if (old.nodeValue !== nu.nodeValue) old.nodeValue = nu.nodeValue; return old; }
    if (old.nodeType !== 1) { old.replaceWith(nu); return nu; }
    for (const a of [...old.attributes]) if (!nu.hasAttribute(a.name)) old.removeAttribute(a.name);
    for (const a of [...nu.attributes]) if (old.getAttribute(a.name) !== a.value) { if (a.name === "style") old.style.cssText = nu.style.cssText; else old.setAttribute(a.name, a.value); }
    for (const k of ["checked", "disabled", "selected"]) if (k in nu && old[k] !== nu[k]) old[k] = nu[k];
    if ("value" in nu && old !== document.activeElement && old.value !== nu.value && old.type !== "file") old.value = nu.value;
    for (const t in old._on || {}) if (!(nu._on || {})[t]) old._on[t] = null;
    for (const t in nu._on || {}) on(old, t, nu._on[t]);
    morphKids(old, [...nu.childNodes]);
    return old;
  }
  function morphKids(el, kids) {
    const olds = [...el.childNodes], byKey = new Map();
    olds.forEach((n) => { const k = keyOf(n); if (k != null) byKey.set(k, n); });
    let i = 0;
    const used = new Set();
    kids.forEach((nu, at) => {
      const k = keyOf(nu);
      let m = k != null ? byKey.get(k) : null;
      if (k == null) { while (i < olds.length && (used.has(olds[i]) || keyOf(olds[i]) != null)) i++; if (i < olds.length && olds[i].nodeName === nu.nodeName) m = olds[i++]; }
      let n;
      if (m && !used.has(m)) { used.add(m); n = morph(m, nu); } else n = nu;
      if (el.childNodes[at] !== n) el.insertBefore(n, el.childNodes[at] || null);
    });
    while (el.childNodes.length > kids.length) el.lastChild.remove();
  }
  const orders = {};
  function stable(name, ctx, list, keyFn, newAtEnd) {
    const seen = {};
    list.forEach((x) => { const k = keyFn(x); seen[k] = (seen[k] || 0) + 1; x._key = seen[k] > 1 ? k + " #" + seen[k] : k; });
    const key = (x) => x._key;
    const o = orders[name];
    const by = new Map(list.map((x) => [key(x), x]));
    if (!o || o.ctx !== ctx) { orders[name] = { ctx, keys: list.map(key) }; return list; }
    const kept = o.keys.filter((k) => by.has(k)), fresh = list.map(key).filter((k) => !o.keys.includes(k));
    o.keys = newAtEnd ? kept.concat(fresh) : fresh.concat(kept);
    return o.keys.map((k) => by.get(k));
  }

  function fill(el, ...kids) { el.replaceChildren(); el.append(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false)); }

  let lastTap = null, apiBusy = false, changeBusy = false;
  document.addEventListener("pointerdown", (e) => {
    const el = e.target && e.target.closest && e.target.closest("button, a.btn, [role=button], label.check");
    if (el) lastTap = el;
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const el = e.target && e.target.closest && e.target.closest("button, a.btn, [role=button], label.check");
    if (!el) return;
    lastTap = el;
    if (el.getAttribute("role") === "button" && el.tagName !== "BUTTON" && e.target === el) { e.preventDefault(); el.click(); }
  }, true);
  function markBusy(el) {
    if (!el || !el.isConnected) return null;
    if (el.tagName === "LABEL") {
      const inp = el.querySelector("input");
      if (inp) { inp.disabled = true; inp.setAttribute("aria-busy", "true"); }
      el.classList.add("busy");
      return el;
    }
    el.classList.add("busy");
    el.setAttribute("aria-busy", "true");
    if ("disabled" in el) {
      if (el.dataset.wasDisabled === undefined) el.dataset.wasDisabled = el.disabled ? "1" : "0";
      el.disabled = true;
    }
    if (el.closest(".seg, .stack, .seg.onoff") && !el.classList.contains("on") && !el.classList.contains("isOn")) {
      el.classList.add("pending");
    }
    return el;
  }
  function clearBusy(el) {
    if (!el) return;
    el.classList.remove("busy", "pending");
    el.removeAttribute("aria-busy");
    if (el.tagName === "LABEL") {
      const inp = el.querySelector("input");
      if (inp) { inp.disabled = false; inp.removeAttribute("aria-busy"); }
      return;
    }
    if ("disabled" in el && el.dataset.wasDisabled !== undefined) {
      el.disabled = el.dataset.wasDisabled === "1";
      delete el.dataset.wasDisabled;
    }
  }
  async function api(path, body) {
    const writing = body !== undefined;
    if (writing && apiBusy) throw new Error("Still applying…");
    const tap = writing ? lastTap : null;
    if (writing) { apiBusy = true; markBusy(tap); document.documentElement.classList.add("api-busy"); }
    try {
      const opt = writing ? { method: "POST", headers: { "X-FG": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) } : {};
      const r = await fetch(path, Object.assign({ credentials: "same-origin", cache: "no-store" }, opt));
      let data = {};
      try { data = await r.json(); } catch (e) { data = {}; }
      if (r.status === 401 && data.redirect && (window.__demoPath ? window.__demoPath() : location.pathname) !== "/login") {
        let dest = data.redirect;
        if (dest === "/login" || dest.startsWith("/login?")) {
          const here = sameSitePath(window.__demoFull ? window.__demoFull() : (location.pathname + location.search));
          if (here && here !== "/login") dest = "/login?next=" + encodeURIComponent(here);
        }
        if ((window.__demoFull ? window.__demoFull() : (location.pathname + location.search)) !== dest) window.__fgNavigate(dest && dest.startsWith("/") ? dest : "/", true);
        throw new Error("redirect");
      }
      if (!r.ok) { const e = new Error(data.error || ("The gateway answered " + r.status + ".")); if (data.field) e.field = data.field; throw e; }
      return data;
    } finally {
      if (writing) {
        apiBusy = false;
        document.documentElement.classList.remove("api-busy");
        if (!changeBusy && tap && tap.isConnected) clearBusy(tap);
      }
    }
  }

  let OFFSET = 0;
  const pad = (n) => String(n).padStart(2, "0");
  function local(t) { const d = new Date((t + OFFSET) * 1000); return d; }
  let HOUR12 = true, DATE_FMT = "ymd";
  function applyTimePrefs(st) {
    if (!st) return;
    if (st.hour12 != null) HOUR12 = !!st.hour12;
    if (st.date_fmt) DATE_FMT = st.date_fmt;
  }
  function fmtTime(d) {
    let h = d.getUTCHours(), m = pad(d.getUTCMinutes());
    if (!HOUR12) return pad(h) + ":" + m;
    const ap = h >= 12 ? " PM" : " AM";
    h = h % 12; if (!h) h = 12;
    return h + ":" + m + ap;
  }
  function fmtDate(d) {
    const y = d.getUTCFullYear(), mo = pad(d.getUTCMonth() + 1), day = pad(d.getUTCDate());
    if (DATE_FMT === "mdy") return mo + "/" + day + "/" + y;
    if (DATE_FMT === "dmy") return day + "/" + mo + "/" + y;
    return y + "-" + mo + "-" + day;
  }
  function when(t) {
    if (!t) return "never";
    const d = local(t), today = local(Math.floor(Date.now() / 1000));
    const hm = fmtTime(d);
    const same = d.toISOString().slice(0, 10) === today.toISOString().slice(0, 10);
    const yday = local(Math.floor(Date.now() / 1000) - 86400);
    const isYday = d.toISOString().slice(0, 10) === yday.toISOString().slice(0, 10);
    if (same) return "Today " + hm;
    if (isYday) return "Yesterday " + hm;
    return fmtDate(d) + " " + hm;
  }
  function bytes(n) {
    n = Number(n) || 0;
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n)) + " " + u[i];
  }
  const rate = (n) => bytes(n) + "/s";
  function dur(s) {
    s = Number(s) || 0;
    const d = Math.floor(s / 86400), hr = Math.floor(s / 3600) % 24, m = Math.floor(s / 60) % 60;
    if (d) return d + "d " + hr + "h";
    if (hr) return hr + "h " + m + "m";
    return m + "m";
  }
  function dualUp(st) {
    const dev = "Device Up " + dur(st && st.uptime);
    if (st && st.daemon_uptime != null) return dev + " · FoilGateway Up " + dur(st.daemon_uptime);
    return dev;
  }

  const GLOSS = {
    WAN: "The port with the cable to your modem or router.",
    LAN: "The side toward your switch, Wi-Fi and devices.",
    SSH: "A way to log in to the gateway from a terminal.",
    MAC: "A device’s hardware address on the network.",
    CIDR: "A way to write a range of addresses, like 10.0.0.0/8.",
    HTTPS: "The encrypted web address for this settings page.",
    DHCP: "How devices get their network address automatically, usually from your router.",
    DNS: "How devices turn names like example.com into addresses.",
    IPv6: "The newer kind of internet address. Most homes use it next to the older IPv4.",
    "Block All Telemetry": "Telemetry is usage and diagnostic data devices send to their makers or others. This stops the known addresses for it.",
    "Threat Lists": "Downloaded lists of known bad networks and botnet servers (Spamhaus DROP / DROPv6, abuse.ch Feodo).",
    "Block Encrypted DNS (Port 853)": "DNS over TLS (DoT) hides name lookups on port 853, which can skip name-based blocks. This stops it.",
    "Strict Outbound": "Only new connections out to the internet that match your rules get through.",
    "Block IPv6": "When On, no IPv6 traffic passes the gateway onto your network.",
    "Stronger Device Identity": "Keeps recognizing a phone that changes its hardware (MAC) address for privacy.",
    ONT: "The box your fiber internet provider installs, which connects the fiber line to your network.",
    NAT: "Lets all your devices share the one internet address your provider gives you.",
    "Double NAT": "Two routers in a row both sharing addresses. Most things still work, but port forwards, games and the VPN can have trouble.",
    CGNAT: "Your provider shares one internet address between many customers. Browsing works, but nothing from outside can reach your network.",
    VLAN: "A way to split one network into separate groups, each with its own number (tag).",
    SQM: "Smart queue management keeps calls and games smooth while something big is downloading or uploading.",
    PPPoE: "A way some internet providers make you sign in with a username and password before you get online.",
    DoH: "DNS over HTTPS hides name lookups inside encrypted web traffic, which can skip name-based blocks.",
    UPnP: "Lets apps and games open ports on the router by themselves.",
  };
  function gloss(word) {
    const tip = GLOSS[word];
    if (!tip) return word;
    return h("span.gloss", { title: tip, tabindex: 0 }, word, h("span.gloss-tip", h("b", word), tip));
  }

  const POLICY = { trusted: "Trusted", normal: "Normal", lan_only: "Local Network Only", block: "Block All" };
  const MODE = { normal: "Normal", audit: "Audit", lan_only: "Local Network Only", block_all: "Block Everything" };
  const CARDS = [
    { id: "mode", label: "Mode", on: true },
    { id: "path", label: "Traffic Path", on: true },
    { id: "wan", label: "WAN speed", on: true },
    { id: "lan", label: "LAN speed", on: true },
    { id: "countries", label: "Countries Now", on: true },
    { id: "devices", label: "Devices online", on: true },
    { id: "cpu", label: "CPU load", on: true },
    { id: "temp", label: "CPU Temperature", on: true },
    { id: "disk", label: "Disk", on: true },
    { id: "memory", label: "Memory", on: true },
    { id: "blocked", label: "Blocked Today", on: true },
  ];
  const cardOn = (st, c) => (st.cards && c.id in st.cards ? st.cards[c.id] : c.on);
  const CARD_MIN = 165, CARD_GAP = 8;
  function cardCols(n, width) {
    if (n <= 1) return 1;
    const fit = Math.max(1, Math.min(n, Math.floor((width + CARD_GAP) / (CARD_MIN + CARD_GAP))));
    return Math.ceil(n / Math.ceil(n / fit));
  }
  function layCards(el) {
    if (!el) return;
    const n = el.children.length, cols = cardCols(n, el.clientWidth);
    const v = "repeat(" + cols + ", minmax(0, 1fr))";
    if (el.style.gridTemplateColumns !== v) el.style.gridTemplateColumns = v;
    [...el.children].forEach((c, i) => c.classList.toggle("span", cols > 1 && n % cols === 1 && i === n - 1));
  }
  const qp0 = { get: (k) => new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search).get(k), has: (k) => new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search).has(k) };
  function bits(n) {
    n = Number(n) || 0;
    const u = ["b/s", "kb/s", "Mb/s", "Gb/s"];
    let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n)) + " " + u[i];
  }
  function thrPut(bps) {
    let n = (Number(bps) || 0) / 8;
    const u = ["B/s", "KB/s", "MB/s", "GB/s"];
    let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    const whole = Math.floor(n + 1e-9);
    const frac = ((n - whole) + 1e-9).toFixed(2).slice(1);
    const nb = " ";
    const digits = String(whole).padStart(4, nb) + frac;
    const unit = (u[i] + nb + nb + nb + nb).slice(0, 4);
    return h("span.thr-val", h("span.thr-digits", digits), h("span.thr-unit", unit));
  }
  function speedLines(p, bps) {
    if (!(p && p.link)) return portMissing(p);
    return h("div.thr",
      h("div.thr-row", h("span.thr-lab", "In"), h("span.thr-num.in", thrPut(bps[0]))),
      h("div.thr-row", h("span.thr-lab", "Out"), h("span.thr-num.out", thrPut(bps[1]))));
  }
  function portMissing(p) { return p ? (p.link ? (p.speed || "link") : "no cable") : "missing"; }
  const pill = (p) => h("span.pill." + p, POLICY[p] || p);

  const overlay = h("div.overlay", { hidden: true });
  document.body.append(overlay);
  let boxReturn = null;
  const focusables = () => [...overlay.querySelectorAll("button, a[href], input, select, textarea, [tabindex]:not([tabindex='-1'])")].filter((x) => !x.disabled && x.offsetParent !== null);
  function showBox(...kids) {
    const wasOpen = !overlay.hidden;
    const at = wasOpen ? focusables().indexOf(document.activeElement) : -1;
    if (!wasOpen) boxReturn = document.activeElement;
    const box = h("div.box", { role: "dialog", "aria-modal": "true", tabindex: "-1" }, kids);
    const title = box.querySelector("h2, h3");
    if (title) { title.id = "box-title"; box.setAttribute("aria-labelledby", "box-title"); }
    overlay.replaceChildren(box); overlay.hidden = false;
    if (wasOpen && at >= 0 && focusables()[at]) { focusables()[at].focus(); return; }
    const first = focusables().find((x) => x.matches("input, select, textarea")) || focusables()[0];
    (first || box).focus();
  }
  function hideBox() {
    overlay.hidden = true; overlay.replaceChildren();
    if (boxReturn && boxReturn.isConnected && boxReturn.focus) boxReturn.focus();
    boxReturn = null;
  }
  overlay.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      const c = [...overlay.querySelectorAll("button")].find((b) => /^(Cancel|Close|Not now)$/i.test(b.textContent.trim()));
      if (c) { e.preventDefault(); c.click(); }
    } else if (e.key === "Tab") {
      const f = focusables(); if (!f.length) return;
      const i = f.indexOf(document.activeElement);
      if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && i === f.length - 1) { e.preventDefault(); f[0].focus(); }
    }
  });
  const openFolds = new Set();
  function foldKeyToggle(key, ev) {
    if (ev) { ev.preventDefault(); ev.stopPropagation(); }
    if (openFolds.has(key)) { openFolds.delete(key); openFolds.add(key + ":seen"); }
    else { openFolds.add(key); openFolds.add(key + ":seen"); }
  }
  function foldEl(key, summaryText, bodyKids, cls) {
    const open = openFolds.has(key);
    const tag = "details." + (cls || "fold");
    return h(tag, open ? { open: true, "data-fold": key } : { "data-fold": key },
      h("summary", { onclick: (e) => { foldKeyToggle(key, e); const d = e.currentTarget.parentElement; if (d) d.open = openFolds.has(key); } }, summaryText),
      ...(Array.isArray(bodyKids) ? bodyKids : [bodyKids]));
  }

  function helpReach() {
    showBox(
      h("h3", "If You Can’t Reach This Page"),
      h("p", "Use these in order. Most lockouts clear on their own."),
      h("ol.help",
        h("li", h("b", "Use a safety computer. "), "The computer you added during setup can always open this page, whatever else you changed."),
        h("li", h("b", "Wait about 3 minutes. "), "A change that cuts you off undoes itself within the rollback timer (usually 3 minutes) if this browser can’t reach the gateway."),
        h("li", h("b", "Log in over SSH, then run: "), h("code", "foilgw rollback"), " to put the last good settings back, or ", h("code", "foilgw rollback-version"), " to go to the previous release."),
        h("li", h("b", "Pulling the power is safe. "), "Unplug the gateway, wait a few seconds, plug it back in. Settings stay; only the running state restarts.")),
      h("p.hint", "This help is linked from every confirm dialog that can lock you out."),
      h("div.acts", h("button", { onclick: hideBox }, "Close")));
  }
  function helpLink() {
    return h("p.hint", h("a", { href: "#", onclick: (e) => { e.preventDefault(); helpReach(); } }, "If you can’t reach this page"));
  }

  function undoHint(secs) {
    const n = Number(secs) || 180;
    const label = n >= 60 ? (Math.round(n / 60) + " minute" + (Math.round(n / 60) === 1 ? "" : "s")) : (n + " seconds");
    return "If this page can’t reach the gateway afterwards, the change undoes itself within " + label + ".";
  }

  const MODE_HELP = {
    normal: "Applies the Normal protection level. Settings can be changed afterward.",
    audit: "Lets all traffic through and logs what would have been blocked.",
    lan_only: "Blocks traffic between the LAN and the internet.",
    block_all: "Blocks all traffic to and through the gateway. Safety computers can open the settings pages and connect over SSH. Both require signing in.",
  };
  function diffTable(rows) {
    if (!rows || !rows.length) return h("p.hint", "No settings change.");
    return h("table.compact.diff-why",
      h("thead", h("tr", h("th", "Setting"), h("th", "Now"), h("th", "After"))),
      h("tbody", rows.map((x) => h("tr",
        h("td", h("div", x.label), x.why ? h("div.hint", x.why) : null),
        h("td.mute", x.from),
        h("td", x.to)))));
  }
  async function previewAsk(title, applyBody, opts) {
    opts = opts || {};
    const danger = !!opts.danger;
    let prev;
    try {
      prev = await api("/api/firewall", Object.assign({ preview: true }, applyBody));
    } catch (e) {
      showBox(h("h3", title), h("p.bad", (e && e.message) || "Could not preview."), h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel")));
      return;
    }
    const rows = (prev && prev.diff) || [];
    const go = h("button" + (danger ? ".danger" : ""), { onclick: () => {
      hideBox();
      if (opts.afterOk) return opts.afterOk();
      change("/api/firewall", applyBody);
    } }, "OK");
    showBox(h("div.dlg",
      h("h3", title),
      opts.lead ? h("p", opts.lead) : null,
      h("p.hint", "These settings will change:"),
      diffTable(rows),
      opts.extra || null,
      helpLink(),
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go)));
  }
  function modeAsk(start, secs) {
    let pick = start || "audit";
    const body = h("div");
    const draw = () => {
      const danger = pick === "block_all" || pick === "lan_only";
      body.replaceChildren(
        h("h3", "Protection Mode"),
        h("p", "Pick a mode. The note below updates. Activate shows what will change."),
        h("div.seg.modepick", ["normal", "audit", "lan_only", "block_all"].map((m) =>
          h("button" + (pick === m ? ".on" + (m === "block_all" ? ".block" : "") : ""), { type: "button", onclick: () => { pick = m; draw(); } }, MODE[m]))),
        h("div.explain" + (pick === "block_all" ? ".badish" : pick === "lan_only" ? ".warnish" : ""), MODE_HELP[pick]),
        pick === "block_all" ? h("p.hint", "OK then asks you to type BLOCK before it takes effect.") : null,
        helpLink(),
        h("div.acts",
          h("button.quiet", { onclick: hideBox }, "Cancel"),
          h("button" + (danger ? ".danger" : ""), { onclick: () => {
            const applyBody = { mode: pick };
            hideBox();
            previewAsk("Apply " + MODE[pick] + "?", applyBody, {
              danger,
              lead: pick === "normal" ? "Protection Mode Normal sets the Normal protection level. You can fine-tune afterward." : null,
              afterOk: pick === "block_all" ? () => blockAsk(secs) : null,
            });
          } }, "Activate")));
    };
    showBox(body);
    draw();
  }
  function blockAsk(secs) {
    const typed = h("input", { placeholder: "BLOCK", autocomplete: "off" });
    const go = h("button.danger", { disabled: true, onclick: () => { hideBox(); change("/api/firewall", { mode: "block_all" }); } }, "Block Everything");
    typed.addEventListener("input", () => { go.disabled = typed.value.trim() !== "BLOCK"; });
    showBox(
      h("h3", "Block Everything?"),
      h("ul.warn",
        h("li", "Blocks all traffic to and through the gateway."),
        h("li", "Safety computers can open the settings pages and connect over SSH. Both require signing in.")),
      h("label", "Type BLOCK to go on"), typed,
      helpLink(),
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
    typed.focus();
  }

  function policyAsk(mac, label, cur, set) {
    let pick = cur;
    const body = h("div");
    const draw = () => {
      body.replaceChildren(
        h("h3", label + " · Policy"),
        h("p", "Pick a policy. The note below updates. Activate turns it on."),
        h("div.seg.modepick", ["trusted", "normal", "lan_only", "block"].map((p) =>
          h("button" + (pick === p ? ".on" + (p === "block" ? ".block" : "") : ""), { type: "button", onclick: () => { pick = p; draw(); } }, POLICY[p]))),
        h("div.explain" + (pick === "block" ? ".badish" : pick === "lan_only" ? ".warnish" : ""),
          pick === "block" ? (label + " loses traffic to and through the gateway until you change this policy again.")
          : pick === "lan_only" ? (label + " can reach other devices and the gateway, but not the internet.")
          : pick === "trusted" ? "Trusted skips the Blacklist, threat lists and countries."
          : "This device uses the internet under the network rules."),
        h("div.acts",
          h("button.quiet", { onclick: hideBox }, "Cancel"),
          h("button" + (pick === "block" ? ".danger" : ""), { onclick: () => { hideBox(); set({ policy: pick }); } }, "Activate")));
    };
    showBox(body);
    draw();
  }


  function restartAsk() {
    const err = h("div.err");
    const go = h("button.danger", { id: "restart-go", onclick: async () => {
      go.disabled = true;
      try { await api("/api/restart", {}); } catch (e) { err.textContent = e.message; go.disabled = false; return; }
      restartWait();
    } }, "Restart now");
    showBox(h("h3", "Restart FoilGateway?"),
      h("p", "While it restarts:"),
      h("ul.warn",
        h("li", "Every device behind the gateway loses the internet for a few seconds."),
        h("li", "Open connections, calls and downloads drop and have to start again."),
        h("li", "Everyone signed in to this page has to sign in again.")),
      h("p.hint", "This page reconnects on its own when the gateway is back."), err,
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
  }
  function rollbackAsk(rel) {
    const err = h("div.err");
    const go = h("button.danger", { id: "rollback-go", onclick: async () => {
      go.disabled = true;
      try { await api("/api/rollback-version", {}); } catch (e) { err.textContent = e.message; go.disabled = false; return; }
      restartWait("Rolling Back to " + rel.previous);
    } }, "Roll Back Now");
    const lost = (rel.lost || []);
    showBox(h("h3", "Roll Back to FoilGateway " + rel.previous + "?"),
      h("p", "Puts back the version from before the last update and restarts."),
      h("ul.warn",
        h("li", "Every device loses the internet for a few seconds."),
        h("li", "Open connections, calls and downloads drop."),
        h("li", "Everyone signed in has to sign in again."),
        lost.length ? h("li", "These changes since the update go back:", h("ul", lost.map((x) => h("li", x))))
          : (rel.schema_differs ? h("li", "Settings changed since the update may not carry over: settings go back to how they were when " + rel.current + " was installed.") : null)),
      h("p.hint", "You can come forward to " + rel.current + " again the same way. This page reconnects on its own."),
      helpLink(), err,
      h("div.acts",
        h("button.quiet", { onclick: hideBox }, "Cancel"),
        h("a.btn.quiet", { href: "/api/backup" }, "Download Backup First"),
        go));
  }
  async function restartWait(title) {
    const line = h("p.hint", "Waiting for it to stop…");
    showBox(h("h3", title || "Restarting"), h("p", "FoilGateway is restarting. Devices get the internet back in a few seconds."), line);
    const t0 = Date.now();
    let down = false;
    for (;;) {
      await new Promise((r) => setTimeout(r, 700));
      let up = false;
      try {
        const c = new AbortController(), k = setTimeout(() => c.abort(), 1500);
        up = (await fetch("/api/ping", { cache: "no-store", signal: c.signal })).ok;
        clearTimeout(k);
      } catch (e) { up = false; }
      if (!up && !down) { down = true; line.textContent = "Stopped. Waiting for it to come back…"; }
      if (up && (down || Date.now() - t0 > 15000)) { line.textContent = "Back. Reloading…"; runCurrentPage(); return; }
      if (Date.now() - t0 > 120000) { line.textContent = "It hasn't come back after two minutes. Check the gateway, then reload this page."; return; }
    }
  }
  function changeImportance(body) {
    if (!body || typeof body !== "object") return null;
    if (body.leave_audit || body.mode === "normal") return { title: "Normal Protection Is On", text: "Threat Lists and Whitelist Expiry are On. You can fine-tune any of these under Firewall → Hardening." };
    if (body.preset === "fortnox" || body.preset === "FortNox") return { title: "FortNox Applied", text: "Block All Telemetry and Strict Outbound are on, and Remote Desktop is blocked on the home network too. DNS and the ports devices already used keep working; anything new needs Allow on the Troubleshooter." };
    if (body.mode === "block_all") return { title: "Block Everything Is On", text: "All traffic to and through the gateway is blocked. Safety computers can open the settings pages and connect over SSH. Both require signing in. Turn this off from Firewall → Protection Mode when you are ready." };
    if (body.mode === "lan_only") return { title: "Local Network Only Is On", text: "Traffic between the LAN and the internet through the gateway is blocked. Devices can still reach FoilGateway. Turn this off from Firewall → Protection Mode when you are ready." };
    if (body.strict_outbound === true) return { title: "Strict Outbound Is On", text: "DNS and the ports your devices were already using keep working. Anything new is blocked until you Allow it on the Troubleshooter. Turn it off under Firewall → Hardening if something breaks." };
    if (body.block_vpn === true) return { title: "VPN Ports Are Blocked", text: "VPNs on their standard ports (WireGuard 51820, OpenVPN 1194, IPsec 500 and 4500) are stopped. VPN apps that use other ports, such as 443, still work. If a VPN you need stops working, turn this off under Firewall → Hardening." };
    if (body.block_ipv6 === true) return { title: "Block IPv6 Is On", text: "IPv6 forwarding is blocked across the gateway, including discovery and DHCPv6. Local discovery to the gateway itself still works. Turn it off under Firewall → Hardening if a device needs IPv6." };
    if (body.admin_from === "lan") return { title: "Settings: Local Network Only", text: "This page now answers only from devices behind the gateway. The router / internet side can no longer open it." };
    if (body.accept === "strict") return { title: "FortNox Applied", text: "Block All Telemetry and Strict Outbound are on, and Remote Desktop is blocked on the home network too. DNS and the ports devices already used keep working; anything new needs Allow on the Troubleshooter." };
    if (body.accept === "leave_audit") return { title: "Left Audit", text: "Everyday Normal protection is on now: threat lists and whitelist expiry." };
    if (body.accept === "admin_lan") return { title: "Settings: Local Network Only", text: "This page now answers only from devices behind the gateway. The router / internet side can no longer open it." };
    if (body.accept === "block_ipv6" || body.accept === "ipv6_off") return { title: "Block IPv6 Is On", text: "IPv6 forwarding is blocked across the gateway, including discovery and DHCPv6. Local discovery to the gateway itself still works. Turn it off under Firewall → Hardening if a device needs IPv6." };
    if (body.accept === "block_vpn") return { title: "VPN Ports Are Blocked", text: "VPNs on their standard ports (WireGuard 51820, OpenVPN 1194, IPsec 500 and 4500) are stopped. VPN apps that use other ports, such as 443, still work. If a VPN you need stops working, turn this off under Firewall → Hardening." };
    return null;
  }
  function ackKept(info) {
    return new Promise((resolve) => {
      showBox(h("h3", info.title), h("p", info.text), h("div.acts", h("button", { onclick: () => { hideBox(); resolve(true); } }, "OK")));
    });
  }
  async function confirmChange(res, port, importance) {
    const ack = async (kept) => {
      if (kept && importance) await ackKept(importance);
      else if (!importance) hideBox();
      return !!kept;
    };
    if (!res || !res.pending) return ack(true);
    const base = port && String(port) !== location.port && !(location.port === "" && port === 443) ? location.protocol + "//" + location.hostname + ":" + port : "";
    const end = Date.now() + (res.secs || 60) * 1000 - 3000;
    while (!base && Date.now() < end) {
      try {
        const r = await fetch(base + "/api/confirm", { method: "POST", headers: { "X-FG": "1" }, credentials: base ? "include" : "same-origin", cache: "no-store", mode: base ? "cors" : "same-origin" });
        if (r.ok) { const d = await r.json(); if (d.kept) return ack(true); break; }
      } catch (e) {   }
      await new Promise((r) => setTimeout(r, 1500));
    }
    if (base) {
      showBox(h("h3", "Open the new address"), h("p", "Settings now answer on port " + port + ". Open it within the countdown and sign in to keep the change, or it goes back to the old port."),
        h("div.acts", h("a.btn", { href: base + "/settings?confirm=1" }, "Open " + base)));
      return false;
    }
    showBox(h("h3", "The change was undone"), h("p", "This browser couldn't reach the gateway with the new rules, so the old ones are back."), h("div.acts", h("button", { onclick: () => { hideBox(); runCurrentPage(); } }, "OK")));
    return false;
  }

  async function change(path, body, after) {
    if (changeBusy || apiBusy) return;
    changeBusy = true;
    const tap = lastTap;
    markBusy(tap);
    const importance = changeImportance(body);
    try {
      const res = await api(path, body);
      if (res.redirect) { window.__fgNavigate(res.redirect, true); return res; }
      await confirmChange(res, res.port, importance);
      if (after) after(res); else refresh();
      api("/api/status").then(statusBox).catch(() => {});
      return res;
    } catch (e) {
      if (e.message !== "redirect" && e.message !== "Still applying…") showBox(h("h3", "That didn't go in"), h("p", e.message), h("div.acts", h("button", { onclick: hideBox }, "OK")));
      if (e.message === "Still applying…") return;
      throw e;
    } finally {
      changeBusy = false;
      if (tap && tap.isConnected) clearBusy(tap);
    }
  }

  const ICONS = {
    dashboard: "M3 3h8v8H3zM13 3h8v5h-8zM13 10h8v11h-8zM3 13h8v8H3z",
    devices: "M4 5h16v10H4zM2 19h20M9 15v4M15 15v4",
    firewall: "M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z",
    log: "M5 3h14v18H5zM8 8h8M8 12h8M8 16h5",
    router: "M5 13h14a2 2 0 012 2v3a2 2 0 01-2 2H5a2 2 0 01-2-2v-3a2 2 0 012-2zM7 16.5h1M11 16.5h1M8 13L6 7M16 13l2-6M9.5 6.5a4 4 0 015 0",
    dns: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18",
    ports: "M4 4h16v16H4zM8 8v4M12 8v4M16 8v4M7 16h10",
    settings: "M12 8a4 4 0 100 8 4 4 0 000-8zM3 12h3M18 12h3M12 3v3M12 18v3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1",
  };
  const SUBS = {
    devices: [["/devices", "All Devices"], ["/devices/troubleshoot", "Troubleshooter"]],
    firewall: [["/firewall", "Status"], ["/firewall/mode", "Protection Mode"], ["/firewall/presets", "Protection Levels"], ["/firewall/hardening", "Hardening"], ["/firewall/telemetry", "Telemetry"], ["/firewall/other", "Other Traffic"], ["/firewall/coach", "Best Practices"], ["/firewall/geo", "Geo-Blocking"], ["/firewall/white", "Whitelist"], ["/firewall/black", "Blacklist"], ["/firewall/audit", "Audit"], ["/firewall/rules", "Rules as loaded"]],
    ports: [["/ports", "Global"], ["/ports/devices", "Per Device"]],
    router: [["/router", "Overview"], ["/router/wan", "WAN"], ["/router/dualwan", "Dual-WAN"], ["/router/dhcp", "DHCP"], ["/router/vlans", "VLANs"], ["/router/forwards", "Port Forwards"], ["/router/vpn", "VPN"], ["/router/qos", "QoS"]],
    dns: [["/dns", "Overview"], ["/dns/log", "Query Log"], ["/dns/lists", "Blocklists"], ["/dns/upstreams", "Upstreams"], ["/dns/records", "Local Records"], ["/dns/settings", "DNS Settings"]],
    settings: [["/settings", "Network & Access"], ["/settings/certs", "Certificates"], ["/settings/general", "Time and Location"], ["/settings/log", "Capture Log"], ["/settings/storage", "Storage and Backups"], ["/settings/users", "Users"], ["/settings/notify", "Notifications"], ["/settings/view", "View"], ["/settings/modules", "Modules"], ["/settings/setup", "Setup"], ["/settings/updates", "Updates"], ["/settings/help", "Help"], ["/settings/about", "About"]],
  };
  let PATH = (window.__demoPath ? window.__demoPath() : location.pathname.replace(/\/+$/, "")) || "/";
  const icon = (k) => { const s = document.createElementNS("http://www.w3.org/2000/svg", "svg"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", "ico"); s.innerHTML = '<path d="' + ICONS[k] + '" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>'; return s; };
  const PAGE_PERM = { dashboard: "status", devices: "devices", firewall: "firewall_view", router: "firewall_view", dns: "firewall_view", ports: "firewall_view", log: "log" };
  let DNS_MOD = false;
  let ROUTER_MOD = false;
  const SUB_PERM = {
    "/devices/troubleshoot": "alerts", "/firewall/audit": "alerts",
    "/settings": "speed_view", "/settings/updates": "updates_view", "/updates": "updates_view", "/settings/help": "any", "/settings/about": "any",
    "/firewall/coach": "admin", "/settings/modules": "admin",
  };
  const subOk = (u) => ME.admin || (SUB_PERM[u] ? SUB_PERM[u] === "any" || can(SUB_PERM[u]) : !u.startsWith("/settings"));
  const pageOk = (k) => (k === "dns" && !DNS_MOD) || (k === "router" && !ROUTER_MOD) ? false
    : k === "updates" ? (ME.admin || can("updates_view"))
    : ME.admin || (k === "settings" ? SUBS.settings.some(([u]) => subOk(u)) : can(PAGE_PERM[k]));
  const firstPage = () => {
    const main = [["dashboard", "/"], ["devices", "/devices"], ["firewall", "/firewall"], ["ports", "/ports"], ["log", "/log"]].find(([k]) => pageOk(k));
    return main ? main[1] : (SUBS.settings.find(([u]) => subOk(u)) || ["/settings/help"])[0];
  };
  const getNavPath = () => PATH === "/settings/api" ? "/settings/users" : PATH === "/settings/account" ? "/settings/users" : PATH === "/updates" ? "/settings/updates" : PATH;
  let navPath = getNavPath();

  const LAYOUT_KEY = "foilgw_ui_layout";
  function getLayout() {
    try { return localStorage.getItem(LAYOUT_KEY) === "v2" ? "v2" : "v3"; } catch (e) { return "v3"; }
  }
  function applyLayoutClass() {
    const m = getLayout();
    document.body.classList.toggle("layout-v3", m === "v3");
    document.body.classList.toggle("layout-v2", m === "v2");
  }
  applyLayoutClass();
  function setLayout(mode) {
    const m = mode === "v2" ? "v2" : "v3";
    try { localStorage.setItem(LAYOUT_KEY, m); } catch (e) {}
    applyLayoutClass();
    announce("Switched to " + (m === "v3" ? "New v3" : "Classic v2") + " layout.");
    if (typeof window.__fgNavigate === "function") window.__fgNavigate(window.__demoFull ? window.__demoFull() : (location.pathname + location.search + location.hash), false);
  }

  let liveAnnounceEl = null;
  function announce(msg) {
    if (!liveAnnounceEl) {
      liveAnnounceEl = h("div.sr-only", { "aria-live": "polite", "aria-atomic": "true" });
      document.body.append(liveAnnounceEl);
    }
    liveAnnounceEl.textContent = "";
    setTimeout(() => { liveAnnounceEl.textContent = msg; }, 30);
  }

  const V3_FW_GROUPS = [
    { id: "overview", label: "Overview", href: "/firewall", paths: [["/firewall", "Status"]] },
    { id: "protection", label: "Protection", href: "/firewall/mode", paths: [["/firewall/mode", "Mode"], ["/firewall/presets", "Levels"], ["/firewall/hardening", "Hardening"], ["/firewall/other", "Other Traffic"], ["/firewall/coach", "Best Practices"]] },
    { id: "telemetry", label: "Telemetry", href: "/firewall/telemetry", paths: [["/firewall/telemetry", "Telemetry"]] },
    { id: "lists", label: "Lists", href: "/firewall/white", paths: [["/firewall/white", "Whitelist"], ["/firewall/black", "Blacklist"]] },
    { id: "countries", label: "Countries", href: "/firewall/geo", paths: [["/firewall/geo", "Geo-Blocking"]] },
    { id: "advanced", label: "Advanced", href: "/firewall/audit", paths: [["/firewall/audit", "Audit"], ["/firewall/rules", "Rules as Loaded"]] },
  ];
  const V3_SET_GROUPS = [
    { id: "network", label: "Network", href: "/settings", paths: [["/settings", "Network & Access"], ["/settings/certs", "Certificates"], ["/settings/general", "Time & Location"]] },
    { id: "security", label: "Security", href: "/settings/storage", paths: [["/settings/storage", "Storage & Backups"], ["/settings/log", "Capture Log"]] },
    { id: "system", label: "System", href: "/settings/view", paths: [["/settings/view", "View"], ["/settings/modules", "Modules"], ["/settings/setup", "Setup"]] },
    { id: "people", label: "People", href: "/settings/users", paths: [["/settings/users", "Users"], ["/settings/notify", "Notifications"]] },
    { id: "help", label: "Help & About", href: "/settings/help", paths: [["/settings/help", "Help"], ["/settings/about", "About"], ["/settings/api", "API Reference"]] },
  ];

  function v3TopNavItems() {
    const items = [
      ["dashboard", "/", "Dashboard"],
      ["devices", "/devices", "Devices"],
      ["firewall", "/firewall", "Firewall"],
      ["router", "/router", "Router"],
      ["dns", "/dns", "DNS"],
      ["ports", "/ports", "Ports"],
      ["log", "/log", "Capture Log"],
      ["updates", "/updates", "Updates"],
      ["settings", "/settings", "Settings"],
    ];
    return items.filter(([k]) => pageOk(k));
  }
  function v3ActiveKey() {
    if (PATH === "/updates" || PATH === "/settings/updates") return "updates";
    return PAGE;
  }

  let LAST_STATUS = null;
  let LAST_HEALTH = null;
  let LIVE_STATE = "connecting";
  let sseObj = null;
  let sseFailCount = 0;

  function startLiveStream() {
    if (sseObj || typeof EventSource === "undefined" || PAGE === "login" || PAGE === "setup") return;
    try {
      const es = new EventSource("/api/events");
      sseObj = es;
      let gotMsg = false;
      const parse = (ev) => { try { return JSON.parse(ev.data); } catch (e) { return null; } };
      const applySafe = (sa) => {
        if (!sa || !LAST_STATUS) return;
        const left = Number(sa.seconds_left) || 0;
        LAST_STATUS.pending = sa.active && left > 0 ? { what: sa.kind || "Network change", left } : null;
        updateTopBar();
        const note = document.querySelector("main p.notice");
        if (getLayout() === "v2" && note && /waiting to be kept/.test(note.textContent) && (!LAST_STATUS.pending)) refresh();
      };
      es.addEventListener("status", (ev) => {
        gotMsg = true;
        sseFailCount = 0;
        LIVE_STATE = "live";
        const d = parse(ev);
        if (d && d.status) {
          statusBox(d.status);
          if (d.safe_apply) applySafe(d.safe_apply);
          if (d.multiwan) LAST_MULTIWAN = d.multiwan;
        }
        updateTopBar();
      });
      es.addEventListener("safe_apply", (ev) => {
        gotMsg = true;
        applySafe(parse(ev));
      });
      es.addEventListener("log", () => {
        gotMsg = true;
        if (PAGE === "log" || PAGE === "dashboard") refresh();
      });
      es.addEventListener("dns", () => {
        gotMsg = true;
        if (PAGE === "dns" && (PATH === "/dns" || PATH === "/dns/log")) refresh();
      });
      es.addEventListener("devices", () => {
        gotMsg = true;
        if (PAGE === "devices" || PAGE === "dashboard") refresh();
      });
      es.onopen = () => {
        if (LIVE_STATE === "polling") LIVE_STATE = "connecting";
        updateTopBar();
      };
      es.onerror = () => {
        es.close();
        sseObj = null;
        if (gotMsg) sseFailCount = 0; else sseFailCount++;
        LIVE_STATE = sseFailCount >= 2 ? "polling" : "connecting";
        updateTopBar();
        const wait = gotMsg ? 3000 : Math.min(30000, 3000 * Math.max(1, sseFailCount));
        clearTimeout(sseRetry);
        sseRetry = setTimeout(() => { if (!document.hidden && !sseObj) startLiveStream(); }, wait);
      };
    } catch (e) {
      LIVE_STATE = "polling";
      updateTopBar();
    }
  }
  let sseRetry = null;
  let LAST_MULTIWAN = null;
  document.addEventListener("visibilitychange", () => { if (!document.hidden && !sseObj) startLiveStream(); });

  function sideNav() {
    const nav = [["dashboard", "/", "Dashboard"], ["devices", "/devices", "Devices"], ["firewall", "/firewall", "Firewall"], ["router", "/router", "Router"], ["dns", "/dns", "DNS"], ["ports", "/ports", "Ports"], ["log", "/log", "Capture Log"], ["settings", "/settings", "Settings"]];
    const first = (k, href) => k === "settings" && !ME.admin ? ((SUBS.settings.find(([u]) => subOk(u)) || [href])[0]) : href;
    return h("aside" + (SUBS[PAGE] ? ".subs" : ""),
      h("div.brand", h("img", { src: "./s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition"))),
      nav.filter(([k]) => pageOk(k)).map(([k, href, label]) => [h("a.nav" + (k === PAGE ? ".on" : ""), { href: first(k, href), id: "nav-" + k }, icon(k), label),
        k === PAGE && SUBS[k] ? h("div.subnav", SUBS[k].filter(([u]) => subOk(u)).map(([u, t]) => h("a" + (u === navPath ? ".on" : ""), { href: u }, !ME.admin && u === "/settings" ? "Speed Test" : t))) : null]),
      h("div.status", { id: "sysbox" }),
      h("div.ver", h("span", { id: "ver" })));
  }

  function v3SideNav(isDrawer) {
    const act = v3ActiveKey();
    const first = (k, href) => k === "settings" && !ME.admin ? ((SUBS.settings.find(([u]) => subOk(u) && u !== "/settings/updates") || [href])[0]) : href;
    const updAvail = LAST_STATUS && LAST_STATUS.update_available;
    return h("aside.v3-side",
      v3TopNavItems().map(([k, href, label]) => {
        const icoKey = k === "updates" ? "settings" : k;
        return h("a.nav" + (k === act ? ".on" : ""), {
          href: first(k, href),
          id: isDrawer ? undefined : "nav-" + k,
          onclick: isDrawer ? () => closeDrawer() : undefined
        },
          icon(icoKey),
          h("span", label),
          k === "devices" && LAST_STATUS && LAST_STATUS.new_devices ? h("span.v3-badge", String(LAST_STATUS.new_devices)) : null,
          k === "updates" && updAvail ? h("span.v3-badge.ok", "New") : null);
      }),
      h("div.v3-side-foot",
        h("div", { id: isDrawer ? undefined : "sysbox" }),
        h("div.v3-foot-stat", h("span", "Version"), h("b", { id: isDrawer ? undefined : "ver" }, LAST_STATUS ? LAST_STATUS.version : "—"))));
  }

  function v3SubBars() {
    if (v3ActiveKey() === "updates") return [];
    if (PAGE === "firewall") {
      const grp = V3_FW_GROUPS.find((g) => g.paths.some(([u]) => u === PATH)) || V3_FW_GROUPS[0];
      const tabs = h("nav.v3-subbar", { "aria-label": "Firewall sections" },
        V3_FW_GROUPS.map((g) => {
          const okPaths = g.paths.filter(([u]) => subOk(u));
          if (!okPaths.length) return null;
          return h("a.v3-subtab" + (g.id === grp.id ? ".on" : ""), { href: okPaths[0][0] }, g.label);
        }));
      const okPills = grp.paths.filter(([u]) => subOk(u));
      const pills = okPills.length > 1 ? h("div.v3-subpills", okPills.map(([u, t]) => h("a.v3-subpill" + (u === PATH ? ".on" : ""), { href: u }, t))) : null;
      return [tabs, pills];
    }
    if (PAGE === "settings") {
      const curPath = PATH === "/settings/account" ? "/settings/users" : PATH;
      const grp = V3_SET_GROUPS.find((g) => g.paths.some(([u]) => u === curPath)) || V3_SET_GROUPS[0];
      const tabs = h("nav.v3-subbar", { "aria-label": "Settings sections" },
        V3_SET_GROUPS.map((g) => {
          const okPaths = g.paths.filter(([u]) => subOk(u));
          if (!okPaths.length) return null;
          return h("a.v3-subtab" + (g.id === grp.id ? ".on" : ""), { href: okPaths[0][0] }, g.label);
        }));
      const okPills = grp.paths.filter(([u]) => subOk(u));
      const pills = okPills.length > 1 ? h("div.v3-subpills", okPills.map(([u, t]) => h("a.v3-subpill" + (u === curPath ? ".on" : ""), { href: u }, !ME.admin && u === "/settings" ? "Speed Test" : t))) : null;
      return [tabs, pills];
    }
    if (SUBS[PAGE]) {
      const list = SUBS[PAGE].filter(([u]) => subOk(u));
      if (list.length > 1) {
        return [h("nav.v3-subbar", { "aria-label": PAGE + " sections" }, list.map(([u, t]) => h("a.v3-subtab" + (u === navPath ? ".on" : ""), { href: u }, t)))];
      }
    }
    return [];
  }

  function collectNotices(st) {
    const out = [];
    if (!st) return out;
    if (st.hold) out.push({ level: "bad", title: st.hold.held ? "Traffic is held (rules failed)" : "Rules failed to load", text: st.hold.why || "Firewall rules did not load.", href: "/firewall", action: "Open Firewall" });
    if (st.mode === "audit") out.push({ level: "warn", title: "Audit Mode Active", text: "Connections are logged but not blocked.", href: "/firewall/audit", action: "View Audit" });
    else if (st.auditing && st.auditing.length) out.push({ level: "warn", title: "Device Audit Active", text: st.auditing.length + " device(s) in audit mode.", href: "/firewall/audit", action: "View Audit" });
    if (!st.in_path && st.path_note) out.push({ level: "warn", title: "Not in traffic path", text: st.path_note, href: "/settings", action: "Check Network" });
    if (st.admin_nudge && can("admin")) out.push({ level: "warn", title: "Settings open from router side", text: "Switch management access to Local Network Only for better safety.", href: "/settings", action: "Review Access" });
    if (st.ca_notice && can("admin")) out.push({ level: "info", title: "Certificate Authority updated", text: "Install the updated local certificate on your devices.", href: "/settings/certs", action: "Certificates" });
    if (st.update_available) out.push({ level: "ok", title: "Update Available (" + st.update_available + ")", text: "A newer FoilGateway build is ready to install.", href: "/updates", action: "Open Updates" });
    return out;
  }

  let drawerBg = null;
  function closeDrawer() {
    if (drawerBg) { drawerBg.hidden = true; drawerBg.replaceChildren(); }
  }
  function openDrawer(title, bodyNodes, sidePos) {
    if (!drawerBg) {
      drawerBg = h("div.v3-drawer-bg", { hidden: true, onclick: (e) => { if (e.target === drawerBg) closeDrawer(); } });
      document.body.append(drawerBg);
    }
    drawerBg.className = "v3-drawer-bg" + (sidePos === "left" ? " left" : "");
    const closeBtn = h("button.quiet.small", { type: "button", "aria-label": "Close panel", onclick: closeDrawer }, "Close");
    drawerBg.replaceChildren(
      h("div.v3-drawer", { role: "dialog", "aria-modal": "true", "aria-label": title },
        h("div.v3-drawer-head", h("h3", title), closeBtn),
        h("div.v3-drawer-body", bodyNodes)));
    drawerBg.hidden = false;
    closeBtn.focus();
  }

  function openMobileMenu() {
    const items = v3SideNav(true);
    items.style.display = "flex";
    items.style.borderRight = "0";
    items.style.padding = "0";
    openDrawer("Navigation", [items], "left");
  }

  function openNoticesDrawer() {
    const list = collectNotices(LAST_STATUS);
    const body = list.length ? list.map((n) =>
      h("div.panel", { style: "padding:12px" },
        h("div.row", { style: "justify-content:space-between;margin-bottom:4px" },
          h("b", n.title),
          h("span.pill." + (n.level === "bad" ? "bad" : n.level === "warn" ? "warn" : n.level === "ok" ? "ok" : ""), n.level === "bad" ? "Action Needed" : n.level === "warn" ? "Notice" : n.level === "ok" ? "Update" : "Info")),
        h("p.hint", { style: "margin:4px 0 8px" }, n.text),
        n.href ? h("a.btn.small.quiet", { href: n.href, onclick: () => closeDrawer() }, n.action || "Open") : null))
      : [h("p.empty", "No active notices. Everything looks good.")];
    openDrawer("System Notices", body);
  }

  let HELP_CACHE = null;
  async function loadHelpBundle() {
    if (HELP_CACHE) return HELP_CACHE;
    try {
      const r = await fetch("./s/help/bundle.json", { cache: "no-store" });
      if (r.ok) { HELP_CACHE = await r.json(); return HELP_CACHE; }
    } catch (e) {}
    return null;
  }

  async function openHelpDrawer(topic) {
    const box = h("div", h("p.hint", "Loading offline help…"));
    openDrawer("Quick Help", [
      h("div.row", { style: "justify-content:space-between;flex-wrap:wrap;gap:8px" },
        h("a.btn.small.quiet", { href: "/settings/help", onclick: () => closeDrawer() }, "Full Help"),
        h("a.btn.small.quiet", { href: "./s/manual.html", target: "_blank", rel: "noopener" }, "Standalone Manual")),
      box]);
    const b = await loadHelpBundle();
    if (!b || !b.chapters || !b.chapters.length) {
      box.replaceChildren(h("p.hint", "Open Settings → Help & About → Help to read the full offline guide."));
      return;
    }
    let q = topic || "";
    const listEl = h("div.help-drawer-list");
    const draw = () => {
      const needle = q.trim().toLowerCase();
      const hits = b.chapters.filter((ch) => {
        const hay = (ch.title + " " + (ch.search || ch.markdown || ch.body || "")).toLowerCase();
        return !needle || hay.includes(needle);
      });
      listEl.replaceChildren(...(hits.length ? hits.map((ch, idx) => {
        const md = ch.markdown || ch.body || "";
        const art = h("article.help-article.help-drawer-art");
        art.innerHTML = typeof mdToHtml === "function" ? highlightHtml(mdToHtml(md), needle) : "";
        if (!art.innerHTML) art.textContent = md || "No details available.";
        return h("details.panel.help-drawer-sec", { open: hits.length === 1 || (!needle && idx === 0) },
          h("summary.help-drawer-sum", ch.title),
          art);
      }) : [h("p.empty", "No matching help topics.")]));
    };
    const inp = h("input", { type: "search", placeholder: "Search " + b.chapters.length + " help chapters…", value: q, style: "width:100%", oninput: (e) => { q = e.target.value; draw(); } });
    box.replaceChildren(inp, h("div", { style: "height:10px" }), listEl);
    draw();
  }

  let qfOverlay = null;
  function buildQuickFindItems() {
    const items = [
      { title: "Dashboard", cat: "Screen", href: "/" },
      { title: "Devices · All Devices", cat: "Screen", href: "/devices" },
      { title: "Devices · Troubleshooter", cat: "Screen", href: "/devices/troubleshoot" },
      { title: "Firewall · Overview", cat: "Firewall", href: "/firewall" },
      { title: "Firewall · Protection Mode", cat: "Firewall", href: "/firewall/mode" },
      { title: "Firewall · Protection Levels", cat: "Firewall", href: "/firewall/presets" },
      { title: "Firewall · Hardening", cat: "Firewall", href: "/firewall/hardening" },
      { title: "Firewall · Telemetry Blocking", cat: "Firewall", href: "/firewall/telemetry" },
      { title: "Firewall · Other Traffic", cat: "Firewall", href: "/firewall/other" },
      { title: "Firewall · Best Practices", cat: "Firewall", href: "/firewall/coach" },
      { title: "Firewall · Geo-Blocking Countries", cat: "Firewall", href: "/firewall/geo" },
      { title: "Firewall · Whitelist", cat: "Firewall", href: "/firewall/white" },
      { title: "Firewall · Blacklist", cat: "Firewall", href: "/firewall/black" },
      { title: "Firewall · Audit", cat: "Firewall", href: "/firewall/audit" },
      { title: "Firewall · Rules as Loaded", cat: "Firewall", href: "/firewall/rules" },
      { title: "Ports · Global", cat: "Ports", href: "/ports" },
      { title: "Ports · Per Device", cat: "Ports", href: "/ports/devices" },
      { title: "Capture Log", cat: "Screen", href: "/log" },
      { title: "Updates · Release Notes (Last 3 Builds)", cat: "Updates", href: "/updates" },
      { title: "Settings · Network & Access", cat: "Settings", href: "/settings" },
      { title: "Settings · Certificates", cat: "Settings", href: "/settings/certs" },
      { title: "Settings · Time & Location", cat: "Settings", href: "/settings/general" },
      { title: "Settings · Storage & Backups", cat: "Settings", href: "/settings/storage" },
      { title: "Settings · Capture Log Settings", cat: "Settings", href: "/settings/log" },
      { title: "Settings · View & Interface Layout Switcher", cat: "Settings", href: "/settings/view" },
      { title: "Settings · Modules", cat: "Settings", href: "/settings/modules" },
      { title: "Settings · Setup & Encrypted Backup", cat: "Settings", href: "/settings/setup", words: "encrypted backup passphrase restore setup restart rollback" },
      { title: "Settings · Users & API Keys", cat: "Settings", href: "/settings/users" },
      { title: "Settings · Notifications", cat: "Settings", href: "/settings/notify" },
      { title: "Settings · Help", cat: "Help", href: "/settings/help" },
      { title: "Settings · About", cat: "Settings", href: "/settings/about" },
      { title: "Settings · API Reference", cat: "Settings", href: "/settings/api" },
    ];
    if (ROUTER_MOD) {
      items.push(
        { title: "Router · Overview", cat: "Router", href: "/router" },
        { title: "Router · Internet (WAN)", cat: "Router", href: "/router/wan" },
        { title: "Router · Dual-WAN Failover", cat: "Router", href: "/router/dualwan" },
        { title: "Router · Home Network (DHCP)", cat: "Router", href: "/router/dhcp" },
        { title: "Router · VLANs", cat: "Router", href: "/router/vlans" },
        { title: "Router · Port Forwards", cat: "Router", href: "/router/forwards" },
        { title: "Router · VPN", cat: "Router", href: "/router/vpn" },
        { title: "Router · QoS", cat: "Router", href: "/router/qos" }
      );
    }
    if (DNS_MOD) {
      items.push(
        { title: "DNS · Overview", cat: "DNS", href: "/dns" },
        { title: "DNS · Query Log", cat: "DNS", href: "/dns/log" },
        { title: "DNS · Blocklists", cat: "DNS", href: "/dns/lists" },
        { title: "DNS · Upstreams", cat: "DNS", href: "/dns/upstreams" },
        { title: "DNS · Local Records", cat: "DNS", href: "/dns/records" },
        { title: "DNS · DNS Settings", cat: "DNS", href: "/dns/settings" }
      );
    }
    if (HELP_CACHE && HELP_CACHE.chapters) {
      HELP_CACHE.chapters.forEach((ch) => items.push({ title: "Help · " + ch.title, cat: "Help", helpTopic: ch.title }));
    }
    return items;
  }

  function closeQuickFind() {
    if (qfOverlay) qfOverlay.hidden = true;
  }
  function openQuickFind() {
    if (!qfOverlay) {
      qfOverlay = h("div.v3-qf-overlay", { hidden: true, onclick: (e) => { if (e.target === qfOverlay) closeQuickFind(); } });
      document.body.append(qfOverlay);
    }
    let query = "", selIdx = 0, shown = [];
    const listEl = h("div.v3-qf-list");
    const go = (it) => {
      closeQuickFind();
      if (!it) return;
      if (it.helpTopic) { openHelpDrawer(it.helpTopic); return; }
      if (typeof window.__fgNavigate === "function") window.__fgNavigate(it.href, true);
      else window.__fgNavigate(it.href, true);
    };
    const draw = () => {
      const all = buildQuickFindItems();
      const needle = query.trim().toLowerCase();
      shown = needle ? all.filter((x) => (x.title + " " + x.cat + " " + (x.words || "")).toLowerCase().includes(needle)) : all.slice(0, 14);
      if (selIdx >= shown.length) selIdx = 0;
      listEl.replaceChildren(...(shown.length ? shown.slice(0, 16).map((it, idx) =>
        h("button.v3-qf-item" + (idx === selIdx ? ".sel" : ""), { type: "button", onclick: () => go(it) },
          h("span", it.title), h("span.v3-qf-cat", it.cat)))
        : [h("p.empty", "No matching screens or settings.")]));
    };
    const inp = h("input.v3-qf-input", {
      type: "search",
      placeholder: "Jump to any screen, setting, or help topic…",
      oninput: (e) => { query = e.target.value; selIdx = 0; draw(); },
      onkeydown: (e) => {
        if (e.key === "ArrowDown") { e.preventDefault(); selIdx = (selIdx + 1) % Math.max(1, shown.length); draw(); }
        else if (e.key === "ArrowUp") { e.preventDefault(); selIdx = (selIdx - 1 + Math.max(1, shown.length)) % Math.max(1, shown.length); draw(); }
        else if (e.key === "Enter" && shown[selIdx]) { e.preventDefault(); go(shown[selIdx]); }
        else if (e.key === "Escape") { e.preventDefault(); closeQuickFind(); }
      }
    });
    qfOverlay.replaceChildren(
      h("div.v3-qf-box", { role: "dialog", "aria-modal": "true", "aria-label": "Quick Find" },
        h("div.v3-qf-input-row", inp, h("button.quiet.small", { type: "button", onclick: closeQuickFind }, "Esc")),
        listEl));
    qfOverlay.hidden = false;
    loadHelpBundle().then(() => { if (!qfOverlay.hidden) draw(); });
    draw();
    inp.focus();
  }

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (qfOverlay && !qfOverlay.hidden) closeQuickFind();
      else openQuickFind();
    } else if (e.key === "Escape") {
      closeQuickFind();
      closeDrawer();
    }
  });

  function updateTopBar() {
    const liveEl = $("#v3-live");
    if (liveEl) {
      const dotCls = LAST_STATUS && LAST_STATUS.hold ? "bad" : (LAST_STATUS && LAST_STATUS.mode === "audit" ? "warn" : "");
      const txt = LAST_STATUS && LAST_STATUS.hold ? "Action Needed"
        : LAST_STATUS && LAST_STATUS.mode === "audit" ? "Audit Mode"
        : LIVE_STATE === "live" ? "Live · Protected" : "Protected";
      liveEl.replaceChildren(h("span.v3-live-dot" + (dotCls ? "." + dotCls : "")), h("span", txt));
    }
    const nBtn = $("#v3-notices-btn");
    if (nBtn) {
      const list = collectNotices(LAST_STATUS);
      const hasBad = list.some((x) => x.level === "bad");
      const hasWarn = list.some((x) => x.level === "warn");
      nBtn.replaceChildren(h("span.v3-hide-sm", "Notices"), list.length ? h("span.v3-badge" + (hasBad ? ".bad" : hasWarn ? ".warn" : ".ok"), String(list.length)) : h("span.v3-badge", "0"));
    }
    const uBtn = $("#v3-upd-pill");
    if (uBtn) {
      uBtn.hidden = !(LAST_STATUS && LAST_STATUS.update_available);
      if (LAST_STATUS && LAST_STATUS.update_available) uBtn.textContent = "Update " + LAST_STATUS.update_available;
    }
    const safeBar = $("#v3-safe-bar");
    if (safeBar) {
      const p = LAST_STATUS && LAST_STATUS.pending;
      if (p && p.left > 0) {
        safeBar.hidden = false;
        safeBar.replaceChildren(
          h("span", h("b", "Safe-Apply active: "), (p.what || "Network change") + " will automatically revert in ", h("b", p.left + "s"), " unless kept."),
          h("button.small", { perm: "admin", onclick: async () => {
            try {
              const d = await api("/api/confirm", {});
              if (d && !d.kept && d.port) { window.__fgNavigate("/settings?confirm=1", true); return; }
              announce("Settings kept.");
            } catch (e) { showBox(h("h3", "Couldn't keep it"), h("p", e.message), h("div.acts", h("button", { onclick: hideBox }, "OK"))); }
            refresh();
          } }, "Keep These Settings"));
      } else {
        safeBar.hidden = true;
      }
    }
  }

  let side = null, mainEl = null;
  function shell(title) {
    applyLayoutClass();
    navPath = getNavPath();
    document.title = title + " - FoilGateway";
    if (getLayout() === "v2") {
      side = sideNav();
      mainEl = h("main", { id: "main-content", tabindex: "-1" });
      $("#app").replaceChildren(h("a.skip-link", { href: "#main-content" }, "Skip to content"), h("div.shell", side, mainEl));
      updateTopBar();
      startLiveStream();
      return;
    }
    const topbar = h("header.v3-topbar",
      h("div.v3-top-left",
        h("button.v3-menu-btn", { type: "button", "aria-label": "Open navigation menu", onclick: openMobileMenu }, "☰"),
        h("a.v3-brand-link", { href: "/" }, h("img", { src: "./s/icon.svg", alt: "" }), h("span", "FoilGateway"))),
      h("div.v3-top-right",
        h("span.v3-live-pill", { id: "v3-live" }, h("span.v3-live-dot"), h("span", "Protected")),
        h("button.v3-qf-btn", { type: "button", id: "v3-qf-trigger", onclick: openQuickFind }, h("span", "Find"), h("span.v3-kbd", "Ctrl+K")),
        h("button.v3-icon-btn", { type: "button", id: "v3-notices-btn", onclick: openNoticesDrawer }, h("span.v3-hide-sm", "Notices"), h("span.v3-badge", "0")),
        h("button.v3-icon-btn", { type: "button", id: "v3-help-btn", onclick: () => openHelpDrawer("") }, "Help"),
        h("a.v3-icon-btn", { id: "v3-upd-pill", href: "/updates", hidden: true }, "Update Ready")));
    side = v3SideNav(false);
    mainEl = h("main", { id: "main-content", tabindex: "-1" });
    const safeBar = h("div.v3-safe-bar", { id: "v3-safe-bar", hidden: true });
    const stage = h("div.v3-stage", safeBar, ...v3SubBars(), mainEl);
    $("#app").replaceChildren(h("a.skip-link", { href: "#main-content" }, "Skip to content"), h("div.shell", topbar, side, stage));
    updateTopBar();
    startLiveStream();
  }

  function statusBox(st) {
    LAST_STATUS = st;
    const isV3 = getLayout() === "v3";
    if (st && typeof st.admin === "boolean") {
      const was = JSON.stringify(ME);
      ME = { admin: st.admin, perms: st.perms || [] };
      if (was !== JSON.stringify(ME) && side) { const s2 = isV3 ? v3SideNav(false) : sideNav(); side.replaceWith(s2); side = s2; }
    }
    if (st && dnsOn(st) !== DNS_MOD) { DNS_MOD = dnsOn(st); if (side) { const s2 = isV3 ? v3SideNav(false) : sideNav(); side.replaceWith(s2); side = s2; } }
    if (st && routerOn(st) !== ROUTER_MOD) { ROUTER_MOD = routerOn(st); if (side) { const s2 = isV3 ? v3SideNav(false) : sideNav(); side.replaceWith(s2); side = s2; } }
    applyTimePrefs(st);
    window.__fgWhiteExpiry = !!(st && st.white_expiry);
    OFFSET = st.offset || 0;
    const verEl = $("#ver");
    if (verEl) verEl.textContent = isV3 ? ("v" + st.version) : ("Version " + st.version);
    const nd = $("#nav-devices");
    if (nd) {
      nd.querySelector(".count,.v3-badge")?.remove();
      if (st.new_devices) nd.append(h(isV3 ? "span.v3-badge" : "span.count", String(st.new_devices)));
    }
    const sb = $("#sysbox");
    if (sb) {
      if (isV3) {
        sb.replaceChildren(
          h("div.v3-foot-stat", h("span", "Mode"), h("b", MODE[st.mode] || st.mode)),
          h("div.v3-foot-stat", h("span", "Path"), h("b." + (st.in_path ? "ok" : "warn"), st.in_path ? "Active" : "Standby")),
          h("div.v3-foot-stat", h("span", "Device Up"), h("b", dur(st.uptime))),
          st.daemon_uptime != null ? h("div.v3-foot-stat", h("span", "FoilGateway Up"), h("b", dur(st.daemon_uptime))) : null);
      } else {
        const lk = (p, name) => p ? h("span." + (p.link ? "ok" : "bad"), name + " " + p.name + (p.link ? " link" : " no cable")) : h("span.bad", name + " " + "missing");
        sb.replaceChildren(
          h("h2", "System status"),
          h("div.dot." + (st.in_path ? "ok" : "warn"), st.in_path ? "In the traffic path" : "Not in path yet"),
          h("div", "Mode ", h("b", MODE[st.mode] || st.mode)),
          ...(ROUTER_MOD ? routerStatusLines(st) : [h("div", lk(st.wan, "WAN")), h("div", lk(st.lan, "LAN"))]),
          h("div", "Safety ", st.safety ? h("span.ok", "on") : h("span.bad", "off")),
          DNS_MOD ? h("div", "DNS ", ((s) => s === "running" ? h("span.ok", "running") : s === "paused" ? h("span.warn", "paused") : s === "error" ? h("span.bad", "error") : s === "conflict" ? h("span.bad", "conflict") : h("span.mute", s === "starting" ? "starting" : "checking"))(st.modules.dns.state)) : "",
          h("div.why", dualUp(st) + (st.temp != null ? " · " + st.temp.toFixed(0) + "°C" : "")));
      }
    }
    updateTopBar();
  }

  function passwordBox() {
    const field = (id, ph, ac) => h("input", { id, type: "password", placeholder: ph, autocomplete: ac });
    const cur = field("pw-current", "Current password", "current-password"), nw = field("pw-new", "New password (10 or more characters)", "new-password"), again = field("pw-again", "New password again", "new-password");
    const err = h("div.err");
    const go = h("button", { onclick: async () => {
      err.textContent = "";
      if (nw.value !== again.value) { err.textContent = "The two new passwords don't match."; return; }
      try { await api("/api/me/password", { current: cur.value, password: nw.value, again: again.value }); }
      catch (e) { err.textContent = e.message; return; }
      showBox(h("h3", "Password Changed"), h("p", "Use the new password next time you sign in. Anywhere else you were signed in has been signed out."), h("div.acts", h("button", { onclick: hideBox }, "OK")));
    } }, "Change Password");
    showBox(h("h3", "Change Your Password"),
      h("label", { for: "pw-current" }, "Current password"), cur,
      h("label", { for: "pw-new" }, "New password"), nw,
      h("label", { for: "pw-again" }, "New password again"), again, err,
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
    cur.focus();
  }
  function header(title, st, tools) {
    const v2Tools = getLayout() === "v2" ? [
      h("span.v3-live-pill", { id: "v3-live" }, h("span.v3-live-dot"), h("span", LIVE_STATE === "live" ? "Live · Protected" : "Protected")),
      h("button.v3-qf-btn", { type: "button", id: "v2-qf-trigger", onclick: openQuickFind }, h("span", "Find"), h("span.v3-kbd", "Ctrl+K")),
      h("button.v3-icon-btn", { type: "button", id: "v3-notices-btn", onclick: openNoticesDrawer }, h("span", "Notices"), h("span.v3-badge", String(collectNotices(st).length))),
      h("button.v3-icon-btn", { type: "button", id: "v2-help-btn", onclick: () => openHelpDrawer("") }, "Help"),
    ] : null;
    return h("div.head", h("h1", title), h("span.when", when(st.now)), h("span.offline", { id: "offline", hidden: true }, "Can't reach the gateway"),
      h("div.tools", tools, v2Tools), h("div.who", h("span", { title: "Signed in" }, st.user || ""), h("button.quiet", { id: "my-password", title: "Change your password", onclick: () => passwordBox() }, "Password"), h("button.quiet", { id: "signout", onclick: async () => { try { await api("/api/logout", {}); } catch (e) {} window.__fgNavigate("/login", true); } }, "Sign out")));
  }
  const untilText = (t) => t > 4e18 ? "until turned off" : "until " + when(t);
  function auditNote(st) {
    const devs = st.auditing || [];
    if (st.mode !== "audit" && !devs.length) return null;
    const what = st.mode === "audit" ? "Audit is on for the whole network. Nothing is blocked; what would be is written down."
      : "Audit is on for " + (devs.length === 1 ? devs[0].label + " " + untilText(devs[0].until) : devs.length + " devices") + ". What would be blocked for " + (devs.length === 1 ? "it" : "them") + " is written down and let through.";
    return h("p.notice.audit", what, " ", can(["alerts", "firewall_view"]) ? h("a", { href: "/firewall/audit" }, "See what would be blocked") : null,
      st.mode === "audit" && can("admin") ? [" · ", h("a", { href: "/firewall/mode" }, "Change protection mode")] : null);
  }
  function updateNote(st) {
    if (!st || !st.update_available || PATH === "/settings/updates" || PATH === "/updates") return null;
    return h("p.notice", { id: "update-notice" }, h("b", "FoilGateway " + st.update_available + " is available. "),
      h("a", { perm: "updates_view", href: "/updates" }, "Open Updates"));
  }
  function holdNote(st) {
    const hd = st && st.hold;
    if (!hd) return null;
    const msg = h("span.err");
    const retry = h("button.small", { perm: "admin", onclick: async () => {
      retry.disabled = true; msg.textContent = "";
      try { const d = await api("/api/hold", { action: "retry" }); if (d && d.why) msg.textContent = " Still failing: " + d.why; } catch (e) { msg.textContent = " " + e.message; }
      retry.disabled = false; refresh();
    } }, "Try Again");
    const open = h("button.small.danger", { perm: "admin", onclick: () => {
      const go = h("button.danger", { onclick: async () => { try { await api("/api/hold", { action: "open" }); } catch (e) { msg.textContent = " " + e.message; } hideBox(); refresh(); } }, "Let Traffic Through");
      showBox(h("h3", "Let traffic through without the rules?"),
        h("ul.warn",
          h("li", "Devices get the internet back, but nothing is filtered: no blocks, no lists, no protection."),
          h("li", "It lasts until the rules load again (the gateway keeps trying every 30 seconds) or the gateway restarts.")),
        h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
    } }, "Let Traffic Through Anyway");
    const head = hd.open_anyway ? "Traffic is passing without protection. " : (hd.held ? "Traffic through the gateway is blocked. " : "The rules didn't load. ");
    const why = hd.open_anyway ? "An admin let it through while the rules can't load. " : (hd.held ? "The protection rules didn't load, so nothing is let through until they do. This page and SSH still work. " : "");
    return h("p.notice.bad", { id: "hold-notice" }, h("b", head), why, h("span", "What failed: " + hd.why + "."), " ",
      h("span.hint", "The gateway tries again every 30 seconds. If it started after an update, Roll Back To Previous Version on Updates puts the earlier version back."),
      h("div.row", { style: "margin-top:8px" }, retry, hd.open_anyway ? null : open, h("a.btn.small.quiet", { href: "/updates" }, "Open Updates"), h("a.btn.small.quiet", { href: "/settings/help" }, "Help")), msg);
  }
  function pendingNote(st) {
    if (getLayout() === "v3") return holdNote(st);
    const a = [holdNote(st), auditNote(st), updateNote(st)];
    if (!st.pending) return a;
    return [...a, h("p.notice", "A change is waiting to be kept (" + st.pending.what + "). It goes back in " + st.pending.left + " s unless this browser confirms it.", " ",
      h("button.small", { perm: "admin", onclick: async () => {
        try { const d = await api("/api/confirm", {}); if (d && !d.kept && d.port) { window.__fgNavigate("/settings?confirm=1", true); return; } }
        catch (e) { showBox(h("h3", "Couldn't keep it"), h("p", e.message + " If it isn't kept, the change goes back when the countdown ends."), h("div.acts", h("button", { onclick: hideBox }, "OK"))); }
        refresh();
      } }, "Keep it"))];
  }
  function pathNote(st) {
    if (getLayout() === "v3") return null;
    return st.in_path ? null : h("p.notice", h("b", "Not in the traffic path yet. "), st.path_note.replace(/^Not in the traffic path yet: /, "").replace(/^./, (c) => c.toUpperCase()));
  }
  function adminNudge(st) {
    if (getLayout() === "v3") return null;
    if (!st || !can("admin")) return null;
    const ca = st.ca_notice ? h("p.notice", { "data-k": "ca-notice" },
      h("b", "The gateway's certificate authority was replaced with a safer one. "),
      "The new one can only vouch for this gateway's own local names and addresses, never for other websites. If you installed the old one on your computers, install the new one from Settings · Certificates (and remove the old one).",
      h("div.row", { style: "margin-top:8px" },
        h("a.btn.small", { href: "/settings/certs" }, "Open Certificates"),
        h("button.small.quiet", { onclick: async () => { try { await api("/api/certs", { action: "seen" }); refresh(); } catch (e) {} } }, "Got It"))) : null;
    if (!st.admin_nudge) return ca;
    return [ca, h("p.notice", { "data-k": "admin-nudge" },
      h("b", "Settings still open from the router side. "),
      "Strangers on the internet side could open FoilGateway pages. Switch to Local Network Only, or keep both if you still need outside access.",
      h("div.row", { style: "margin-top:8px" },
        h("button.small", { onclick: () => change("/api/firewall", { admin_from: "lan" }) }, "Switch To Local Network Only"),
        h("button.small.quiet", { onclick: () => change("/api/firewall", { admin_keep_both: true }) }, "Keep Both")))];
  }

  let swapping = false;
  function swap(el, kids) {
    if (swapping) { queueMicrotask(() => swap(el, kids)); return; }
    swapping = true;
    try {
      const keep = {};
      el.querySelectorAll("[data-k]").forEach((e) => { keep[e.dataset.k] = e.scrollTop; });
      const a = document.activeElement, focusId = a && a.id && el.contains(a) ? a.id : null;
      const sel = focusId && a.selectionStart != null ? [a.selectionStart, a.selectionEnd] : null;
      morphKids(el, kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
      el.querySelectorAll("[data-k]").forEach((e) => { if (keep[e.dataset.k]) e.scrollTop = keep[e.dataset.k]; });
      if (focusId) { const b = document.getElementById(focusId); if (b) { b.focus(); if (sel && b.setSelectionRange) try { b.setSelectionRange(sel[0], sel[1]); } catch (e) {} } }
    } finally { swapping = false; }
  }
  const render = (...kids) => swap(mainEl, kids);
  function scroller(key, more, ...kids) {
    const el = h("div.scroll", { "data-k": key }, kids);
    if (more) el.addEventListener("scroll", () => { if (el.scrollTop + el.clientHeight > el.scrollHeight - 80) more(); });
    return el;
  }
  const shownOf = (n, total, what) => h("div.foot", total > n ? "Showing " + n + " of " + total + " " + what + ". Scroll down for more." : total + " " + what + ".");
  function searchBox(id, value, set, hint) {
    let t = null;
    return h("input", { id, type: "search", placeholder: hint || "Search", value, oninput: (e) => { clearTimeout(t); t = setTimeout(() => set(e.target.value), 250); } });
  }

  let refresh = () => {};
  let geoSoon = 0, bridgeIps = [];
  let timer = null;
  function every(ms, fn) {
    let loadedOnce = false;
    if (mainEl && !mainEl.childNodes.length) {
      mainEl.replaceChildren(
        h("div.panel", { style: "padding:18px;display:flex;flex-direction:column;gap:10px" },
          h("div.v3-skel", { style: "width:38%;height:24px" }),
          h("div.v3-skel", { style: "width:100%;height:16px" }),
          h("div.v3-skel", { style: "width:82%;height:16px" })));
    }
    refresh = async () => {
      try {
        await fn();
        loadedOnce = true;
        if ($("#offline")) $("#offline").hidden = true;
      } catch (e) {
        if ($("#offline")) $("#offline").hidden = false;
        if (!loadedOnce && mainEl) {
          render(h("div.v3-err-box",
            h("span", "Could not load this view: " + (e && e.message ? e.message : "connection error") + "."),
            h("button.small", { type: "button", onclick: () => refresh() }, "Retry")));
        }
      }
    };
    refresh();
    clearInterval(timer);
    if (ms) timer = setInterval(() => { if (!document.hidden && overlay.hidden && !document.querySelector(".cal") && !document.activeElement?.matches("input:not([type=search]),textarea,select")) refresh(); }, ms);
  }
  const panel = (title, extra, ...kids) => h("section.panel", h("div.panel-head", h("h2", title), extra), kids);
  const grow = (el) => { el.classList.add("grow"); return el; };
  const table = (heads, rows, empty) => {
    if (!rows.length) return h("p.empty", empty);
    const labels = heads.map((x) => x.replace(/#$/, ""));
    rows.forEach((tr) => {
      if (tr && tr.children) {
        for (let i = 0; i < tr.children.length; i++) {
          const td = tr.children[i];
          if (td && td.tagName === "TD" && !td.getAttribute("data-label") && labels[i]) {
            td.setAttribute("data-label", labels[i]);
          }
        }
      }
    });
    return h("table", h("thead", h("tr", heads.map((x) => h("th" + (x.endsWith("#") ? ".num" : ""), x.replace(/#$/, ""))))), h("tbody", rows));
  };
  const ymd = (d) => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
  function closeCal() { document.querySelectorAll(".cal").forEach((c) => c.remove()); }
  document.addEventListener("mousedown", (e) => { if (!e.target.closest(".datewrap")) closeCal(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeCal(); });
  function datePicker(id, value, onpick) {
    const field = h("input.datefield", { id, readonly: true, value, placeholder: "Any day", "aria-haspopup": "dialog" });
    const wrap = h("span.datewrap", { "data-ref": "" }, field);
    let shown = value ? new Date(value + "T00:00") : new Date();
    const pick = (v) => { field.value = v; closeCal(); onpick(v); };
    const draw = () => {
      closeCal();
      const y = shown.getFullYear(), m = shown.getMonth(), first = (new Date(y, m, 1).getDay() + 6) % 7, days = new Date(y, m + 1, 0).getDate(), today = ymd(new Date());
      const cells = [];
      for (let i = 0; i < first; i++) cells.push(h("span"));
      for (let d = 1; d <= days; d++) {
        const v = y + "-" + pad(m + 1) + "-" + pad(d);
        cells.push(h("button" + (v === field.value ? ".isOn" : "") + (v === today ? ".today" : ""), { type: "button", onclick: () => pick(v) }, String(d)));
      }
      const step = (n) => { shown = new Date(y, m + n, 1); draw(); };
      wrap.append(h("div.cal", { role: "dialog" },
        h("div.cal-head", h("button.small.quiet", { type: "button", onclick: () => step(-1), "aria-label": "Previous month" }, "‹"), shown.toLocaleDateString(undefined, { month: "long", year: "numeric" }), h("button.small.quiet", { type: "button", onclick: () => step(1), "aria-label": "Next month" }, "›")),
        h("div.cal-grid", ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"].map((d) => h("span", d)), cells),
        h("div.row", { style: "margin-top:8px;justify-content:space-between" }, h("button.small.quiet", { type: "button", onclick: () => pick(today) }, "Today"), h("button.small.quiet", { type: "button", onclick: () => pick("") }, "Clear"))));
    };
    field.addEventListener("click", () => (wrap.querySelector(".cal") ? closeCal() : draw()));
    return wrap;
  }
  function ask(title, text, okLabel, onok, danger) {
    showBox(h("h3", title), h("p", text), h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button" + (danger ? ".danger" : ""), { onclick: () => { hideBox(); onok(); } }, okLabel)));
  }
  function sameSitePath(p) {
    if (typeof p !== "string") return "";
    p = p.trim();
    if (!p.startsWith("/") || p.startsWith("//") || p.startsWith("/\\")) return "";
    if (p.includes("\\") || p.includes("://") || /[\s\x00-\x1f\x7f]/.test(p)) return "";
    return p;
  }

  function listLine(i, would) {
    if (!i || !i.list) return null;
    const l = i.list;
    return h("div.mute.why", (would ? "Would be blocked by " : "Blocked by ") + l.list + (l.covers ? ", which covers " + l.covers : "") + ". ",
      h("span", "What usually breaks: " + l.breaks + "."), l.link ? [" ", h("a", { href: l.link, target: "_blank", rel: "noopener" }, "About this list")] : null);
  }
  const blockWhat = (b, would) => b.info ? [h("div", b.info.desc), listLine(b.info, would)] : b.text;
  function blockedRows(list) {
    return list.map((b) => h("tr", { "data-key": String(b.id) }, h("td.when", h("span.mute", when(b.last))), h("td", blockWhat(b)), h("td.num", h("span.count", "×" + b.count))));
  }
  const connKey = (c) => c.key || [c.device, c.dir, c.remote, c.proto, c.port].join(" ");
  const connHref = (c) => c.mac ? "/devices?" + new URLSearchParams({ conn: c.key || "", remote: c.remote }) + "#" + c.mac : "/log?" + new URLSearchParams({ q: c.remote });
  function connRows(list, pick) {
    return list.map((c) => h("tr" + (pick ? (pick(c) ? ".sel" : "") : ".click"), { "data-key": c._key || connKey(c), onclick: pick ? null : () => { window.__fgNavigate(connHref(c), true); } }, h("td", { title: c.desc || "" }, c.device), h("td", { title: c.desc || "" }, h("span." + c.dir, c.dir === "out" ? "→" : "←"), " ", c.domain || c.remote, h("div.mute", c.domain ? c.remote + (c.owner ? " · " + c.owner : "") : c.owner || "")), h("td", c.proto + (c.port ? "/" + c.port : ""), c.port ? h("div.mute", c.what) : null), h("td", c.place ? c.place.country : h("span.mute", "-")), h("td.num", bytes(c.bytes))));
  }
  function geoProgress(g) {
    const pct = g.total ? Math.round(g.done * 100 / g.total) : 0;
    const what = g.phase === 2 ? "Building the location database" : g.done ? "Downloading the location database" : "Connecting to " + g.source;
    return h("div", { style: "width:70%" }, h("b", what), h("div.track", h("span", { style: "width:" + (g.phase === 2 ? 100 : pct) + "%" })),
      h("div.mute", g.phase === 2 ? "Downloaded " + bytes(g.done) + ", sorting it for lookups. This takes a few minutes on the gateway." : g.total ? bytes(g.done) + " of " + bytes(g.total) + " (" + pct + "%)" : g.done ? bytes(g.done) : "Waiting for the server…"));
  }
  function geoFailed(g) {
    const next = g.next_try && g.next_try * 1000 > Date.now() ? " Trying again at " + when(g.next_try) + "." : "";
    return h("div", h("b.bad", "The location download failed."), h("div", g.error), h("div.mute", next));
  }
  function geoRetry() {
    return h("button", { perm: "admin", onclick: () => change("/api/settings", { action: "geo", on: true }) }, "Try now");
  }
  function geoCard(g, conns, home) {
    if (!g.on || !g.loaded) {
      if (g.on && (g.phase === 1 || g.phase === 2)) return h("div.map-off", geoProgress(g));
      map.set({ flows: [] }, home);
      return h("div.mapwrap",
        h("div.map-stage", map.cv),
        h("div.v3-map-note",
          h("span", g.on ? (g.error ? geoFailed(g) : "Location database is on but not downloaded yet.") : "Enable the free DB-IP location database (" + g.size_note + ") to plot live connection flows."),
          g.on && g.error ? geoRetry() : h("a.btn.small", { perm: "admin", href: "/settings/general#geo" }, "Location settings")));
    }
    map.set(conns, home);
    return h("div", h("div.map-stage", map.cv), h("div.legend", h("span", h("i.sw.out"), "Outbound from your network"), h("span", h("i.sw.in"), "Inbound to your network"), home ? h("span", h("i.sw.home"), "This gateway") : null, h("span.hint", "Hover a dot to see devices and destination · " + (conns && conns.blocked ? "stopped attempts in the last 1-2 minutes (log rate-limited)" : "fresh forwarded activity"))),
      h("div.attr", "IP locations by ", h("a", { href: "https://db-ip.com", target: "_blank", rel: "noopener" }, "DB-IP"), " (" + (g.month || "") + ")"));
  }
  const map = (() => {
    const RGB = { in: "62, 198, 255", out: "255, 138, 61" };
    const cv = h("canvas", { id: "map" });
    let flows = [], home = null, raf = 0, last = 0, clock = 0, land = null, size = "", anim = true;
    function set(conns, at) {
      home = at && at.lat != null ? at : null;
      const old = new Map(flows.map((f) => [f.key, f]));
      const list = Array.isArray(conns) ? conns : ((conns && conns.flows) || []);
      flows = list.map((f) => {
        const lat = f.lat != null ? f.lat : (f.place && f.place.lat);
        const lon = f.lon != null ? f.lon : (f.place && f.place.lon);
        const key = Number(lat).toFixed(1) + "," + Number(lon).toFixed(1) + "," + f.dir;
        return { ...f, lat, lon, key, t: old.get(key)?.t ?? Math.random() };
      }).filter((f) => f.lat != null && f.lon != null);
      if (!raf) raf = requestAnimationFrame(frame);
    }
    const redMot = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    function frame(ms) {
      raf = 0;
      if (!cv.isConnected) return;
      const active = anim && !document.hidden && !redMot();
      const dt = active && last ? Math.min(0.1, (ms - last) / 1000) : 0;
      last = ms; if (active) clock += dt;
      draw(active ? dt : 0);
      if (active && (flows.length || home)) raf = requestAnimationFrame(frame);
    }
    function draw(dt) {
      const w = cv.clientWidth, ht = cv.clientHeight, sc = window.devicePixelRatio || 1;
      if (!w || !ht) return;
      if (size !== w + "x" + ht + "x" + sc) { size = w + "x" + ht + "x" + sc; cv.width = w * sc; cv.height = ht * sc; land = null; }
      const o = cv.getContext("2d");
      o.setTransform(sc, 0, 0, sc, 0, 0);
      const worldW = Math.min(w, ht * 2), worldH = worldW / 2;
      const ox = (w - worldW) / 2, oy = (ht - worldH) / 2;
      const P = (lon, lat) => [ox + (lon + 180) / 360 * worldW, oy + (90 - lat) / 180 * worldH];
      o.fillStyle = "#07111e"; o.fillRect(0, 0, w, ht);
      o.strokeStyle = "rgba(56, 189, 248, 0.06)"; o.lineWidth = 0.6;
      for (let g = 1; g < 6; g++) {
        const gy = oy + (worldH * g) / 6;
        o.beginPath(); o.moveTo(ox, gy); o.lineTo(ox + worldW, gy); o.stroke();
      }
      for (let g = 1; g < 12; g++) {
        const gx = ox + (worldW * g) / 12;
        o.beginPath(); o.moveTo(gx, oy); o.lineTo(gx, oy + worldH); o.stroke();
      }
      if (typeof LAND !== "undefined") {
        if (!land) {
          land = new Path2D();
          for (const ring of LAND) {
            ring.forEach((pt, i) => { const [x, y] = P(pt[0], pt[1]); if (i === 0 || Math.abs(pt[0] - ring[i - 1][0]) > 180) land.moveTo(x, y); else land.lineTo(x, y); });
            land.closePath();
          }
        }
        o.fillStyle = "#163552"; o.fill(land);
        o.strokeStyle = "rgba(56, 189, 248, 0.55)"; o.lineWidth = 0.7; o.stroke(land);
      }
      const maxB = Math.max(1, ...flows.map((f) => f.bytes));
      const hx = home ? P(home.lon, home.lat) : null;
      for (const f of flows) {
        const [x, y] = P(f.lon, f.lat), rgb = RGB[f.dir] || RGB.out;
        f.x = x; f.y = y;
        f.t = (f.t + dt * 0.4 * (0.5 + 0.9 * Math.sqrt(Math.min(1, f.bytes / maxB)))) % 1;
        if (hx) {
          const span = Math.hypot(x - hx[0], y - hx[1]);
          const cx = (x + hx[0]) / 2, cy = (y + hx[1]) / 2 - span * 0.35;
          o.strokeStyle = "rgba(" + rgb + ", 0.35)"; o.lineWidth = 0.8;
          o.beginPath(); o.moveTo(hx[0], hx[1]); o.quadraticCurveTo(cx, cy, x, y); o.stroke();
          const t = f.dir === "in" ? 1 - f.t : f.t, u = 1 - t;
          const px = u * u * hx[0] + 2 * u * t * cx + t * t * x, py = u * u * hx[1] + 2 * u * t * cy + t * t * y;
          o.fillStyle = "rgba(" + rgb + ", 0.95)";
          o.beginPath(); o.arc(px, py, 1.8, 0, 7); o.fill();
        } else {
          o.strokeStyle = "rgba(" + rgb + ", " + (0.6 * (1 - f.t)).toFixed(2) + ")"; o.lineWidth = 1;
          o.beginPath(); o.arc(x, y, 2.4 + f.t * 9, 0, 7); o.stroke();
        }
        o.shadowColor = "rgb(" + rgb + ")"; o.shadowBlur = 7;
        o.fillStyle = "rgb(" + rgb + ")";
        o.beginPath(); o.arc(x, y, 2.4, 0, 7); o.fill();
        o.shadowBlur = 0;
      }
      if (hx) {
        const pulse = (clock % 2) / 2;
        o.strokeStyle = "rgba(255, 255, 255, " + (0.7 * (1 - pulse)).toFixed(2) + ")"; o.lineWidth = 1.2;
        o.beginPath(); o.arc(hx[0], hx[1], 3 + pulse * 12, 0, 7); o.stroke();
        o.fillStyle = "#fff"; o.beginPath(); o.arc(hx[0], hx[1], 3, 0, 7); o.fill();
      }
    }
    const tip = h("div.maptip", { hidden: true });
    document.body.append(tip);
    cv.addEventListener("mousemove", (e) => {
      const r = cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
      let best = null, bd = 100;
      for (const f of flows) {
        if (f.x == null) continue;
        const d = (f.x - mx) ** 2 + (f.y - my) ** 2;
        if (d < bd) { bd = d; best = f; }
      }
      if (!best) { tip.hidden = true; return; }
      const who = (best.devices && best.devices.length) ? best.devices.join(", ") : "Unknown device";
      const dest = (best.names && best.names.length) ? best.names.join(", ") : (best.dest || "unknown place");
      const dir = best.dir === "in" ? "Inbound to your network" : "Outbound from your network";
      tip.replaceChildren(
        h("div.tip-row", h("i.sw." + (best.dir === "in" ? "in" : "out"), { "aria-hidden": "true" }), h("span.tip-k", "Devices"), h("span.tip-v", who)),
        h("div.tip-row", h("span.tip-gap"), h("span.tip-k", "Destination"), h("span.tip-v", dest)),
        h("div.tip-row.tip-meta", h("span.tip-gap"), h("span.tip-v", (best.blocked ? "Stopped attempt · " : "") + dir + " · " + best.n + (best.blocked ? (best.n === 1 ? " logged attempt" : " logged attempts") : (best.n === 1 ? " active path" : " active paths")) + (best.blocked ? "" : " · " + (best.rate != null ? bytes(best.rate) + "/s" : bytes(best.bytes) + " in the last few seconds")))));
      tip.hidden = false;
      const tw = tip.offsetWidth, th = tip.offsetHeight;
      const dx = r.left + best.x, dy = r.top + best.y;
      let left = dx + 14;
      if (left + tw > innerWidth - 4) left = dx - tw - 14;
      left = Math.max(4, Math.min(innerWidth - tw - 4, left));
      let top = dy - th / 2;
      top = Math.max(4, Math.min(innerHeight - th - 4, top));
      tip.style.left = left + "px";
      tip.style.top = top + "px";
    });
    cv.addEventListener("mouseleave", () => { tip.hidden = true; });
    return { cv, set, setAnim: (on) => { anim = !!on; }, running: () => raf !== 0, count: () => flows.length };
  })();
  window.__map = map;
  let mapFull = false, mapAnim = true, mapView = "traffic";
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && mapFull) { mapFull = false; refresh(); } });
  function countryBox(list) {
    const body = list.length
      ? h("div.scroll.clist", h("table.countries-now", h("thead", h("tr", h("th", "Country"), h("th.num", "Connections"))), h("tbody", list.map((c) => h("tr", h("td.name", c.name), h("td.num", String(c.n)))))))
      : h("p.empty", "No live connections reach another country right now.");
    showBox(h("h3", "Countries now"), h("div.countries-now-box", body), h("div.acts", h("button", { onclick: hideBox }, "Close")));
  }
  function alertKind(a) {
    if (a.kind === "device") return / tried (tcp|udp) /.test(a.text) ? "port" : "device";
    return "block";
  }
  const ALERT = { device: "new device", port: "new port", block: "suspicious" };
  const alertKey = (a) => [alertKind(a), a.device || "", a.text].join(" ");
  const linkOk = (href) => {
    const path = (href || "").split(/[?#]/)[0];
    const page = path === "/" ? "dashboard" : path.split("/")[1];
    return pageOk(page) && (!SUB_PERM[path] || subOk(path));
  };
  async function clearAlerts(ids) {
    await change("/api/alerts/clear", { ids });
  }
  function clearAllAsk(list) {
    const go = h("button", { onclick: async () => { hideBox(); await clearAlerts(list.map((a) => a.id)); } }, "Clear");
    showBox(h("h3", "Clear " + list.length + (list.length === 1 ? " Alert?" : " Alerts?")),
      h("p", (list.length === 1 ? "It leaves" : "They leave") + " the dashboard. The Capture Log still has every line, marked handled."),
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
  }
  function alertRows(list) {
    if (!list.length) return h("p.empty.padded", "All good, nothing to do.");
    return list.map((a) => {
      const k = alertKind(a);
      const who = a.label || a.device || "";
      const tip = a.guess ? (" · " + a.guess) : "";
      const href = a.link || (a.id ? "/?alert=" + a.id : "/log?kind=alert");
      const open = linkOk(href);
      const pop = a.id && /^\/(\?alert=|log\?focus=)\d+$/.test(href);
      const line = h(open ? "a.alert" : "div.alert", open ? (pop ? { href: "/?alert=" + a.id, onclick: (e) => { e.preventDefault(); openAlert(a.id); } } : { href }) : null,
        h("span.sev." + (k === "block" ? "bad" : "warn"), ALERT[k]),
        (who ? who + ": " : "") + a.text + tip + " ",
        h("span.t", when(a.last)), a.count > 1 ? h("span.count", { style: "margin-left:6px" }, "×" + a.count) : null);
      return h("div.alert-row", { "data-key": a._key || alertKey(a) }, line,
        h("button.small.quiet", { perm: "handle_alerts", onclick: () => clearAlerts([a.id]) }, "Clear"));
    });
  }
  async function openAlert(id) {
    const done = () => { if (window.__demoReplace) window.__demoReplace("/"); };
    const d = await api("/api/log?" + new URLSearchParams({ focus: id, limit: 1 }));
    const r = (d.rows || []).find((x) => x.id === id);
    if (r) return alertPopup(r, done);
    showBox(h("h3", "Alert Not Found"), h("p", "That alert is no longer in the Capture Log."), h("div.acts", h("button", { onclick: () => { hideBox(); done(); } }, "Close")));
  }
  function dashboard() {
    shell("Dashboard");
    const startAlert = Number(qp0.get("alert")) || 0;
    if (startAlert) openAlert(startAlert).catch(() => {});
    new ResizeObserver(() => layCards($(".cards.stats"))).observe(mainEl);
    let aq = "", ak = "", healthOpen = false, healthData = null, healthAt = 0;
    let healBusy = false, healResult = null, healError = "";
    const healNames = { capture_db: "Capture Log database", queries_db: "DNS query database", temp_files: "Temporary files", dns_readiness: "DNS resolver", firewall_resync: "Firewall rules", watchdog_ping: "Watchdog heartbeat" };
    const healPill = (x) => x === "ok" ? "ok" : x === "healed" ? "ok" : x === "warning" ? "warn" : "bad";
    const healLabel = (x) => x === "ok" ? "OK" : x === "healed" ? "Healed" : x === "warning" ? "Check" : "Problem";
    const runHeal = async () => {
      healBusy = true; healError = ""; refresh();
      try {
        const r = await api("/api/health-report/heal", {});
        healResult = r;
        if (r && r.health) { healthData = r.health; healthAt = Date.now(); LAST_HEALTH = r.health; }
        announce(r && r.healed ? "Self-Heal finished and fixed what it could." : "Self-Heal finished. Nothing needed fixing.");
      } catch (e) {
        healError = e.message === "Still applying…" ? "" : (e.message || String(e));
      }
      healBusy = false;
      refresh();
    };
    const healButton = (cls) => h("button.small" + (cls || ""), { id: "self-heal-btn", perm: "admin", type: "button", disabled: healBusy, onclick: runHeal }, healBusy ? "Running Self-Heal…" : "Run Self-Heal");
    const healReport = () => {
      if (healError) return h("div.v3-heal-result", { id: "self-heal-result", role: "alert" }, h("p.err", "Self-Heal didn't run: " + healError));
      if (!healResult) return null;
      const acts = healResult.actions || [];
      return h("div.v3-heal-result", { id: "self-heal-result", role: "status" },
        h("p.v3-heal-sum", h("b", healResult.healed ? "Self-Heal fixed what it could." : "Self-Heal finished. Nothing needed fixing."), " " + acts.length + " checks ran."),
        h("div.v3-health-checks", acts.map((a) => h("div.v3-hcheck",
          h("span.pill." + healPill(a.status), healLabel(a.status)),
          h("div", h("b", healNames[a.name] || a.name), h("span", a.detail || ""))))));
    };
    const mwPill = (d) => {
      const m = (d && d.multiwan) || (healthData && healthData.multiwan);
      if (!m || !m.enabled) return null;
      const backup = m.active === "backup";
      return h("a.v3-mw-pill" + (backup ? ".warn" : ""), { id: "dash-multiwan", href: "/router/dualwan", title: "Open Dual-WAN Failover" },
        h("span.v3-live-dot" + (backup ? ".warn" : "")), "Dual-WAN: " + (backup ? "On backup WAN" : "On primary WAN") + (m.manual_override ? " (manual)" : ""));
    };
    every(4000, async () => {
      const requestedView = mapView;
      const d = await api("/api/dashboard?map_view=" + requestedView);
      if (!healthData || Date.now() - healthAt > 15000) {
        try { healthData = await api("/api/health-report"); healthAt = Date.now(); LAST_HEALTH = healthData; } catch (e) {}
      }
      if (requestedView !== mapView) return;
      const st = d.status;
      statusBox(st);
      const memPct = st.mem_total ? Math.round(st.mem_used * 100 / st.mem_total) : 0;
      const diskPct = st.disk_total ? Math.round(st.disk_used * 100 / st.disk_total) : 0;
      const card = (t, big, cls, sub, bar, href) => h((href ? (typeof href === "function" ? "button" : "a") : "div") + ".card", typeof href === "function" ? { type: "button", onclick: href } : { href }, h("h2", t), h("div.card-body", h("div.big", big), bar != null ? h("div.track", h("span", { style: "width:" + bar + "%" })) : null), h("div.sub" + (cls ? "." + cls : ""), sub || "\u00a0"));
      const speedSub = (p, name) => (p && p.link ? (p.speed || "link") : (name || portMissing(p)));
      const countries = (cardOn(st, CARDS[4]) && (d.countries_now || (d.map && d.map.countries))) || [];
      const q = aq.toLowerCase();
      const alerts = stable("alerts", ak + "|" + q, d.alerts, alertKey).filter((a) => (!ak || alertKind(a) === ak) && (!q || (a.text + " " + (a.device || "")).toLowerCase().includes(q)));
      const chip = (k, label) => h("button.chip" + (ak === k ? ".on" : ""), { onclick: () => { ak = k; refresh(); } }, label);
      const hCard = getLayout() === "v3" ? (() => {
        const hd = healthData;
        const ok = hd ? !!hd.healthy : !st.hold;
        const score = hd && hd.score != null ? hd.score : (st.hold ? 40 : 100);
        const stateCls = st.hold || !ok ? "bad" : st.mode === "audit" ? "warn" : "ok";
        const stateTitle = st.hold ? "Needs Attention" : !ok ? "Check System Health" : st.mode === "audit" ? "Audit Mode (Logging Only)" : "Network Protected";
        const stateSub = hd ? ("Health score " + score + "% · " + (hd.checks || []).filter((c) => c.ok).length + " of " + (hd.checks || []).length + " checks passing" + (hd.kernel && hd.kernel.qos_tier ? " · QoS: " + hd.kernel.qos_tier : "")) : ("Mode: " + (MODE[st.mode] || st.mode) + " · " + d.online + " devices online");
        return h("section.v3-health-card", { "data-k": "v3-health" },
          h("div.v3-health-top",
            h("div.v3-health-state",
              h("div.v3-health-orb." + stateCls, score + "%"),
              h("div", h("h2.v3-health-title", stateTitle), h("p.v3-health-sub", stateSub))),
            h("div.row",
              h("a.btn.small.quiet", { href: "/firewall/telemetry" }, st.telemetry_all ? "Telemetry: Blocking All" : "Telemetry: Per-Device"),
              h("a.btn.small.quiet", { href: "/updates" }, st.update_available ? "Update " + st.update_available : "Updates"),
              hd && hd.checks && hd.checks.length ? h("button.small.quiet", { type: "button", onclick: () => { healthOpen = !healthOpen; refresh(); } }, healthOpen ? "Hide Checks" : "Health Checks") : null,
              healButton(".quiet"),
              mwPill(d))),
          healthOpen && hd && hd.checks ? h("div.v3-health-checks", hd.checks.map((ck) =>
            h("div.v3-hcheck",
              h("span.pill." + (ck.ok ? "ok" : "bad"), ck.ok ? "OK" : "Fix"),
              h("div", h("b", ck.label), h("span", ck.detail))))) : null,
          healReport());
      })() : null;
      const classicHealth = getLayout() === "v2" ? h("section.panel.classic-health", { "data-k": "classic-health" },
        h("div.panel-head", h("h2", "System Health"),
          h("span.pill." + (healthData ? (healthData.healthy ? "ok" : "bad") : ""), healthData ? "Health score " + healthData.score + "%" : ""),
          mwPill(d),
          ROUTER_MOD && !(d.multiwan && d.multiwan.enabled) ? h("a.btn.small.quiet", { href: "/router/dualwan" }, "Dual-WAN") : null,
          h("span.push"),
          h("a.btn.small.quiet", { href: "/firewall/telemetry" }, st.telemetry_all ? "Telemetry: Blocking All" : "Telemetry: Per-Device"),
          h("a.btn.small.quiet", { href: "/settings/storage" }, "Snapshots"),
          h("a.btn.small.quiet", { href: "/settings/setup" }, "Encrypted Backup"),
          h("a.btn.small.quiet", { href: "/settings/view" }, "Layout"),
          healthData && healthData.checks && healthData.checks.length ? h("button.small.quiet", { type: "button", onclick: () => { healthOpen = !healthOpen; refresh(); } }, healthOpen ? "Hide Checks" : "Health Checks") : null,
          healButton(".quiet")),
        healthOpen && healthData && healthData.checks ? h("div.v3-health-checks", healthData.checks.map((ck) => h("div.v3-hcheck",
          h("span.pill." + (ck.ok ? "ok" : "bad"), ck.ok ? "OK" : "Fix"),
          h("div", h("b", ck.label), h("span", ck.detail))))) : null,
        healReport()) : null;
      render(
        header("Dashboard", st),
        pendingNote(st), pathNote(st), adminNudge(st),
        hCard,
        classicHealth,
        (() => {
          const make = {
            mode: () => card("Mode", MODE[st.mode], "", st.telemetry_all ? "telemetry blocked" : "telemetry allowed"),
            path: () => card("Traffic Path", st.in_path ? "In path" : "Not in path", "", st.bridge ? (st.filtering ? "filtering on" : "filtering off") : "no bridge yet"),
            wan: () => card("WAN", speedLines(st.wan, st.wan_bps || [0, 0]), "", speedSub(st.wan, st.wan_name)),
            lan: () => card("LAN", speedLines(st.lan, st.lan_bps || [0, 0]), "", speedSub(st.lan, st.lan_name)),
            countries: () => card("Countries Now", String(countries.length), "", "Click for the country names", null, () => countryBox(countries)),
            devices: () => card("Devices", String(d.online), "", "online of " + d.device_count, null, "/devices"),
            cpu: () => card("CPU", Math.round(st.cpu) + "%", "", "load", Math.round(st.cpu)),
            temp: () => card("CPU Temp", st.temp != null ? st.temp.toFixed(1) + " °C" : "n/a", st.temp >= 85 ? "bad" : st.temp >= 75 ? "warn" : "", st.temp >= 85 ? "critical, too hot" : st.temp >= 75 ? "running hot" : "OK"),
            disk: () => card("Disk", diskPct + "%", "", st.disk_total ? bytes(st.disk_used) + " of " + bytes(st.disk_total) : "n/a", diskPct),
            memory: () => card("Memory", memPct + "%", "", bytes(st.mem_used) + " of " + bytes(st.mem_total), memPct),
            blocked: () => card("Blocked Today", String(st.blocked_today || 0), "ok", "Open the log", null, "/log?kind=block&today=1"),
          };
          const shown = CARDS.filter((c) => cardOn(st, c) && make[c.id]).map((c) => { const e = make[c.id](); e.dataset.key = c.id; return e; });
          if (!shown.length) return null;
          const w = ($(".cards.stats") || mainEl).clientWidth - ($(".cards.stats") ? 0 : 28);
          return h("div.cards.stats", { style: "grid-template-columns:repeat(" + cardCols(shown.length, w) + ", minmax(0, 1fr))" }, shown);
        })(),
        h("div.body.dash",
          h("div.col",
            grow(panel("Alerts", [h("span.mute", alerts.length + " shown"),
              alerts.length ? h("button.small.quiet.push", { perm: "handle_alerts", onclick: () => clearAllAsk(alerts) }, "Clear All Shown") : null],
              h("div.tools-row", searchBox("alert-q", aq, (v) => { aq = v; refresh(); }, "Search alerts"), chip("", "All"), chip("device", "New devices"), chip("port", "New ports"), chip("block", "Suspicious")),
              scroller("alerts", null, alertRows(alerts)))),
            grow(panel("Connections", h("span.mute", d.conns.length + " open"), scroller("conns", null, table(["Device", "Remote", "Proto", "Country", "Bytes#"], connRows(stable("conns", "", d.conns, connKey, true)), "No connections tracked right now."))))),
          h("div.mapcol", h("section.panel.map-panel" + (mapFull ? ".full" : ""), h("div.panel-head", h("h2", "Map"),
            [["traffic", "Traffic Only"], ["blocked", "Blocked Connection Attempts"]].map(([key, label]) => h("button.small" + (mapView === key ? ".isOn" : ".quiet"), { id: "map-view-" + key, "aria-pressed": String(mapView === key), disabled: mapView === key, onclick: () => { mapView = key; map.set({ flows: [] }, d.home); const tip = $(".maptip"); if (tip) tip.hidden = true; refresh(); } }, label + (mapView === key ? " · On" : ""))),
            h("button.small.quiet", { id: "map-anim", onclick: () => { mapAnim = !mapAnim; map.setAnim(mapAnim); refresh(); } }, mapAnim ? "Pause Motion" : "Play Motion"),
            h("button.small.quiet", { id: "map-full", onclick: () => { mapFull = !mapFull; refresh(); } }, mapFull ? "Exit Full Screen" : "Full Screen")), geoCard(d.geo, d.map, d.home)))));
      layCards($(".cards.stats"));
    });
  }

  let focusDevName = false;
  let selected = (() => { try { return decodeURIComponent((window.__demoHash ? window.__demoHash() : location.hash).slice(1)); } catch (e) { return ""; } })();
  function siteRules(v, set, bare) {
    const LIST_PERM = { deny: "block_list", allow: "allow_list" };
    const hows = [["deny", "Block it"], ["allow", "Allow it"]].filter(([k]) => can(LIST_PERM[k]));
    let how = hows.length ? hows[0][0] : "deny";
    const input = h("input", { id: "site-add", placeholder: "example.com or 1.2.3.4", style: "flex:1 1 200px;min-width:0" });
    const seg = h("div.seg", { "data-ref": "" }, hows.map(([k, t]) => h("button" + (k === how ? ".on" : ""), { type: "button", "data-how": k, onclick: (e) => { how = k; seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b === e.currentTarget)); } }, t)));
    const add = () => {
      const items = input.value.split(/[\s,]+/).filter(Boolean);
      if (!items.length) return;
      const other = how === "deny" ? "allow" : "deny";
      const body = { [how]: v[how].concat(items.filter((x) => !v[how].includes(x))) };
      if (v[other].some((x) => items.includes(x))) body[other] = v[other].filter((x) => !items.includes(x));
      set(body);
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
    const rows = v.deny.map((e) => ["deny", e]).concat(v.allow.map((e) => ["allow", e])).sort((x, y) => x[1].localeCompare(y[1]));
    const body = [
      h("p.hint", "Pick a website or address this device should always be stopped from, or always let through. Blocking is the usual choice. An allowed one gets through even when the device is set to Block All."),
      hows.length ? h("div.row", { style: "margin-top:6px" }, seg, input, h("button", { onclick: add }, "Add")) : null,
      rows.length ? h("ul.entries.rules-list", rows.map(([k, e]) => h("li", h("span", e), h("span.pill.tag." + (k === "allow" ? "trusted" : "block"), k === "allow" ? "Always Allowed" : "Always Blocked"),
        h("button.small.quiet", { perm: LIST_PERM[k], onclick: () => set({ [k]: v[k].filter((x) => x !== e) }) }, "Remove")))) : h("p.empty.padded", "Nothing set. This device follows its Policy and the firewall lists."),
    ];
    if (bare) return h("div.fold-body", body);
    return h("div.sect", h("h4", "Websites And Addresses"), body);
  }
  const connPick = { key: qp0.get("conn") || "", remote: qp0.get("remote") || "" };
  const AUDIT_FOR = [[10, "10 minutes"], [60, "1 hour"], [-1, "Until turned off"]];
  function culpritStrip(mac, culprit, opts) {
    if (!culprit || !culprit.what) return null;
    const o = opts || {};
    const times = culprit.count ? (" (" + culprit.count + (culprit.count === 1 ? " time" : " times") + ")") : "";
    const canAllow = !!(culprit.reason && culprit.remote && !["mode", "lanonly", "ipv6"].includes(culprit.reason));
    const expires = !!window.__fgWhiteExpiry && ["devblock", "devlan", "telemetry", "black", "threat", "country", "strict"].includes(culprit.reason);
    const goAllow = () => change("/api/allow", { mac, reason: culprit.reason, remote: culprit.remote, proto: culprit.proto || "", port: culprit.port || 0, dir: culprit.dir || "out", permanent: !expires });
    const whoBits = o.who
      ? [h("b", o.who + ": "), " likely culprit is ", h("b", culprit.what), times + "."]
      : ["Likely culprit so far: ", h("b", culprit.what), times + "."];
    return h("div.notice.culprit" + (o.focus ? ".focus" : ""),
      h("div.culprit-line",
        h("span", ...whoBits),
        canAllow
          ? h("button.small", { perm: allowPerm(culprit.reason), onclick: goAllow }, "Allow This")
          : (["mode", "lanonly", "ipv6"].includes(culprit.reason)
            ? h("a.btn.small.quiet", { perm: "firewall_view", href: "/firewall" }, "Open Firewall")
            : null)),
      canAllow && can("allow_list") ? h("p.hint", { style: "margin:6px 0 0" }, "If that broke something, allow it here. " + (expires ? "It stays allowed for this device for 30 days (Whitelist Expiry is on)." : "It stays allowed for this device until you remove it.")) : null);
  }
  function auditSect(v, culprit) {
    const go = (m) => change("/api/audit", { mac: v.mac, minutes: m });
    return h("div.sect", h("h4", "Audit"),
      v.auditing ? h("p", h("span.warn", "On " + untilText(v.audit_until) + ". "), "Blocks for this device are written down and let through. Safety rules and the whole-network mode still apply.") : h("p.hint", "Lets everything this device does through for a while and writes down what would have been blocked, so you can allow what it needs."),
      culpritStrip(v.mac, culprit),
      h("div.row.same", v.auditing ? h("button", { perm: "admin", onclick: () => go(0) }, "Turn Audit Off") : AUDIT_FOR.map(([m, t]) => h("button.quiet", { perm: "admin", onclick: () => go(m) }, t)),
        PATH === "/devices/troubleshoot" ? null : h("a.btn.quiet", { perm: "alerts", href: "/devices/troubleshoot?mac=" + encodeURIComponent(v.mac) }, "What's Blocked for It")));
  }
  function profileSect(v, list) {
    if (!list || !list.length) return null;
    return h("div.sect", h("h4", "Known device"),
      list.map((p) => h("div.profile", { "data-key": p.id },
        h("div", h("b", p.name), " ", p.applied ? h("span.pill.handled", "in place") : null),
        h("p.hint", p.what),
        h("div.mute", "Opens " + p.ports.join(", ") + (p.discovery.length ? " for this device, and " + p.discovery.join(", ") + " for every device so it can be found." : " for this device.")),
        p.note ? h("div.mute", p.note) : null,
        p.risky.length ? h("div.warn", "Opening " + p.risky.join(", ") + " has a risk; see the Ports page.") : null,
        h("div.mute", "From ", h("a", { href: p.source, target: "_blank", rel: "noopener" }, "the maker's own list"), "."),
        p.applied ? null : h("div.row", { style: "margin-top:6px" }, h("button.small", { perm: "admin", onclick: () => change("/api/profile", { mac: v.mac, id: p.id }) }, "Allow what it needs")))));
  }
  function connSect(det, v, set) {
    if (!connPick.remote || (window.__demoHash ? window.__demoHash() : location.hash).slice(1) !== v.mac) return null;
    const live = det.conns.find((c) => (connPick.key && c.key === connPick.key) || c.remote === connPick.remote);
    const r = connPick.remote;
    return h("div.sect.picked", h("h4", "Connection to " + r),
      live ? h("p", (live.dir === "out" ? "Going out to " : "Coming in from ") + r + " on " + live.proto + (live.port ? " " + live.port : "") + (live.place ? ", " + live.place.country : "") + ". " + bytes(live.bytes) + " so far.")
        : h("p.notice", "That connection has ended. You can still block the address."),
      h("div.row.same", h("button", { perm: ["block_list", "allow_list"], onclick: () => set({ deny: v.deny.concat(v.deny.includes(r) ? [] : [r]), allow: v.allow.filter((x) => x !== r) }) }, "Block this address for this device"),
        h("button.quiet", { perm: "block_list", onclick: () => change("/api/list", { list: "black", add: r }) }, "Add to Blacklist")));
  }
  function routerDevSects(v, set, canAct) {
    const R = v.router, V = R.vlans || [];
    return [
      h("div.sect", h("h4", "DHCP Reservation"),
        h("div.kv", h("span", "IP"), h("span", R.ip ? R.ip + (R.reserved ? " · reserved" : "") : h("span.mute", "No address yet")), R.ipv6 ? [h("span", "IPv6"), h("span", v6(R.ipv6))] : null),
        R.ip ? h("label.check", h("input", { type: "checkbox", disabled: !canAct, checked: !!R.reserved, onchange: (e) => set({ reserve: e.target.checked }) }), "Reserve " + R.ip + " for this device") : null),
      V.length > 1 ? h("div.sect", h("h4", "VLAN"),
        h("div.seg.choice", V.map((x) => h("button" + (x.id === R.vlan_id ? ".on" : ""), { disabled: !canAct || (R.mac_vlan_supported === false && x.id !== 1), onclick: () => set({ vlan_id: x.id }) }, x.name))),
        R.mac_vlan_supported === false ? h("p.hint", { style: "margin:6px 0 0" }, "Per-MAC VLAN assignment isn't supported by this kernel" + ((R.mac_vlan_missing && R.mac_vlan_missing.length) ? " (missing: " + R.mac_vlan_missing.join(", ") + ")" : "") + ". Tagged 802.1Q VLANs still work.") : null) : null,
      h("div.sect", h("h4", "QoS Priority"), h("div.seg.choice", [["highest", "Highest"], ["high", "High"], ["normal", "Normal"], ["low", "Low"]].map(([k, t]) => h("button" + ((R.qos || "normal") === k ? ".on" : ""), { disabled: !canAct, onclick: () => set({ qos: k }) }, t)))),
    ];
  }
  function deviceDetail(det) {
    const v = det.device;
    const set = (b) => change("/api/device", Object.assign({ mac: v.mac }, b));
    const canAct = can("device_actions");
    const name = h("input", { id: "dev-name", "aria-label": "Device name", disabled: !canAct, value: v.name, placeholder: v.hostname || v.vendor || v.mac, style: "min-width:0;flex:1 1 180px" });
    if (focusDevName) { focusDevName = false; setTimeout(() => name.focus(), 0); }
    const seg = h("div.seg", { "data-ref": "" }, ["trusted", "normal", "lan_only", "block"].map((p) => h("button" + (v.policy === p ? ".on." + p : ""), { disabled: !canAct, onclick: () => policyAsk(v.mac, v.label, p, set) }, POLICY[p])));
    const nConn = (det.conns || []).length;
    const nBlock = (det.blocked || []).length;
    const nRules = (v.deny || []).length + (v.allow || []).length;
    { const k = "dev:" + v.mac + ":sites"; if (nRules && !openFolds.has(k) && !openFolds.has(k + ":seen")) { openFolds.add(k); openFolds.add(k + ":seen"); } }
    return h("section.panel.detail",
      h("h3", v.label, pill(v.policy), v.new ? h("span.pill.new", "New") : null, v.telemetry_mode === "on" ? h("span.pill.tel", "Telemetry Blocked") : v.telemetry_mode === "off" ? h("span.pill", "Telemetry Allowed") : null),
      h("div.meta",
        h("div", v.sub || v.mac),
        h("div", (v.online ? "Online" : "Offline") + " · Last Seen " + when(v.last_seen)),
        h("div.mute", "Up ", h("span.out", rate(v.up_rate)), " · Down ", h("span.in", rate(v.down_rate)), " · Total " + bytes(v.up) + " up, " + bytes(v.down) + " down")),
      v.new ? h("p.notice", "New on the network. It got the default for new devices. Pick a Policy or mark it looked at. ", h("button.small", { perm: "device_actions", onclick: () => set({ seen: true }) }, "Looks Fine")) : null,
      h("div.sect", h("h4", "Name"), h("div.row", name, h("button", { perm: "device_actions", onclick: () => set({ name: name.value }) }, "Save Name"))),
      h("div.sect", h("h4", "Policy"), seg, h("p.hint", "Trusted skips the Blacklist, threat lists, and countries. Local Network Only and Block All stop this device except its own Allow list. Confirm before a Policy applies.")),
      ROUTER_MOD && v.router ? routerDevSects(v, set, canAct) : null,
      h("div.sect", h("h4", "Telemetry"),
        h("div.seg.choice", [["follow", "Follow Firewall"], ["on", "Always Block"], ["off", "Never Block"]].map(([m, l]) => h("button" + ((v.telemetry_mode || (v.telemetry ? "on" : "follow")) === m ? ".on" : ""), { disabled: !canAct, onclick: () => set({ telemetry_mode: m }) }, l))),
        h("div.row", { style: "margin-top:8px" }, h("a.btn.small.quiet", { href: "/firewall/telemetry?device=" + encodeURIComponent(v.mac) }, "View Blocked Telemetry for " + v.label)),
        h("p.hint", "Stops usage and tracking phone-home. The device usually keeps working. Follow Firewall uses Block All Telemetry in Firewall; Never Block keeps this device out of it.")),
      DNS_MOD && v.dns_lists ? h("div.sect", h("h4", "DNS Blocklists"),
        v.dns_lists.map((l) => h("label.check", h("input", { type: "checkbox", disabled: !canAct, checked: l.on, onchange: (e) => set({ dns_lists: v.dns_lists.filter((x) => x.id === l.id ? e.target.checked : x.on).map((x) => x.id) }) }), l.name)),
        h("p.hint", "New devices get every list that is on. Only shown while the DNS module is on."),
        h("label", "Pause DNS blocking for this device"),
        h("div.seg.choice", [[900, "15 Min"], [3600, "1 Hour"], [0, "Until I Resume"]].map(([secs, l]) => h("button", { disabled: !canAct, onclick: () => change("/api/dns/pause", { mac: v.mac, secs }) }, l)))) : null,
      auditSect(v, det.culprit),
      connSect(det, v, set),
      profileSect(v, det.profiles),
      can("firewall_view") ? h("div.sect", h("h4", "Ports"), h("a", { href: "/ports/devices?q=" + encodeURIComponent(v.mac) }, "Port Settings For This Device")) : null,
      foldEl("dev:" + v.mac + ":sites", "Websites And Addresses" + (nRules ? " (" + nRules + ")" : ""), siteRules(v, set, true)),
      foldEl("dev:" + v.mac + ":conns", "Connections Now" + (nConn ? " (" + nConn + ")" : ""),
        nConn ? table(["Device", "Remote", "Proto", "Country", "Bytes#"], connRows(det.conns, (c) => connPick.remote && ((connPick.key && c.key === connPick.key) || c.remote === connPick.remote)), "") : h("p.empty.padded", "None right now.")),
      foldEl("dev:" + v.mac + ":blocked", "Blocked Today" + (nBlock ? " (" + nBlock + ")" : ""),
        nBlock ? h("table", h("tbody", blockedRows(det.blocked))) : h("p.empty.padded", "Nothing blocked for this device today.")),
      foldEl("dev:" + v.mac + ":more", "More", [
        h("p.hint", can("admin") ? "Forget removes its name and settings. Block All cuts it off until you change the Policy." : canAct ? "Block All cuts it off until you change the Policy." : "This user can view this device but not change it."),
        h("div.row",
          h("button.danger", { perm: "device_actions", onclick: () => policyAsk(v.mac, v.label, "block", set) }, "Block All"),
          h("button.danger", { perm: "admin", onclick: () => ask("Forget " + v.label + "?", "It will show up as a new device next time it connects and lose its custom settings.", "Forget Device", () => set({ forget: true }).then(() => { selected = ""; }), true) }, "Forget This Device"))], "more"));
  }

  function devices() {
    try { const h = decodeURIComponent((window.__demoHash ? window.__demoHash() : location.hash).slice(1)); if (h) selected = h; } catch (e) {}
    connPick.key = qp0.get("conn") || ""; connPick.remote = qp0.get("remote") || ""; shownSel = false;
    if (PATH === "/devices/troubleshoot") return troubleshooter();
    shell("Devices");
    let q = "", filter = "", sort = "name", limit = 100, total = 0;
    const more = () => { if (limit < total) { limit += 100; refresh(); } };
    every(4000, async () => {
      const d = await api("/api/devices?" + new URLSearchParams({ q, filter, sort, limit, mac: selected }));
      statusBox(d.status);
      total = d.total;
      if (!selected && d.devices.length) { selected = d.devices[0].mac; return refresh(); }
      const sel = (val, opts, set, label) => h("select", { "aria-label": label, onchange: (e) => { set(e.target.value); limit = 100; refresh(); } }, opts.map(([k, t]) => h("option", { value: k, selected: k === val }, t)));
      render(
        header("Devices", d.status),
        pendingNote(d.status), pathNote(d.status), adminNudge(d.status),
        h("div.body.two",
          grow(panel("All Devices", h("span.mute", d.all + " known"),
            h("div.tools-row", searchBox("dev-q", q, (v) => { q = v; limit = 100; refresh(); }, "Search devices"),
              sel(filter, [["", "All"], ["online", "Online"], ["new", "New"], ["blocked", "Blocked or Local Network Only"], ["trusted", "Trusted"]], (v) => { filter = v; }, "Show devices"),
              sel(sort, [["name", "By name"], ["ip", "By address"], ["seen", "Last seen"], ["traffic", "Most traffic"]], (v) => { sort = v; }, "Sort devices")),
            scroller("devs", more, table(["Device", "Address", "Policy", "Last Seen", "Total#"], d.devices.map((x) => {
              const unnamed = !x.name && (/^Device /i.test(x.label) || x.label === x.mac);
              return h("tr.click" + (x.mac === selected ? ".sel" : ""), { "data-key": x.mac, onclick: () => { selected = x.mac; if (window.__demoReplace) window.__demoReplace("/devices#" + x.mac); connPick.remote = ""; refresh(); } },
                h("td", h("span." + (x.online ? "ok" : "mute"), "● "), x.label, x.new ? [" ", h("span.pill.new", "new")] : null,
                  h("div.mute", x.sub || (x.vendor || "")),
                  unnamed ? h("div.hint", "Name it: check the sticker or its settings. ", h("button.small.quiet", { onclick: (e) => { e.stopPropagation(); selected = x.mac; focusDevName = true; refresh(); } }, "Give It a Name")) : null),
                h("td", x.ip || "-"), h("td", pill(x.policy)), h("td", when(x.last_seen)), h("td.num", bytes(x.up + x.down)));
            }), q || filter ? "No device matches." : "No devices seen yet. They show up here as soon as they talk on the LAN.")),
            shownOf(d.devices.length, d.total, "devices"))),
          h("div.col", { "data-k": "detail" }, d.detail ? deviceDetail(d.detail) : panel("Device", null, h("p.empty", "Pick a device.")))));
      if (!shownSel && selected) { shownSel = true; mainEl.querySelector("tr.sel")?.scrollIntoView({ block: "nearest" }); mainEl.querySelector(".sect.picked")?.scrollIntoView({ block: "nearest" }); }
    });
  }
  let shownSel = false;

  const allowPerm = (reason) => (reason === "devdeny" ? ["allow_list", "block_list"] : "allow_list");
  const allowPayload = (mac, e, reason, permanent) => ({ mac, reason, remote: e.remote, proto: e.proto, port: e.port, dir: e.dir, permanent: !!permanent });
  const allowBtn = (mac, e, reason, label, permanent) => e.action && e.action.allow
    ? h("button.small", { perm: allowPerm(reason), onclick: () => change("/api/allow", allowPayload(mac, e, reason, permanent !== false && (permanent || label === "Allow · Permanent" || !(window.__fgWhiteExpiry)))) }, label || e.action.allow)
    : e.action && e.action.href ? h("a", { href: e.action.href, title: e.action.why }, "Change it here") : h("span.mute", (e.action && e.action.why) || "");
  const allowBtns = (mac, e, reason, label) => {
    const one = (ee, lab, perm) => allowBtn(mac, ee, reason, lab, perm);
    const row = (ee) => {
      if (!(ee.action && ee.action.allow)) return one(ee);
      if (window.__fgWhiteExpiry && !label && ee.action.expires) {
        return h("div.row.same",
          h("button.small", { perm: allowPerm(reason), onclick: () => change("/api/allow", allowPayload(mac, ee, reason, false)) }, "Allow · 30 Days"),
          h("button.small.quiet", { perm: allowPerm(reason), onclick: () => change("/api/allow", allowPayload(mac, ee, reason, true)) }, "Allow · Permanent"));
      }
      return one(ee, label || (window.__fgWhiteExpiry && ee.action.expires ? "Allow · Permanent" : ee.action.allow), true);
    };
    if (e.actions && e.actions.length > 1) {
      return h("div.stack.ports-act", e.actions.map((a) => h("div.row", h("span.mute", a.proto + " " + a.port), row({ ...e, proto: a.proto, port: a.port, action: a.action }))));
    }
    return row(e.actions && e.actions.length ? { ...e, proto: e.actions[0].proto, port: e.actions[0].port, action: e.actions[0].action } : e);
  };
  function troubleshooter() {
    shell("Troubleshooter");
    let mac = (qp0.get("mac") || "").toLowerCase();
    let outcome = ["stopped", "audit"].includes(qp0.get("outcome")) ? qp0.get("outcome") : "all";
    const remember = () => window.__demoReplace && window.__demoReplace("/devices/troubleshoot?" + new URLSearchParams(Object.assign(mac ? { mac } : {}, outcome === "all" ? {} : { outcome })));
    let focusedOnce = false;
    every(5000, async () => {
      const requestedOutcome = outcome;
      const d = await api("/api/troubleshoot?" + new URLSearchParams({ mac, outcome }));
      if (requestedOutcome !== outcome) return;
      statusBox(d.status);
      const v = d.device;
      const label = (v && v.label) || (d.devices.find((x) => x.mac === mac) || {}).label || "";
      const ordered = mac
        ? d.devices.filter((x) => x.mac === mac).concat(d.devices.filter((x) => x.mac !== mac))
        : d.devices;
      const pick = h("select", { id: "ts-dev", "aria-label": "Device", onchange: (e) => { mac = e.target.value; focusedOnce = false; remember(); refresh(); } },
        h("option", { value: "" }, "Pick a Device"), ordered.map((x) => h("option", { value: x.mac, selected: x.mac === mac }, x.label)));
      const outcomePick = h("select", { id: "ts-outcome", "aria-label": "Attempt outcome", onchange: (e) => { outcome = e.target.value; remember(); refresh(); } },
        [["all", "All attempts"], ["stopped", "Stopped only"], ["audit", "Audit allowed only"]].map(([value, label]) => h("option", { value, selected: outcome === value }, label)));
      const groups = d.groups.map((g) => h("div.sect", { "data-key": g.reason }, h("h4", g.label, " ", h("span.count", "×" + g.count)),
        table(["What", "Last", "Times#", ""], g.entries.map((e) => h("tr", { "data-key": e.remote + "|" + e.audit },
          h("td", h("div", e.info.desc, e.audit ? [" ", h("span.pill.tag.audit", "let through")] : null), listLine(e.info, e.audit)), h("td.when", when(e.last)), h("td.num", String(e.count)), h("td.act", allowBtns(mac, e, g.reason)))), "")));
      const title = mac && label ? ("Recent attempts for " + label) : "Recent Attempts for a Device";
      const focusBanner = mac && label
        ? h("div.notice.focus.ts-focus", { "data-k": "ts-focus" },
            h("div", h("b", "Looking at "), h("b.ts-who", label), h("span.mute", " · last hour")),
            h("p.hint", { style: "margin:4px 0 0" }, "This is the device you were sent here for. Allow what broke it below, or pick another device."))
        : null;
      render(
        header("Troubleshooter", d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status),
        mac ? null : h("p.hint", "Pick the device that isn’t working. Lines separate stopped attempts from attempts let through by Audit. Allow the one that matches what broke."),
        h("div.body.one", grow(panel(title, h("span.mute", mac ? (label || mac) : "last hour"),
          focusBanner,
          h("div.tools-row", pick, outcomePick, v ? h("a.btn.quiet", { perm: "devices", href: "/devices#" + v.mac }, "Device Settings") : null),
          d.alerts.length ? h("p.notice", d.alerts[0].text, " The lines below show what, and how to allow it if it should work.") : null,
          culpritStrip(mac, d.culprit, { focus: true }),
          v ? auditSect(v, null) : null,
          scroller("ts", null, !mac ? h("p.empty", "Pick a device to see its stopped and Audit-allowed attempts in the last hour.") : groups.length ? groups : h("p.empty", "No " + (outcome === "stopped" ? "stopped" : outcome === "audit" ? "Audit-allowed" : "logged") + " attempts for this device in the last hour.")),
          mac && !d.names_seen ? h("p.hint", "No name lookups seen yet, so lines show addresses. Names show up once devices look sites up through the gateway.") : null))));
      if (mac && !focusedOnce) {
        focusedOnce = true;
        const el = mainEl.querySelector(".ts-focus") || mainEl.querySelector("#ts-dev");
        el?.scrollIntoView({ block: "start", behavior: "smooth" });
        const sel = mainEl.querySelector("#ts-dev");
        if (sel) sel.focus({ preventScroll: true });
      }
    });
  }

  function auditList(d) {
    const rows = stable("audit", "", d.rows, (r) => r.key, true);
    const keep = (r) => change("/api/audit", { action: "keep", mac: r.mac, reason: r.reason, remote: r.remote, proto: "", port: 0 });
    const culprits = (d.auditing || []).filter((x) => x.culprit && x.culprit.what);
    return grow(panel("Would Have Been Blocked", h("span.mute", d.total + " to look at"),
      h("p.hint", "While Audit is on these were let through. Allow the ones a device needs for good, or keep blocking them once Audit is off."),
      culprits.length ? h("div", culprits.map((x) => culpritStrip(x.mac, x.culprit, { who: x.label }))) : null,
      scroller("aud", null, table(["Device", "What", "Last", "Times#", ""], rows.map((r) => h("tr", { "data-key": r.key },
        h("td", r.device, h("div.mute", r.why.replace(/^./, (c) => c.toUpperCase()))), h("td", blockWhat(r, true)), h("td.when", when(r.last)), h("td.num", String(r.count)),
        h("td.act", h("div.row.same", allowBtns(r.mac, r, r.reason, "Allow · Permanent"), h("button.small.quiet", { perm: "handle_alerts", title: "Marks these lines handled. Nothing is allowed, so this is blocked again when Audit is off.", onclick: () => keep(r) }, "Mark Handled"))))),
      "Nothing so far. Lines show up here while audit is on.")),
      shownOf(rows.length, d.total, "lines")));
  }

  function gwPorts(d) {
    const T = "Opened By The Gateway";
    const hint = [h("p.hint", "FoilGateway opens these on the internet side for its own features, not for a device. Each one closes when you turn its feature off on the page it links to."),
      can("firewall_view") ? h("p.hint", "Port forwards and UPnP openings are on ", xlink("/router/forwards", "Router, Port Forwards")) : null];
    if (!routerOn(d.status)) return panel(T, null, h("p.empty", "None. Router is off, so FoilGateway doesn't open any ports on the internet side. Your own router decides that."));
    if (d.gateway_wan_ports_error) return panel(T, null, h("p.notice.bad", h("b", "Couldn't load the ports the gateway opens. "), String(d.gateway_wan_ports_error)), h("div.row", { style: "margin-top:8px" }, h("button.small", { onclick: () => refresh() }, "Try Again")));
    const L = d.gateway_wan_ports;
    if (!Array.isArray(L)) return loadingPanel(T);
    if (!L.length) return panel(T, null, h("p.empty", "None. The gateway isn't opening any ports on the internet side right now."), hint);
    const nr = (t) => h("span.mute", t);
    const rows = L.map((r) => h("tr",
      h("td", { "data-l": "Port" }, h("span", r.proto ? String(r.proto).toUpperCase() : nr("Protocol not reported"), " ", r.port != null && r.port !== "" ? String(r.port) : nr("port not reported"))),
      h("td", { "data-l": "Opened For" }, r.what ? (r.link ? h("a", { href: r.link }, r.what + " ›") : r.what) : nr("Name not reported")),
      h("td", { "data-l": "Status" }, h("span.ok", "Open"))));
    return panel(T, h("span.pill", L.length + " open"),
      h("table.rtab.gwports", h("thead", h("tr", ["Port", "Opened For", "Status"].map((c) => h("th", c)))), h("tbody", rows)), hint);
  }

  let geoPoll = 0;
  function geoJobLine(j) {
    clearTimeout(geoPoll);
    if (!j || !j.state) return h("p.hint", "\u00a0");
    if (j.state === "applying") { geoPoll = setTimeout(refresh, 1000); return h("p.hint", "Loading the rules for " + j.countries + " countries… You can keep using the page."); }
    if (j.state === "failed") return h("p.bad", "Couldn't load the country rules: " + j.error);
    return h("p.hint", "In force: " + j.countries + " countries, " + j.ranges.toLocaleString() + " address ranges, loaded in " + (j.ms / 1000).toFixed(1) + " s.");
  }
  function presetAsk(p, secs) {
    const applyBody = { preset: p.id };
    previewAsk("Apply " + p.label + "?", applyBody, {
      lead: p.one_line || null,
      danger: p.id === "fortnox",
      extra: p.id === "fortnox" ? h("p.notice", "Strict Outbound will turn on, and Remote Desktop is blocked on the home network too. Unusual apps may need Allow. ", undoHint(secs)) : null,
    });
  }



  function coachPage(d) {
    const answers = {};
    const dismissed = new Set((d.dismissed || []));
    const box = h("div.body.two");
    const startBtn = () => h("button", { onclick: () => runWizard().catch((e) => { if (e.message !== "redirect") showBox(h("h3", "Best Practices didn't start"), h("p", e.message), h("div.acts", h("button", { onclick: hideBox }, "OK"))); }) }, "Start Best Practices Check");
    const landing = () => {
      box.replaceChildren(
        h("div.col", { "data-k": "coach-land" },
          panel("Best Practices", h("span.pill", d.preset_chip || "Custom"),
            h("p", "Answer a few questions to get the best practices that match your answers. You can then make those changes or skip them."),
            h("div.row", { style: "margin-top:12px" }, startBtn()))),
        h("div.col", { "data-k": "coach-side" },
          panel("Why This Helps", null,
            h("p.hint", "Questions your settings already answer are skipped. Recommendations follow your current Normal, FortNox, or Custom level."))));
    };
    const explainQ = (q) => q.explain || q.hint || "";
    async function fetchCoach() {
      return api("/api/coach", { answers });
    }
    async function runWizard() {
      let data = await api("/api/coach");
      d.questions = data.questions || [];
      d.preset_chip = data.preset_chip || d.preset_chip;
      const qs = (d.questions || []).filter((q) => !q.skip);
      let i = 0;
      const step = async () => {
        if (i >= qs.length) return showResults();
        const q = qs[i];
        const body = h("div.dlg.coach-wiz");
        body.replaceChildren(
          h("h3", "Best Practices · " + (i + 1) + " of " + qs.length),
          h("p.mute", "Level: " + (d.preset_chip || "Custom")),
          h("b.coach-q", q.text),
          h("p.coach-explain", explainQ(q)),
          h("div.acts.coach-acts",
            h("button.quiet", { onclick: () => { hideBox(); } }, "Cancel"),
            h("button.quiet", { onclick: () => { answers[q.id] = false; i++; step(); } }, "No"),
            h("button", { onclick: () => { answers[q.id] = true; i++; step(); } }, "Yes")));
        showBox(body);
      };
      const showResults = async () => {
        const r = await fetchCoach();
        let list = (r.suggestions || []).filter((s) => !dismissed.has(s.id));
        const body = h("div.dlg.coach-wiz");
        const redraw = () => {
          const cards = list.map((s) => h("div.qs.coach-card",
            h("div", h("b", s.title), h("p", s.why),
              s.placement_block ? h("p.notice", s.placement_block) : null,
              s.risky && !s.placement_block ? h("p.hint", undoHint(d.status && d.status.rollback_secs)) : null),
            h("div.stack",
              s.placement_block
                ? h("button.quiet", { disabled: true }, "Not Available For Your Placement")
                : h("button", { onclick: () => change("/api/coach", { accept: s.id, answers }).then((res) => { if (!res) return; list = list.filter((x) => x.id !== s.id); if (overlay.hidden && list.length) showBox(body); redraw(); }) }, "Apply"),
              h("button.quiet", { onclick: (ev) => api("/api/coach", { dismiss: s.id, answers }).then(() => { dismissed.add(s.id); list = list.filter((x) => x.id !== s.id); redraw(); }, (e) => { ev.target.replaceWith(h("p.notice", "Skip didn't save: " + e.message)); }) }, "Skip"))));
          body.replaceChildren(
            h("h3", "Suggested Changes"),
            h("p.hint", list.length
              ? ("Based on " + (d.preset_chip || "Custom") + " and your answers. Nothing is on until you Apply one item.")
              : "All good, nothing to do."),
            list.length ? h("div.scroll", { style: "max-height:50vh" }, cards) : h("p.empty.padded", "All good, nothing to do."),
            h("div.acts.coach-acts",
              h("button.quiet", { onclick: () => { hideBox(); landing(); } }, "Done")));
        };
        showBox(body);
        redraw();
      };
      step();
    }
    landing();
    return box;
  }

  function firewall() {
    const view = { "/firewall/audit": "audit", "/firewall/geo": "geo", "/firewall/white": "white", "/firewall/black": "black", "/firewall/rules": "rules", "/firewall/presets": "presets", "/firewall/coach": "coach", "/firewall/mode": "mode", "/firewall/hardening": "hardening", "/firewall/other": "other", "/firewall/telemetry": "telemetry" }[PATH] || "main";
    const TITLE = { audit: "Audit", main: "Firewall", mode: "Protection Mode", hardening: "Hardening", telemetry: "Telemetry Blocking", other: "Other Traffic", geo: "Geo-Blocking", white: "Whitelist", black: "Blacklist", rules: "Rules as loaded", presets: "Protection Levels", coach: "Best Practices" };
    shell(TITLE[view]);
    const urlP = new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search);
    let telRange = "24h", telSeen = null, telQ = "", telDev = urlP.get("device") || "", telPage = 0; const telExpanded = new Set();
    let geoQ = "", geoOnly = false;
    every(view === "audit" ? 5000 : view === "telemetry" ? 5000 : view === "hardening" ? 5000 : view === "other" ? 10000 : 0, async () => {
      if (view === "coach") {
        const d = await api("/api/coach");
        statusBox(d.status);
        render(header("Best Practices", d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), coachPage(d));
        return;
      }
      const d = await api(view === "audit" ? "/api/audit" : "/api/firewall" + (view === "rules" ? "?rules=1" : ""));
      statusBox(d.status);
      if ((view === "hardening" || view === "telemetry") && (!telSeen || telSeen.range !== telRange || telSeen.q !== telQ || telSeen.dev !== telDev || telSeen.page !== telPage || Date.now() - telSeen.at > 10000)) {
        let data = null;
        const qp = new URLSearchParams({ range: telRange, offset: String(telPage * 50), limit: "50" });
        if (telQ.trim()) qp.set("q", telQ.trim());
        if (telDev.trim()) qp.set("device", telDev.trim());
        try { data = await api("/api/firewall/telemetry?" + qp.toString()); } catch (e) { data = null; }
        telSeen = { range: telRange, q: telQ, dev: telDev, page: telPage, at: Date.now(), data };
      }
      const modeRow = (m, title, text) => h("div.qs", h("div", d.mode === m ? h("button.isOn", { disabled: true, "aria-pressed": "true" }, "On") : h("button.quiet", { perm: "admin", onclick: () => modeAsk(m, d.status && d.status.rollback_secs) }, "Turn On")), h("div", h("b", title), h("p", text)));
      const toggle = (key, val, title, text, ask) => h("div.qs", h("div", h("button.switch" + (val ? ".sw-on" : ".quiet"), { perm: "admin", "aria-pressed": val ? "true" : "false", title: val ? "On. Click to turn it off." : "Off. Click to turn it on.", onclick: () => (!val && ask) ? ask(() => change("/api/firewall", { [key]: true })) : change("/api/firewall", { [key]: !val }) }, val ? "On" : "Off")), h("div", h("b", gloss(title)), h("p", text)));
      const strictAsk = (go) => showBox(h("h3", "Turn On Strict Outbound?"),
        h("p", "Your devices will only be able to start new connections for:"),
        h("ul", h("li", "DNS (looking up names)"), h("li", "the " + d.strict_ports + " port" + (d.strict_ports === 1 ? "" : "s") + " they have used in the last 30 days"), h("li", "their own Allows, the Whitelist, and Trusted devices")),
        h("p.notice", h("b", "Anything new, such as a new app or game using a different port, is blocked until you Allow it on the Troubleshooter.")),
        d.strict_ports === 0 ? h("p.notice", "No ports have been seen yet, so only DNS would work. Leave it Off until FoilGateway has watched your network for a while.") : null,
        h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button.danger", { onclick: () => { hideBox(); go(); } }, "Turn On")));
      const telAllow = (r) => {
        const [proto, port] = (r.ports || "").split(" ");
        const name = r.host || r.ip;
        showBox(h("h3", "Allow " + name + "?"),
          h("p", "All devices puts " + name + " on the Whitelist, so no device has it blocked as telemetry. This device only allows " + r.ip + " for " + r.device + "."),
          h("p.hint", "You can take it back any time under Allowed Exceptions."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"),
            h("button", { perm: "allow_list", onclick: () => { hideBox(); telSeen = null; change("/api/list", { list: "white", add: name }); } }, "All Devices"),
            h("button", { perm: "allow_list", disabled: !r.mac, onclick: () => { hideBox(); telSeen = null; change("/api/allow", { mac: r.mac, reason: "telemetry", remote: r.ip, proto: proto || "", port: Number(port) || 0, permanent: true }); } }, "This Device Only")));
      };
      const telRemove = (e) => {
        telSeen = null;
        if (e.scope === "all") change("/api/list", { list: "white", remove: e.entry });
        else change("/api/device", { mac: e.mac, allow: e.allow_rest });
      };
      const telPanel = (t) => {
        const ranges = [["1h", "Last Hour"], ["24h", "24 Hours"], ["7d", "7 Days"]];
        const pick = h("div.seg", ranges.map(([k, label]) => h("button" + (telRange === k ? ".on" : ""), { "aria-pressed": telRange === k ? "true" : "false", onclick: () => { if (telRange !== k) { telRange = k; telSeen = null; } } }, label)));
        if (!t) return panel("Recently Blocked Telemetry", pick, h("p.hint", "The telemetry log could not be read just now."));
        const card = (n, label) => h("div.card", h("h2", label), h("div.card-body", h("b", String(n))));
        const rows = t.rows.map((r) => h("tr",
          h("td", when(r.last), r.count > 1 ? h("div.hint", r.count + " times") : null),
          h("td", r.device),
          h("td", r.host || h("span.mute", "not seen in DNS")),
          h("td.mono", r.ip + (r.ports ? " : " + r.ports.replace(/^\S+ /, "") : "")),
          h("td", r.list || h("span.mute", "-")),
          h("td", r.why),
          h("td", h("button.small", { perm: "allow_list", onclick: () => telAllow(r) }, "Allow"))));
        const ex = t.exceptions.map((e) => h("tr",
          h("td.mono", e.entry),
          h("td", e.device),
          h("td", h("button.small.quiet", { perm: "allow_list", onclick: () => telRemove(e) }, "Remove"))));
        return h("div",
          panel("Recently Blocked Telemetry", pick,
            h("div.cards.stats", { style: "grid-template-columns:repeat(4, minmax(0, 1fr))" },
              card(t.attempts, "Attempts Blocked"), card(t.devices, "Devices Sending"), card(t.names, "Telemetry Names"), card(t.shared_blocked, "Shared / Sign-In Services Protected")),
            table(["Time", "Device", "Sent To (Hostname)", "IP : Port", "List", "Why It Was Blocked", ""], rows, "No telemetry was blocked in this time range.")),
          panel("Allowed Exceptions", null,
            h("p.hint", "Telemetry names and addresses you allowed, for all devices (Whitelist) or for one device. Remove puts the block back."),
            table(["Name or Address", "Applies To", ""], ex, "No telemetry exceptions.")));
      };
      const listPanel = (which, title, text, entries) => {
        const lp = which === "white" ? "allow_list" : "block_list";
        const input = can(lp) ? h("textarea", { placeholder: "One per line: example.com, https://site.org/page, 1.2.3.4, 10.0.0.0/8" }) : null;
        return grow(panel(title, h("span.mute", entries.length + " entries"), h("p.hint", text), input, input ? h("div.row", { style: "margin:6px 0" }, h("button", { onclick: () => input.value.trim() && change("/api/list", { list: which, add: input.value }) }, "Add")) : null,
          scroller("list-" + which, null, entries.length ? h("ul.entries", entries.map((e) => h("li", h("span", e.entry), e.site ? h("span.mute", { style: "flex:none" }, e.addresses + " address" + (e.addresses === 1 ? "" : "es") + " seen") : null, e.shared_with && e.shared_with.length ? h("span.warn", { style: "flex:none", title: "These sites use some of the same servers, so blocking or allowing one also blocks or allows the other on those addresses." }, "Shares addresses with " + e.shared_with.join(", ")) : null, h("button.small.quiet", { perm: lp, onclick: () => change("/api/list", { list: which, remove: e.entry }) }, "Remove"), overNote(e)))) : h("p.empty", "Empty."))));
      };
      const overNote = (e) => {
        const by = e.overridden_by || [];
        if (!by.length) return null;
        return h("div.over", by.map((o) => {
          if (o.by === "white") return h("div.note.warn", "Also on the Whitelist, which wins, so this isn't blocked. ",
            h("button.small.quiet", { perm: "allow_list", onclick: () => confirmRun("Remove " + e.entry + " from the Whitelist?", "It is then blocked as this Blacklist entry says.", "Remove from Whitelist", false, () => change("/api/list", { list: "white", remove: e.entry })) }, "Remove from Whitelist"));
          const dev = h("a", { href: "/devices#" + o.mac, title: "Open " + o.label + "'s settings" }, o.label);
          const kind = o.by === "deny" ? "deny" : "allow";
          const text = o.by === "deny" ? [dev, "'s own Block list stops this for that device. "] : [dev, "'s own Allow list lets this through for that device. "];
          return h("div.note.warn", text,
            h("button.small.quiet", { perm: o.by === "deny" ? "block_list" : "allow_list", onclick: () => confirmRun("Remove " + e.entry + " from " + o.label + "'s own list?", o.label + " then follows the " + (o.by === "deny" ? "Whitelist" : "Blacklist") + " for it.", "Remove for " + o.label, false, () => change("/api/device", { mac: o.mac, [kind]: (o.list || []).filter((x) => x !== e.entry) })) }, "Use the " + (o.by === "deny" ? "Whitelist" : "Blacklist")));
        }));
      };
      const presetCards = () => h("div.preset-grid", (d.presets || []).map((p) => h("div.preset-card" + (p.current ? ".on" : ""),
        h("div.row.same", h("b", p.label), p.current ? h("span.pill.ok", "Current") : null),
        h("p", p.one_line),
        p.current ? h("button.isOn", { disabled: true }, "Applied") : h("button", { perm: "admin", onclick: () => presetAsk(p, d.status && d.status.rollback_secs) }, "Review and Apply"))));
      let body;
      const onOff = (on) => on ? h("span.ok", "On") : h("span.mute", "Off");
      const statusRow = (label, val) => h("div.stat-row", h("span", label), h("span", val));
      const modeName = { audit: "Audit", normal: "Normal", lan_only: "Local Network Only", block_all: "Block Everything" };
      if (view === "audit") {
        const leave = d.mode === "audit" ? h("button", { perm: "admin", onclick: () => previewAsk("Leave Audit · Apply Normal?", { leave_audit: true }, { lead: "Applies the Normal protection level. You can fine-tune afterward." }) }, "Leave Audit · Apply Normal") : null;
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-audit" }, auditList(d)),
          h("div.col", { "data-k": "fw-audit-side" },
            panel("About Audit", null,
              h("p.hint", "Test mode: nothing is blocked; we write down what would be."),
              leave ? h("div", leave, h("p.hint", "Turns on everyday Normal protection.")) : null,
              d.mode !== "audit" && !(d.auditing || []).length ? h("p.hint", "Audit is off. Turn it on for the whole network in ", h("a", { href: "/firewall/mode" }, "Firewall → Protection Mode"), ", or for one device on its page.") : null)));
      } else if (view === "presets") {
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-presets" },
            panel("Protection Levels", h("span.pill", d.preset_chip || "Custom"),
              h("p.hint", "Normal and FortNox are the named starting points. Custom means you changed something afterward. Leave Audit lands on Normal."),
              presetCards())),
          can("admin") ? h("div.col", { "data-k": "fw-presets-side" },
            panel("Apply a Level", null,
              h("p.hint", "Review and Apply lists every setting that will change. Nothing applies until you press OK. You can fine-tune any toggle afterward."),
              h("div.stack",
                h("button.quiet", { onclick: () => previewAsk("Reset to Normal?", { preset: "normal" }, { lead: "Applies the Normal protection level. You can fine-tune afterward." }) }, "Reset To Normal"),
                h("a.btn", { href: "/firewall/coach" }, "Best Practices")))) : null);
      } else if (view === "mode") {
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-mode" },
            h("div", { id: "mode" }, panel("Protection Mode", h("span.pill", modeName[d.mode] || d.mode),
              h("p.hint", "Turn On opens a picker: the note updates as you choose, then Activate applies it."),
              modeRow("normal", "Normal", MODE_HELP.normal),
              modeRow("audit", "Audit", MODE_HELP.audit),
              modeRow("lan_only", "Local Network Only", MODE_HELP.lan_only),
              d.dns_known === false && !dnsOn(d.status) ? h("p.notice", "No DNS server is known (no router or DNS server found on the bridge), so Local Network Only would block name lookups too. Check the gateway's network settings first.") : null,
              modeRow("block_all", "Block Everything", MODE_HELP.block_all)))),
          h("div.col", { "data-k": "fw-mode-side" },
            panel("About Modes", null,
              h("p.hint", "Normal applies the Normal protection level. Settings can be changed afterward under Hardening."))));
      } else if (view === "hardening") {
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-hard" },
            panel("Hardening", h("span.pill", d.preset_chip || "Custom"),
              toggle("telemetry_all", d.telemetry_all, "Block All Telemetry", "Stops known tracking and telemetry addresses for every device, both ways. " + d.telemetry_hosts + " names known from the lists."),
              toggle("threats", d.threats, "Threat Lists", "Stops known bad networks (Spamhaus DROP and DROPv6) and botnet servers (abuse.ch Feodo), both ways. Downloaded once a day."),
              dnsOn(d.status) ? h("p.hint", { style: "margin:8px 2px" }, "Encrypted DNS settings are in DNS, DNS Settings while the DNS module is on.") : toggle("block_dot", d.block_dot, "Block Encrypted DNS (Port 853)", "Keeps name-based blocks from being skipped by DNS over TLS. While On, devices set to require DNS over TLS (for example Android Private DNS set to a provider name) cannot look up names. Applies to every device, Trusted too."),
              toggle("strict_outbound", d.strict_outbound, "Strict Outbound", "Devices can start new connections only for DNS, the ports they were already using when it was turned on, their own Allows, the Whitelist, and Trusted devices. Anything new is blocked until you add an Allow on the Troubleshooter. " + (d.strict_outbound ? "Ports kept open: " + d.strict_ports + "." : "It would keep " + d.strict_ports + " port" + (d.strict_ports === 1 ? "" : "s") + " open.") + " On in FortNox.", strictAsk),
              toggle("block_vpn", d.block_vpn, "Block VPN Ports", "Stops VPNs on their standard ports (WireGuard, OpenVPN, IPsec). Many VPN apps use other ports and still work. Off by default, including in FortNox."),
              toggle("block_ipv6", d.block_ipv6, "Block IPv6", "On: no IPv6 traffic passes the gateway onto the LAN. Off: IPv6 is allowed, with the same hardening as IPv4. Default Off."),
              toggle("white_expiry", d.white_expiry, "Whitelist Expiry For Auto Allows", "When On, address Allows created from Audit or the Troubleshooter expire after 30 days. Port openings and deny-list removals never expire. Allow · Permanent makes an Allow that does not expire. Turned on automatically by the Normal protection level; starts Off if you configure custom rules from scratch."),
              toggle("sticky_identity", d.sticky_identity, "Stronger Device Identity", "When a phone switches to a new private MAC address, it keeps its earlier name sooner: once the old address has been quiet for 30 seconds instead of 60. It matches by the same IP address or host name. The device's setting is not copied. Default Off."),
              toggle("deep_detect", d.deep_detect, "Deeper Detection", "Checks unhandled forwarded TCP traffic for port sweeps and repeated connection failures. No alerts for blocked or already handled traffic. Default Off."),
              d.deep_detect ? h("p.hint", "Observation: " + ((d.detection || {}).state || "unavailable") + (((d.detection || {}).detail) ? ". " + d.detection.detail : "")) : null,
              h("div.qs", h("div.stack", { id: "newdev" }, ["normal", "lan_only"].map((p) => d.new_devices === p ? h("button.isOn", { disabled: true, "aria-pressed": "true" }, POLICY[p]) : h("button.quiet", { disabled: !can("admin"), onclick: () => change("/api/firewall", { new_devices: p }) }, POLICY[p]))), h("div", h("b", "New Devices"), h("p", "What a device gets the first time it shows up. It's flagged as new either way.")))),
            h("div", { "data-k": "fw-telemetry", id: "telemetry" }, telPanel(telSeen && telSeen.data))),
          h("div.col", { "data-k": "fw-hard-side" },
            panel("Lists Downloaded", null, d.feeds.length ? table(["List", "Entries#", "Fetched", ""], d.feeds.map((f) => h("tr" + (f.off ? ".off" : ""),
              h("td", f.name, f.off ? h("div.hint", "Off. Not downloaded or used for blocking.") : f.error ? h("div.bad", f.error) : null),
              h("td.num", f.entries),
              h("td", when(f.fetched_at)),
              h("td.acts",
                !f.off && f.used ? h("button.quiet", { perm: "admin", title: "Download this list again now instead of waiting for the daily update.", onclick: () => change("/api/settings", { action: "feed_update", id: f.id }) }, "Update now") : null,
                h("button.quiet", { perm: "admin", title: f.off ? "Use this list again." : "Stop downloading and using this list. Its file is kept.", onclick: () => change("/api/settings", { action: "feed", id: f.id, on: !!f.off }) }, f.off ? "Turn on" : "Turn off")))), "") : h("p.empty.padded", "Nothing downloaded. Lists download when you turn on a feature that needs them.")),
            panel("About Hardening", null,
              h("p.hint", "These switches are what Normal and FortNox set. Changing one moves you to Custom."),
              h("p.hint", "Stronger Identity and Deeper Detection default Off. Read what each does before turning it on.")),
            !dnsOn(d.status) && (d.threats || d.block_dot || d.doh_warning) ? panel("Encrypted DNS", null,
              h("p.hint", "Some apps and browsers look up names over encrypted DNS on port 443 (DNS over HTTPS), which FoilGateway can't read. It may not learn the new names those apps use. Names already on your lists are still blocked by address."),
              h("h4", "To close the gap"),
              h("ul.steps-list",
                h("li", d.block_dot ? "Encrypted DNS on port 853 is already blocked." : ["Turn on Block Encrypted DNS to stop it on port 853. ", h("button.small", { perm: "admin", onclick: () => change("/api/firewall", { block_dot: true }) }, "Turn On")]),
                h("li", "Chrome: Settings → Privacy and security → Security → Use secure DNS, Off."),
                h("li", "Edge: Settings → Privacy, search, and services → Security → Use secure DNS, Off."),
                h("li", "Firefox: Settings → Privacy & Security → DNS over HTTPS, Off."),
                h("li", "Android: Settings → Network & internet → Private DNS, Off or Automatic."),
                h("li", "iPhone and Mac: remove any DNS profile you didn't add yourself (Settings → General → VPN & Device Management)."))) : null));
      } else if (view === "other") {
        const types = d.l2 || [];
        const setBlock = (ty, on) => change("/api/firewall", { l2_block: on ? (d.l2_block || []).concat(ty) : (d.l2_block || []).filter((x) => x !== ty) });
        const blockAsk = (ty) => showBox(h("h3", "Block " + ty.label + "?"),
          h("p", "Every port drops this frame type, both ways."),
          ty.devices.length ? h("p", "Seen from: " + ty.devices.map((x) => x.label).join(", ") + ".") : null,
          h("p.notice", "If a device stops working after this, Allow the type again."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button.danger", { onclick: () => { hideBox(); setBlock(ty.type, true); } }, "Block")));
        const who = (ty) => {
          if (!ty.devices.length) return h("span.mute", "Not seen yet");
          const names = ty.devices.map((x) => x.label);
          const tip = ty.devices.map((x) => x.label + ": " + x.packets + " packets, " + bytes(x.bytes) + ", last " + when(x.last)).join("\n");
          return h("span", { title: tip }, names.slice(0, 3).join(", ") + (names.length > 3 ? " and " + (names.length - 3) + " more" : ""));
        };
        const act = (ty) => ty.by_mode ? h("span.pill.block", "Blocked")
          : ty.blocked ? h("button.danger", { perm: "admin", title: "Blocked. Click to allow it again.", onclick: () => setBlock(ty.type, false) }, "Blocked")
          : h("button.quiet", { perm: "admin", title: "Allowed. Click to block it.", onclick: () => blockAsk(ty) }, "Allowed");
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-other" },
            grow(panel("Other Traffic", h("span.mute", types.length + " type" + (types.length === 1 ? "" : "s")),
              table(["Type", "Sent By", "Packets#", "Data#", "Last Seen", ""], types.map((ty) => h("tr",
                h("td", ty.label), h("td", who(ty)), h("td.num", ty.packets), h("td.num", bytes(ty.bytes)), h("td", ty.last ? when(ty.last) : "-"), h("td", act(ty)))),
                "No non-IP traffic seen yet. Types appear here within a few seconds of the first frame.")))),
          h("div.col", { "data-k": "fw-other-side" },
            panel("About Other Traffic", null,
              types.some((x) => x.by_mode) ? h("p.notice", "Block Everything is on, so every type is blocked.") : null,
              h("p.hint", "Frames that aren't IP, such as LLDP, Spanning Tree or 802.1X, listed by the device that sent them. The IP rules can't look inside these, so each type is allowed or blocked as a whole."),
              h("h4", "How to use it"),
              h("p.hint", "The button on each row is a switch. It shows the type's state: click Allowed to block it, or click Blocked to allow it again."),
              h("p.hint", "Everything is allowed until you block it. Blocking applies to every device and both directions."),
              h("p.hint", "IPv4, IPv6, ARP, VLAN and PPPoE aren't listed because the IP rules already check them."),
              h("p.hint", "The first time a device sends a new type, the Log gets a note."))));
      } else if (view === "main") {
        const st = d.status || {};
        const chip = d.preset_chip || "Custom";
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-status" },
            panel("Firewall Status", h("span.pill", chip),
              h("div.stat-grid",
                statusRow("Protection Mode", modeName[d.mode] || d.mode),
                statusRow("Protection Level", chip),
                statusRow("Threat Lists", onOff(d.threats)),
                statusRow("Telemetry Block", onOff(d.telemetry_all)),
                dnsOn(d.status) ? null : statusRow("Encrypted DNS (DoT 853)", onOff(d.block_dot)),
                statusRow("Strict Outbound", onOff(d.strict_outbound)),
                statusRow("Block VPN Ports", onOff(d.block_vpn)),
                statusRow("Block IPv6", onOff(!!d.block_ipv6)),
                statusRow("Whitelist Expiry", onOff(d.white_expiry)),
                statusRow("Stronger Identity", onOff(d.sticky_identity)),
                statusRow("Deeper Detection", onOff(d.deep_detect)),
                statusRow("Remote Desktop Outside", d.rdp_external ? h("span.warn", "Allowed") : h("span.ok", "Blocked")),
                statusRow("Remote Desktop On LAN", d.rdp_lan_blocked ? h("span.ok", "Blocked") : h("span.mute", "Allowed"))))),
          h("div.col", { "data-k": "fw-health" },
            panel("Network Health", null,
              h("div.stat-grid",
                statusRow("In Path", st.in_path ? h("span.ok", "Yes") : h("span.warn", "Not Yet")),
                statusRow("Filtering", st.filtering ? h("span.ok", "On") : h("span.mute", "Off")),
                statusRow("Bridge", st.bridge ? h("span.ok", "Up") : h("span.mute", "None")),
                statusRow("Settings Reachable From", d.admin_from === "lan" ? "Local Network Only" : "Home Network Or Router Side"),
                statusRow("Pending Undo", st.pending ? (st.pending.what + " · " + st.pending.left + " s") : h("span.mute", "None"))),
              h("p.hint", dualUp(st))),
            gwPorts(d)));
      } else if (view === "telemetry") {
        const td = (telSeen && telSeen.data) || { rows: [], categories: [], attempts: 0, devices: 0, names: 0, by_service: [], by_device: [], exceptions: [], total: 0 };
        const rows = td.rows || [];
        const cats = td.categories || [];
        const isV2 = document.body.classList.contains("layout-v2");
        const bySvc = (td.by_service && td.by_service.length) ? td.by_service : (() => {
          const m = new Map();
          rows.forEach((r) => {
            const k = r.list || r.host || "Direct IP telemetry";
            const cur = m.get(k) || { service: k, attempts: 0, devices: new Set() };
            cur.attempts += (r.count || 1);
            if (r.mac) cur.devices.add(r.mac);
            m.set(k, cur);
          });
          return [...m.values()].map((x) => ({ service: x.service, attempts: x.attempts, devices: x.devices.size })).sort((a, b) => b.attempts - a.attempts);
        })();
        const byDev = (td.by_device && td.by_device.length) ? td.by_device : (() => {
          const m = new Map();
          rows.forEach((r) => {
            const k = r.mac || r.device || "unknown";
            const cur = m.get(k) || { mac: r.mac, device: r.device || k, attempts: 0, mode: r.mode || "follow" };
            cur.attempts += (r.count || 1);
            m.set(k, cur);
          });
          return [...m.values()].sort((a, b) => b.attempts - a.attempts);
        })();
        const setDevMode = (mac, mode) => {
          if (!mac) return;
          change("/api/device", { mac, telemetry_mode: mode }).then(() => { telSeen = null; refresh(); });
        };
        const rangeSeg = h("div.seg.choice", [["1h", "Last Hour"], ["24h", "24 Hours"], ["7d", "7 Days"]].map(([k, l]) =>
          h("button" + (telRange === k ? ".on" : ""), { type: "button", onclick: () => { telRange = k; telPage = 0; telSeen = null; refresh(); } }, l)));
        const globalBanner = h("div.v3-tel-banner",
          h("div",
            h("b", { style: "font-size:16px;color:var(--strong)" }, "Block All Telemetry (Universal)"),
            h("p.hint", { style: "margin:4px 0 0" }, "Blocks tracking & telemetry across every device unless overridden per device. Never blocks shared sign-in or required services.")),
          h("button.switch" + (d.telemetry_all ? ".sw-on" : ".quiet"), {
            perm: "admin",
            "aria-pressed": d.telemetry_all ? "true" : "false",
            onclick: () => change("/api/firewall", { telemetry_all: !d.telemetry_all }).then(() => { telSeen = null; refresh(); })
          }, d.telemetry_all ? "Blocking All Devices" : "Off (Per-Device Only)"));
        const renderCatCard = (c) => {
          const entries = c.entries || [];
          const top = entries[0] || null;
          const rest = entries.slice(1);
          const open = telExpanded.has(c.id);
          return h("div.tel-cat-card", { "data-cat": c.id },
            h("div.tel-cat-head",
              h("span.tel-cat-title", c.title),
              h("span.tel-cat-count", " · " + c.blocked + " blocked")),
            top ? h("div.tel-cat-target", top.device + " → " + top.target) : null,
            h("div.tel-cat-why", "Why: " + ((top && top.why) || c.why || "Background telemetry")),
            rest.length ? h("div.tel-cat-foot",
              h("button.small.quiet.tel-cat-more", {
                type: "button",
                onclick: () => { if (telExpanded.has(c.id)) telExpanded.delete(c.id); else telExpanded.add(c.id); refresh(); }
              }, open ? "Hide " + rest.length + " more" : "Show " + rest.length + " more")) : null,
            rest.length && open ? h("div.tel-cat-sublist", rest.map((e) =>
              h("div.tel-cat-subrow",
                h("span.tel-cat-subtxt", e.device + " → " + e.target),
                h("span.tel-cat-subcnt", "×" + e.count)))) : null);
        };
        const breakdownBar = h("div.tel-cat-bar",
          h("div",
            h("h3.tel-cat-heading", "Live Blocked Telemetry"),
            h("span.mute", cats.length ? cats.length + " categor" + (cats.length === 1 ? "y" : "ies") + " · " + (td.attempts || 0) + " blocked" : "Grouped by category as devices phone home")),
          rangeSeg);
        const breakdownBody = cats.length
          ? h("div.tel-cat-grid" + (cats.length === 1 ? ".single" : ""), cats.map(renderCatCard))
          : h("div.tel-cat-empty",
              h("b", d.telemetry_all ? "No blocked telemetry recorded yet" : "Telemetry blocking is off for all devices"),
              h("p.hint", d.telemetry_all
                ? "As soon as devices try to phone home, blocked tracking will appear here grouped by category (Smart TV Analytics, Camera & IoT Telemetry, OS Diagnostics, GPU & Driver Telemetry, and App & Ad Beacons)."
                : "Turn on Block All Telemetry above (or turn it on for individual devices under Devices) to block tracking and see live telemetry breakdowns here."));
        const showDetails = isV2 || d.telemetry_all || cats.length > 0 || rows.length > 0;
        const tCard = (t, big, sub) => h("div.card", h("h2", t), h("div.card-body", h("div.big", big)), h("div.sub", sub || " "));
        const summaryCards = showDetails ? h("div.cards",
          tCard("Blocked Attempts", String(td.attempts || 0), telRange === "1h" ? "last hour" : telRange === "24h" ? "last 24 hours" : "last 7 days"),
          tCard("Devices", String(td.devices || 0), "with blocked telemetry"),
          tCard("Tracking Domains", String(td.names || 0), "unique destinations"),
          tCard("Allowed Exceptions", String((td.exceptions || []).length), "manual overrides")) : null;
        const groups = showDetails ? h("div.v3-tel-grid",
          h("div.v3-tel-group",
            h("h4", { style: "margin:0 0 8px" }, "Top Blocked Services & Lists"),
            bySvc.length ? bySvc.slice(0, 6).map((s) =>
              h("div.v3-tel-group-row",
                h("span", h("b", s.service), h("span.mute", " · " + s.devices + " device" + (s.devices === 1 ? "" : "s"))),
                h("span.pill", s.attempts + " blocked")))
              : h("p.hint", "No blocked telemetry services in this time range.")),
          h("div.v3-tel-group",
            h("h4", { style: "margin:0 0 8px" }, "By Device (Quick Override)"),
            byDev.length ? byDev.slice(0, 6).map((dv) =>
              h("div.v3-tel-group-row",
                h("div",
                  h("button.quiet.small", { type: "button", onclick: () => { telDev = telDev === dv.mac ? "" : dv.mac; telPage = 0; telSeen = null; refresh(); } }, dv.device + " (" + dv.attempts + ")")),
                dv.mac ? h("div.seg.choice", [["follow", "Follow"], ["on", "Block"], ["off", "Allow"]].map(([m, lb]) =>
                  h("button.small" + ((dv.mode || "follow") === m ? ".on" : ""), { perm: "device_actions", type: "button", onclick: () => setDevMode(dv.mac, m) }, lb))) : null))
              : h("p.hint", "No devices have blocked telemetry in this time range."))) : null;
        const filters = h("div.row", { style: "margin-bottom:10px;flex-wrap:wrap" },
          searchBox("tel-q", telQ, (v) => { telQ = v; telPage = 0; telSeen = null; refresh(); }, "Search device, domain, IP, or category…"),
          telDev ? h("button.small.quiet", { type: "button", onclick: () => { telDev = ""; telPage = 0; telSeen = null; refresh(); } }, "Clear device filter: " + telDev) : null);
        const totalRows = td.total != null ? td.total : rows.length;
        const telTable = table(["Last Seen", "Device", "Tracking Domain / IP", "Category / Reason", "Count#", ""],
          rows.map((r) => h("tr",
            h("td.when", when(r.last)),
            h("td", r.mac ? h("a", { href: "/devices#" + r.mac }, r.device) : r.device),
            h("td", h("div", r.target || r.host || r.ip), r.host && r.ip ? h("div.mute", r.ip + (r.ports ? " · " + r.ports : "")) : null),
            h("td", h("div", r.category || r.list || "Telemetry rule"), h("div.mute", r.category_why || r.why || "")),
            h("td.num", h("span.count", "×" + r.count)),
            h("td.acts", h("button.small.quiet", { perm: "allow_list", type: "button", onclick: () => telAllow(r) }, "Allow")))),
          "No blocked telemetry attempts match your filter.");
        const pager = totalRows > 50 ? h("div.row", { style: "margin-top:10px;justify-content:space-between" },
          h("button.small.quiet", { disabled: telPage === 0, onclick: () => { telPage = Math.max(0, telPage - 1); telSeen = null; refresh(); } }, "Previous"),
          h("span.mute", "Page " + (telPage + 1) + " of " + Math.max(1, Math.ceil(totalRows / 50)) + " (" + totalRows + " entries)"),
          h("button.small.quiet", { disabled: (telPage + 1) * 50 >= totalRows, onclick: () => { telPage++; telSeen = null; refresh(); } }, "Next")) : null;
        body = h("div.body.one",
          globalBanner,
          breakdownBar,
          breakdownBody,
          summaryCards,
          groups,
          showDetails ? panel("Blocked Telemetry Details", h("span.mute", totalRows + " entries"), filters, telTable, pager) : null);
      } else if (view === "geo") {
        const geoReady = d.geo.loaded;
        const chosen = new Set(d.countries);
        const allNames = Object.entries(d.all_countries).sort((a, b) => a[1].localeCompare(b[1]));
        const needle = geoQ.trim().toLowerCase();
        const names = allNames.filter(([code, name]) => (!geoOnly || chosen.has(code)) && (!needle || name.toLowerCase().includes(needle) || code.toLowerCase().includes(needle)));
        const toggleCountry = (code, checked) => {
          if (checked) chosen.add(code); else chosen.delete(code);
          clearTimeout(geoSoon);
          geoSoon = setTimeout(() => change("/api/firewall", { countries: [...chosen] }), 400);
        };
        const ctry = h("div.countries" + (geoReady ? "" : ".off"), { "data-k": "ctry" },
          names.length ? names.map(([code, name]) => h("label.check", { "data-key": code }, h("input", { type: "checkbox", disabled: !can("admin"), checked: chosen.has(code), value: code, onchange: (e) => toggleCountry(code, e.target.checked) }), name))
            : h("p.empty", "No countries match your filter."));
        const geoBar = h("div.v3-geo-bar",
          searchBox("geo-q", geoQ, (v) => { geoQ = v; refresh(); }, "Search 240+ countries…"),
          h("button.chip" + (geoOnly ? ".on" : ""), { type: "button", onclick: () => { geoOnly = !geoOnly; refresh(); } }, "Selected only (" + chosen.size + ")"));
        body = (getLayout() === "v3" && !geoReady)
          ? h("div.body.two",
              h("div.col", { "data-k": "fw-geo-side" },
                panel("About Geo-Blocking", null,
                  h("p.notice", "Country blocking needs the location database. ", h("a", { href: "/settings/general#geo" }, "Turn It On in Settings → Time and Location"), "."),
                  geoJobLine(d.geo_job))))
          : h("div.body.two",
              h("div.col", { "data-k": "fw-geo" }, grow(panel("Countries", geoReady && can("admin") ? h("span.mute", chosen.size + " blocked · changes apply as you tick") : null, geoBar, h("div.fillin", ctry)))),
              h("div.col", { "data-k": "fw-geo-side" },
                panel("About Geo-Blocking", null,
                  geoReady ? h("div", h("p.hint", "Traffic to and from ticked countries is stopped, both ways. Trusted devices skip this. " + chosen.size + " ticked."), h("p.notice", "Big sites use servers in many countries. If something breaks after ticking, check the Troubleshooter.")) : h("p.notice", "Country blocking needs the location database. ", h("a", { href: "/settings/general#geo" }, "Turn It On in Settings → Time and Location"), "."),
                  geoJobLine(d.geo_job))));
      } else if (view === "white") {
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-white" }, listPanel("white", "Whitelist", "Always let these through.", d.white)),
          h("div.col", { "data-k": "fw-white-side" }, panel("About Whitelist", null, h("p.hint", "Beats telemetry, Blacklist, threat lists and countries, but not Local Network Only or Block Everything. Names are looked up again every few minutes and every address they ever had stays in."))));
      } else if (view === "black") {
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-black" }, listPanel("black", "Blacklist", "Always stop these, both ways.", d.black)),
          h("div.col", { "data-k": "fw-black-side" }, panel("About Blacklist", null, h("p.hint", "Trusted devices skip the Blacklist. Use Allow on a device when one address should still get through."))));
      } else {
        body = h("div.body.two",
          h("div.col", { "data-k": "fw-rules" }, grow(panel("Rules As Loaded", h("span.mute", "nftables table inet foilgateway"), h("pre.rules.scroll", { "data-k": "rules" }, d.rules)))),
          h("div.col", { "data-k": "fw-rules-side" }, panel("About Rules", null, h("p.hint", "What the gateway loaded into the kernel. Useful for support. Everyday changes stay on Firewall and Ports."))));
      }
      render(header(TITLE[view], d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), body);
    });
  }

  const CHOICE_NAME = { allow: "Allow", block_wan: "Block Incoming", block_lan: "Block Outgoing", block_both: "Block Both" };
  const CHOICE = [["allow", "Allow"], ["block_wan", "Block Incoming"], ["block_lan", "Block Outgoing"], ["block_both", "Block Both"]];
  const CHOICE_TIP = {
    global: "Use the setting on the Global tab for this port.",
    allow: "Open both ways: the internet (router side) can start connections to the device on this port, and the device can start connections out.",
    block_wan: "The internet (router side) cannot start connections to the device on this port. The device can still connect out.",
    block_lan: "The device cannot start connections out to the internet (router side) on this port. Incoming stays open: the internet can still connect in. To block both, choose Block Both.",
    block_both: "Blocked both ways: nothing from the internet (router side) gets in, and the device cannot connect out on this port.",
  };
  function choiceSeg(cur, pick, withGlobal) {
    const opts = withGlobal ? [["global", "Same as Global"]].concat(CHOICE) : CHOICE;
    return h("div.seg.choice", opts.map(([k, t]) => h("button" + (cur === k ? ".on." + k : ""), { disabled: !can("admin"), title: CHOICE_TIP[k], "aria-label": t + ". " + CHOICE_TIP[k], onclick: () => cur !== k && pick(k) }, t)));
  }
  function ports() {
    const perDevice = PATH === "/ports/devices";
    let hot0 = qp0.has("port");
    shell(perDevice ? "Ports per device" : "Ports");
    let q = new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search).get("q") || "", limit = 100, total = 0, adding = false, show = "", sort = "own", openMac = "";
    if (perDevice && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(q)) { openMac = q.toLowerCase(); q = ""; }
    const more = () => { if (limit < total) { limit += 100; refresh(); } };
    every(5000, async () => {
      const d = await api("/api/ports?" + new URLSearchParams(perDevice ? { tab: "devices", q, limit, show, sort, open: openMac } : { tab: "global", q, limit }));
      statusBox(d.status);
      total = d.total;
      const mode = d.status.mode;
      const set = (p, mac, choice) => change("/api/ports", { action: "choice", proto: p.proto, port: p.port, mac, choice });
      const absolute = mode !== "normal" && mode !== "audit" ? h("p.notice", h("b", MODE[mode] + " is on. "), "Nothing gets through while it is, whatever is set here.") : null;
      let body;
      if (!perDevice) {
        const ownNote = (p) => {
          const own = p.own_devices || [];
          if (!own.length) return null;
          const glob = p.set ? p.choice : "";
          return h("div.note", h("div", own.length === 1 ? "This device has its own setting, used instead of this one:" : "These devices have their own setting, used instead of this one:"),
            h("ul.own-list", own.map((o) => h("li",
              h("a", { href: "/ports/devices?" + new URLSearchParams({ q: o.mac, port: p.proto + "-" + p.port }), title: "Open " + o.label + "'s ports" }, o.label),
              " ", h("span" + (o.choice !== glob ? ".warn" : ".mute"), CHOICE_NAME[o.choice] || o.choice),
              can("admin") ? [" ", h("button.small.quiet", { title: "Remove " + o.label + "'s own setting so the setting here applies.", onclick: () => confirmRun("Use the global setting for " + o.label + "?", o.label + " stops using its own setting for " + p.label + " and follows the setting on this page.", "Use Global", false, () => set(p, o.mac, "global")) }, "Use Global")] : null))));
        };
        const rows = d.ports.map((p) => h("tr",
          h("td", h("b", p.label), p.new ? [" ", h("span.pill.new", "new")] : null, h("div.mute", p.name || (p.custom ? "added by hand" : "")), p.group ? h("div.mute", "Discovery only: messages sent to a group get through, not ones sent to one device.") : null),
          h("td", p.direction),
          h("td", p.hits ? p.hits + " tr" + (p.hits === 1 ? "y" : "ies") + " from the router side" : h("span.mute", "no tries from the router side"), p.last_seen ? h("div.mute", "last " + when(p.last_seen) + (p.from ? " from " + p.from : "")) : null),
          h("td", p.risk ? h("div.warn", p.risk) : null,
            p.set ? null : h("div.mute", "Not set yet, so incoming is blocked."),
            ownNote(p)),
          h("td", choiceSeg(p.set ? p.choice : "", (c) => set(p, "", c)),
            p.custom && can("admin") ? [" ", h("button.small.quiet", { onclick: () => change("/api/ports", { action: "remove", proto: p.proto, port: p.port, mac: "" }) }, "Remove")] : null)));
        const proto = h("select", { "aria-label": "Protocol" }, h("option", { value: "tcp" }, "TCP"), h("option", { value: "udp" }, "UDP"));
        const port = h("input", { type: "number", min: 1, max: 65535, placeholder: "Port", "aria-label": "Port number", style: "width:100px" });
        const ch = h("select", { "aria-label": "Setting for this port" }, CHOICE.map(([k, t]) => h("option", { value: k }, t)));
        const add = !can("admin") ? null : adding
          ? h("div.row", { style: "margin-top:8px" }, proto, port, ch,
            h("button", { onclick: () => {
              const n = Number(port.value);
              if (!Number.isInteger(n) || n < 1 || n > 65535) { showBox(h("h3", "Type a port number"), h("p", "Enter a port from 1 to 65535, then press Add."), h("div.acts", h("button", { onclick: hideBox }, "OK"))); return; }
              change("/api/ports", { action: "add", proto: proto.value, port: port.value, mac: "", choice: ch.value }, () => { adding = false; refresh(); });
            } }, "Add"),
            h("button.quiet", { onclick: () => { adding = false; refresh(); } }, "Cancel"))
          : h("div", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: () => { adding = true; refresh(); } }, "Add a Port by Hand"));
        body = h("div.body.one", grow(panel("Every device", searchBox("port-q", q, (v) => { q = v; refresh(); }, "Search ports"),
          h("p.hint", "Allow lets the router side start connections to your devices on that port. Block Outgoing stops your own devices starting them. A device's own setting wins over the one here. Remote Desktop from outside stays blocked by default; on your home network it still works unless you (or FortNox) block it."),
          scroller("ports", null, table(["Port", "Direction", "Seen", "Note", "Setting"], rows, q ? "No port matches." : "Nothing here yet.")), add)));
      } else {
        const known = d.known;
        const hot = (qp0.get("port") || "").toLowerCase();
        const portRow = (v, p) => h("div.prow" + (p.choice !== "global" ? ".own" : "") + (hot === p.proto + "-" + p.port && v.mac === openMac ? ".picked" : ""), { "data-port": p.proto + " " + p.port },
          h("div", h("b", p.label), p.new ? [" ", h("span.pill.new", "new")] : null, h("div.mute", [p.name, p.direction, p.choice === "global" ? "global: " + CHOICE_NAME[p.global] : null].filter(Boolean).join(" · "))),
          choiceSeg(p.choice, (c) => set(p, v.mac, c), true),
          p.note ? h(p.note_warn ? "div.note.warn" : "div.note", p.note) : null,
          p.risk && (p.choice === "allow" || (p.choice === "global" && p.global === "allow")) ? h("div.note.warn", p.risk) : null);
        const addRow = (v) => {
          const other = h("input", { type: "text", placeholder: "tcp 8080", style: "width:110px" });
          const addOne = () => {
            const m = other.value.trim().toLowerCase().match(/^(tcp|udp)\s*[ /]?\s*(\d+)$/);
            if (!m) { showBox(h("h3", "Which port?"), h("p", "Type it like tcp 8080."), h("div.acts", h("button", { onclick: hideBox }, "OK"))); return; }
            change("/api/ports", { action: "add", proto: m[1], port: Number(m[2]), mac: v.mac, choice: "block_wan" });
          };
          return h("div.row", { style: "margin-top:6px" }, h("span.mute", "Another port:"), other, h("button.small", { onclick: addOne }, "Add"));
        };
        const devRow = (v) => {
          const isOpen = v.mac === openMac;
          return h("div.devports" + (isOpen ? ".open" : ""), { "data-mac": v.mac, "data-key": v.mac },
            h("div.devhead", { role: "button", tabindex: 0, "aria-expanded": String(isOpen), onclick: () => { openMac = isOpen ? "" : v.mac; refresh(); } },
              h("div", h("b", v.label), h("div.mute", v.ip || v.mac)),
              h("span" + (v.own ? ".pill.own" : ".mute"), v.own ? v.own + " own setting" + (v.own === 1 ? "" : "s") : "same as global")),
            isOpen ? [v.shut ? h("div.mute", "Set to " + POLICY[v.shut] + ", so ports stay shut for it anyway.") : null,
              v.ports && v.ports.length ? v.ports.map((p) => portRow(v, p)) : h("p.empty", "No ports seen yet."), can("admin") ? addRow(v) : null] : null);
        };
        const sel = (val, opts, setv, label) => h("select", { "aria-label": label, onchange: (e) => { setv(e.target.value); limit = 100; refresh(); } }, opts.map(([k, t]) => h("option", { value: k, selected: k === val }, t)));
        body = h("div.body.one", grow(panel("Per Device", h("span.mute", d.with_own + " with their own settings"),
          h("div.tools-row", searchBox("pd-q", q, (v) => { q = v; limit = 100; refresh(); }, "Search devices"),
            sel(show, [["", "All"], ["own", "With Own Settings"], ["none", "Same as Global"]], (v) => { show = v; }, "Show devices"),
            sel(sort, [["own", "Own settings first"], ["name", "By name"], ["ip", "By address"], ["seen", "Last seen"]], (v) => { sort = v; }, "Sort devices")),
          h("p.hint", "Click a device to see its ports. A device's own setting wins over the setting for every device. Changes apply at once."),
          scroller("pd", more, d.devices.length ? d.devices.map(devRow) : h("p.empty", q || show ? "No device matches." : "No devices seen yet.")),
          shownOf(d.devices.length, d.total, "devices"))));
      }
      render(header(perDevice ? "Ports per device" : "Ports", d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), absolute, body);
      if (hot0 && perDevice) { hot0 = false; mainEl.querySelector(".prow.picked")?.scrollIntoView({ block: "center" }); }
    });
  }

  function rowName(r) { return r.label || r.device || "This device"; }
  function rowIp(text) { const m = String(text || "").match(/ from ([0-9a-fA-F:.]+)\.?$/); return m ? m[1] : ""; }
  function rowPort(r) {
    const m = String(r.text || "").match(/tried (tcp|udp) (\d+)/i);
    if (m) return { proto: m[1].toLowerCase(), port: Number(m[2]) };
    const p = String(r.ports || "").split(",")[0].trim().match(/^(tcp|udp)\s+(\d+)$/i);
    if (p) return { proto: p[1].toLowerCase(), port: Number(p[2]) };
    const i = r.info && r.info.ports && r.info.ports[0];
    return i && i.proto && i.port ? { proto: i.proto, port: i.port } : null;
  }
  const ALLOW_IP = { devblock: 1, devlan: 1, telemetry: 1, black: 1, threat: 1, country: 1 };
  function timesPhrase(r) {
    const n = r.count || 1;
    const today = when(r.last).indexOf("Today ") === 0;
    const times = n === 1 ? "once" : (n + " times");
    return today ? times + " today" : times;
  }
  function destPhrase(r) {
    const domain = (r.domain || (r.info && r.info.domain) || "").trim();
    const remote = (r.remote || "").trim();
    if (domain && remote && domain !== remote) return domain + " (" + remote + ")";
    return domain || remote || "that address";
  }
  function confirmRun(title, text, okLabel, danger, go) {
    ask(title, text, okLabel, go, danger);
  }
  async function blockForDevice(mac, entry) {
    const d = await api("/api/devices?" + new URLSearchParams({ q: mac, limit: 500 }));
    const v = (d.devices || []).find((x) => x.mac === mac);
    if (!v) { showBox(h("h3", "That didn't go in"), h("p", "That device isn't on the gateway any more."), h("div.acts", h("button", { onclick: hideBox }, "OK"))); return; }
    const deny = (v.deny || []).includes(entry) ? v.deny : (v.deny || []).concat([entry]);
    return change("/api/device", { mac, deny, allow: (v.allow || []).filter((x) => x !== entry) }, () => {});
  }
  function actPanel(r) {
    const name = rowName(r);
    const mac = r.device || "";
    const remote = (r.remote || "").trim();
    const port = rowPort(r);
    const buttons = [];
    let says = "";
    const handled = { perm: "handle_alerts", onclick: () => change("/api/alert", { id: r.id }) };
    const settle = (run) => async () => { const res = await run(); if (res !== undefined) await change("/api/alert", { id: r.id }); };
    const closePort = (pt) => change("/api/ports", { action: "choice", proto: pt.proto, port: pt.port, mac, choice: "block_both" }, () => {});
    const portTry = r.kind === "device" && / tried (tcp|udp) /i.test(r.text || "");
    const authIp = (r.kind === "alert" && (/Failed sign-in/.test(r.text) || /wrong API key/.test(r.text))) ? rowIp(r.text) : "";
    const suspicious = r.kind === "alert" && mac && (r.reason === "surge" || r.reason === "port_sweep" || r.reason === "tcp_failure" || r.reason === "possible_scan" || r.reason === "fan_out" || /threat list/.test(r.text || "") || /TCP (destination ports|connection failures)/.test(r.text || ""));
    const fgProblem = r.kind === "alert" && !authIp && !suspicious && !remote && !mac;
    if (portTry && port) {
      says = name + " tried to use " + port.proto + " " + port.port + ", which isn't open for it.";
      buttons.push(h("button", { perm: "admin", onclick: () => confirmRun("Open " + port.proto + " " + port.port + " for " + name + "?", name + " will accept connections on " + port.proto + " " + port.port + " from the router side until you change it on the Ports page.", "Open Port", false, settle(() => change("/api/ports", { action: "choice", proto: port.proto, port: port.port, mac, choice: "allow" }, () => {}))) }, "Open " + port.proto + " " + port.port + " for " + name));
      buttons.push(h("button", { perm: "admin", onclick: () => confirmRun("Block " + port.proto + " " + port.port + " for " + name + "?", port.proto + " " + port.port + " stays closed on " + name + " from the router side and the LAN side until you change it on the Ports page. Other devices are not affected.", "Block", true, settle(() => closePort(port))) }, "Block " + port.proto + " " + port.port + " for " + name));
      buttons.push(h("button.quiet", { perm: "handle_alerts", onclick: async () => { await change("/api/ports", { action: "seen", proto: port.proto, port: port.port, mac }, () => {}); await change("/api/alert", { id: r.id }); } }, "Mark as Looked At"));
    } else if (r.kind === "device") {
      const pol = r.policy ? ({ trusted: "Trusted", normal: "Normal", lan_only: "Local Network Only", block: "Block All" }[r.policy] || r.policy) : "Normal";
      says = name + " is new on the network. It is set to " + pol + ".";
      const setPol = (policy, title, text, danger, label) => h("button" + (danger ? ".danger" : ".quiet"), { perm: "device_actions", onclick: () => confirmRun(title, text, label, danger, () => change("/api/device", { mac, policy })) }, label);
      buttons.push(setPol("trusted", "Set " + name + " to Trusted?", name + " skips the Blacklist, threat lists and countries until you change it on the Devices page.", false, "Trusted"));
      buttons.push(setPol("normal", "Set " + name + " to Normal?", name + " uses the internet under the network rules.", false, "Normal"));
      buttons.push(setPol("lan_only", "Set " + name + " to LAN Only?", name + " can reach other devices and the gateway, but not the internet, until you set it back on the Devices page.", false, "LAN Only"));
      buttons.push(setPol("block", "Block " + name + "?", name + " loses all network access until you set it back on the Devices page.", true, "Block"));
      buttons.push(h("button.quiet", { perm: "device_actions", onclick: () => {
        const inp = h("input", { value: name === mac ? "" : name, maxlength: 48, placeholder: "Name" });
        showBox(h("h3", "Rename " + name + "?"), inp, h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button", { onclick: () => { hideBox(); change("/api/device", { mac, name: inp.value }); } }, "Rename")));
        inp.focus();
      } }, "Rename"));
      buttons.push(h("button", { perm: can("device_actions") ? "device_actions" : "handle_alerts", onclick: () => change(can("device_actions") ? "/api/device" : "/api/alert", can("device_actions") ? { mac, seen: true } : { id: r.id }) }, "Mark Handled"));
    } else if (authIp) {
      says = /wrong API key/.test(r.text) ? ("Someone at " + authIp + " used a wrong API key.") : ("Someone at " + authIp + " used a wrong password" + ((r.text.match(/Failed sign-in for (.+) from /) || [])[1] ? " for " + r.text.match(/Failed sign-in for (.+) from /)[1] : "") + ".");
      buttons.push(h("button.danger", { perm: "block_list", onclick: () => confirmRun("Block " + authIp + "?", "Connections from " + authIp + " are stopped until you take it off the Blacklist.", "Block", true, () => change("/api/list", { list: "black", add: authIp })) }, "Block " + authIp));
      buttons.push(h("button", handled, "Mark Handled"));
    } else if (suspicious) {
      says = /threat list/.test(r.text || "") ? (name + " contacted an address on a threat list.") : (name + " showed suspicious behavior" + (remote ? " involving " + remote : "") + ".");
      if (mac && remote) {
        buttons.push(h("button", { perm: "allow_list", onclick: () => confirmRun("Allow " + remote + " for " + name + "?", remote + " will be allowed for " + name + " only, until you take it off that device's allow list. Other devices are not affected.", "Allow", false, settle(() => change("/api/allow", { mac, reason: "black", remote, proto: (port && port.proto) || "", port: (port && port.port) || 0, permanent: true }, () => {}))) }, "Allow " + remote + " for " + name));
      }
      if (mac && remote) {
        buttons.push(h("button", { perm: ["block_list", "allow_list"], onclick: () => confirmRun("Block " + remote + " for " + name + "?", name + " can't reach " + remote + " until you take it off that device's block list. Other devices are not affected.", "Block", true, settle(() => blockForDevice(mac, remote))) }, "Block " + remote + " for " + name));
      }
      if (mac) {
        buttons.push(h("button.quiet", { perm: "device_actions", onclick: () => confirmRun("Set " + name + " to LAN Only?", name + " can reach other devices and the gateway, but not the internet, until you set it back on the Devices page.", "Set to LAN Only", false, () => change("/api/device", { mac, policy: "lan_only" })) }, "Set " + name + " to LAN Only"));
        buttons.push(h("button.danger", { perm: "device_actions", onclick: () => confirmRun("Block " + name + "?", name + " loses all network access until you set it back on the Devices page.", "Block", true, () => change("/api/device", { mac, policy: "block" })) }, "Block " + name));
        buttons.push(h("a.btn.quiet", { perm: "alerts", href: "/devices/troubleshoot?mac=" + encodeURIComponent(mac) }, "Open the Troubleshooter"));
      }
      buttons.push(h("button.quiet", handled, "Mark Handled"));
    } else if (fgProblem || (r.kind === "alert" && !mac && !authIp && !remote)) {
      const update = /update|previous version failed|checksum|signature/i.test(r.text || "");
      const cert = /certificate/i.test(r.text || "");
      says = update ? "The update was not installed. The running version is unchanged." : (r.text || "Something needs a look on the gateway.");
      if (cert) buttons.push(h("a.btn", { perm: "admin", href: "/settings/certs" }, "Open Certificates"));
      else if (update) buttons.push(h("a.btn", { perm: "updates_view", href: "/settings/updates" }, "Open Updates"));
      else buttons.push(h("a.btn", { perm: "firewall_view", href: "/firewall" }, "Open Firewall"));
      buttons.push(h("button.quiet", handled, "Mark Handled"));
    } else if (r.kind === "block" || r.kind === "audit" || (r.kind === "alert" && (remote || mac))) {
      const pt = port ? (port.proto + " " + port.port) : "";
      says = name + " was stopped from reaching " + destPhrase(r) + (pt ? " on " + pt : "") + ", " + timesPhrase(r) + ".";
      const reason = r.reason || "black";
      const pBody = { mac, reason, remote, proto: (port && port.proto) || "", port: (port && port.port) || 0, permanent: true };
      const allowBtn = (label, text) => h("button", { perm: "allow_list", onclick: () => confirmRun(label + "?", text, "Allow", false, settle(() => change("/api/allow", pBody, () => {}))) }, label);
      const portOnly = mac && port && (reason === "wan" || reason === "lanport");
      if (portOnly) {
        const pt2 = port.proto + " " + port.port;
        buttons.push(allowBtn("Allow " + pt2 + " for " + name, reason === "wan" ? (name + " will accept connections on " + pt2 + " from the router side until you change it on the Ports page. Other devices are not affected.") : ("Devices on the LAN side may reach " + name + " on " + pt2 + " until you change it on the Ports page. Other devices are not affected.")));
        buttons.push(h("button", { perm: "admin", onclick: () => confirmRun("Block " + pt2 + " for " + name + "?", pt2 + " stays closed on " + name + " from the router side and the LAN side until you change it on the Ports page. Other devices are not affected.", "Block", true, settle(() => closePort(port))) }, "Block " + pt2 + " for " + name));
      } else if (mac && remote && (ALLOW_IP[reason] || reason === "devdeny")) {
        buttons.push(allowBtn("Allow " + remote + " for " + name, remote + " will be allowed for " + name + " only, until you take it off that device's allow list. Other devices are not affected."));
        buttons.push(h("button", { perm: ["block_list", "allow_list"], onclick: () => confirmRun("Block " + remote + " for " + name + "?", name + " can't reach " + remote + " until you take it off that device's block list. Other devices are not affected.", "Block", true, settle(() => blockForDevice(mac, remote))) }, "Block " + remote + " for " + name));
      } else if (reason === "mode" || reason === "lanonly") {
        buttons.push(h("a.btn", { perm: "firewall_view", href: "/firewall" }, "Change the Firewall Mode"));
      }

      if (r.kind === "alert" || r.kind === "block" || r.kind === "audit") buttons.push(h("button.quiet", handled, "Keep It Blocked"));
      if (mac) buttons.push(h("button.danger", { perm: "device_actions", onclick: () => confirmRun("Block " + name + "?", name + " loses all network access until you set it back on the Devices page.", "Block", true, () => change("/api/device", { mac, policy: "block" })) }, "Block " + name));
    } else if (r.kind === "audit") {
      says = r.text || (name + " would have been stopped.");
      buttons.push(h("button.quiet", handled, "Keep It Blocked"));
    } else if ((r.kind === "alert" || r.kind === "device") && !r.handled) {
      buttons.push(h("button", handled, "Mark Handled"));
      says = r.text || "This line still needs a look.";
    }
    const canQuiet = (r.kind === "alert" || r.kind === "block" || r.kind === "audit") && !!(remote || authIp || r.reason === "auth" || /Failed sign-in|wrong API key/.test(r.text || ""));
    if (r.quiet) buttons.push(h("button.quiet", { perm: "handle_alerts", onclick: () => change("/api/alert", { id: r.id, action: "hear" }) }, "Hear About This Again"));
    const shown = buttons.filter(Boolean);
    if (!shown.length) return null;
    return h("div.actbox", h("h4", "What to do about this"), says ? h("p", says) : null, h("div.acts", shown), canQuiet ? h("p.hint", "Allow, Block, Mark Handled and Keep It Blocked stop alerts for this device, address and port.") : null);
  }

  function alertPopup(r, closed) {
    const port = rowPort(r);
    const close = () => { hideBox(); closed(); };
    const facts = [
      ["What happened", r.text || blockWhat(r, r.kind === "audit")],
      ["Device", (r.label || r.device || "-") + (r.label && r.device && r.label !== r.device ? " (" + r.device + ")" : "")],
      r.remote ? ["Remote address", r.remote + (r.domain && r.domain !== r.remote ? " (" + r.domain + ")" : "")] : null,
      port ? ["Port", port.proto + " " + port.port] : null,
      ["Kind", r.kind],
      ["First seen", when(r.first)],
      ["Last seen", when(r.last)],
      ["Times", String(r.count || 1)],
      r.handled ? ["Status", "Handled"] : null,
    ].filter(Boolean);
    const acts = actPanel(r);
    showBox(
      h("h3", (r.kind === "alert" ? "Alert" : r.kind === "device" ? "Device" : "Blocked") + ": " + rowName(r)),
      h("dl.review", facts.flatMap(([k, v]) => [h("dt", k), h("dd", v)])),
      acts || h("p.mute", "There is nothing to change for this one."),
      h("div.acts", h("button.quiet", { onclick: close }, "Close")));
    const box = overlay.firstChild;
    if (box) {
      box.classList.add("big");
      box.addEventListener("click", (e) => { const b = e.target.closest(".actbox button, .actbox a"); if (b) close(); }, true);
    }
  }
  function log() {
    shell("Capture Log");
    const qp = new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search);
    let kind = qp.get("kind") || "", today = qp.has("today"), q = qp.get("q") || "", sort = qp.get("sort") || "new", from = qp.get("from") || "", to = qp.get("to") || "", limit = 200, total = 0;
    let focus = Number(qp.get("focus")) || 0, focused = false;
    const keepUrl = () => {
      const u = new URLSearchParams();
      if (kind) u.set("kind", kind);
      if (today) u.set("today", "1");
      if (q) u.set("q", q);
      if (sort !== "new") u.set("sort", sort);
      if (from) u.set("from", from);
      if (to) u.set("to", to);
      if (focus) u.set("focus", focus);
      const s = u.toString();
      if (window.__demoReplace) window.__demoReplace("/log" + (s ? "?" + s : ""));
    };
    const more = () => { if (limit < total) { limit += 200; refresh(); } };
    every(5000, async () => {
      keepUrl();
      const args = { kind: kind === "look" ? "look" : kind, q, sort, from, to, limit };
      if (today) args.today = 1;
      if (focus) args.focus = focus;
      const d = await api("/api/log?" + new URLSearchParams(args));
      statusBox(d.status);
      total = d.total;
      const chip = (k, label) => h("button.chip" + (kind === k ? ".on" : ""), { onclick: () => { kind = k; limit = 200; refresh(); } }, label);
      const date = (id, v, setv) => datePicker(id, v, (x) => { setv(x); limit = 200; refresh(); });
      const dlq = new URLSearchParams({ kind, from, to });
      if (q) dlq.set("q", q);
      if (today) dlq.set("today", "1");
      const dl = "/api/log.txt?" + dlq;
      const dlSize = d.download_bytes ? " (" + bytes(d.download_bytes) + ")" : "";
      render(
        header("Capture Log", d.status), pendingNote(d.status),
        h("div.body.one", grow(panel("Events",
          h("div.tools-row", searchBox("log-q", q, (v) => { q = v; limit = 200; refresh(); }), "From", date("log-from", from, (v) => { from = v; }), "to", date("log-to", to, (v) => { to = v; }),
            h("select", { "aria-label": "Sort events", onchange: (e) => { sort = e.target.value; refresh(); } }, [["new", "Newest First"], ["old", "Oldest First"], ["count", "Most Often"]].map(([k, t]) => h("option", { value: k, selected: k === sort }, t))),
            h("label.check", h("input", { type: "checkbox", checked: today, onchange: (e) => { today = e.target.checked; refresh(); } }), "Today Only"),
            h("a.btn.quiet", { id: "log-dl", href: dl }, (from || to || kind || q || today ? "Download These" : "Download All") + dlSize)),
          h("div.legend.key",
            h("span", h("b", "block"), " · stopped"),
            h("span", h("b", "audit"), " · would be stopped"),
            h("span", h("b", "alert"), " · worth a look"),
            h("span", h("b", "device"), " · new or changed")),
          h("div.chips", chip("look", "Needs a Look"), chip("", "All"), chip("block", "Blocked"), chip("device", "Devices"), chip("alert", "Alerts"), chip("audit", "Audit"), chip("dhcp", "DHCP"), chip("setting", "Settings"), chip("download", "Downloads")),
          scroller("log", more, table(["Last", "First", "Kind", "Device", "What", "Count#", ""], d.rows.flatMap((r) => {
            const openRow = () => {
              const port = rowPort(r);
              const facts = [
                ["Category", r.kind || "event"],
                ["Device", (r.label || r.device || "-") + (r.label && r.device && r.label !== r.device ? " (" + r.device + ")" : "")],
                r.remote ? ["Remote Address", r.remote + (r.domain && r.domain !== r.remote ? " (" + r.domain + ")" : "")] : null,
                port ? ["Port / Protocol", port.proto + " " + port.port] : null,
                ["First Seen", when(r.first)],
                ["Last Seen", when(r.last)],
                ["Count", String(r.count || 1)],
                r.handled ? ["Status", "Handled"] : null,
              ].filter(Boolean);
              const acts = actPanel(r);
              openDrawer("Log Entry Details", [
                h("div.panel", { style: "padding:12px" },
                  h("b", { style: "display:block;margin-bottom:6px;color:var(--strong)" }, rowName(r)),
                  h("div", blockWhat(r, r.kind === "audit"))),
                h("dl.review", facts.flatMap(([k, v]) => [h("dt", k), h("dd", v)])),
                acts || null,
                h("div.row", { style: "flex-wrap:wrap" },
                  r.device ? h("a.btn.small.quiet", { href: "/devices#" + r.device, onclick: () => closeDrawer() }, "Open Device") : null,
                  r.remote ? h("button.small.quiet", { type: "button", onclick: () => { closeDrawer(); q = r.remote; limit = 200; refresh(); } }, "Filter by " + r.remote) : null)
              ]);
            };
            return [h("tr.v3-clickable" + (r.id === focus ? ".sel" : ""), {
              "data-key": String(r.id),
              tabindex: "0",
              onclick: openRow,
              onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openRow(); } }
            }, h("td", when(r.last)), h("td.mute", when(r.first)), h("td", r.kind), h("td", r.label || r.device || "-"), h("td", blockWhat(r, r.kind === "audit")), h("td.num", r.count), h("td", r.handled ? h("span.pill.handled", "handled") : ""))];
          }), "All good, nothing to do.")),
          shownOf(d.rows.length, d.total, "lines. The same thing on the same day is one line with a count")))));
      if (focus && !focused) {
        focused = true;
        mainEl.querySelector("tr.sel")?.scrollIntoView({ block: "center" });
        const r = d.rows.find((x) => x.id === focus);
        if (r) alertPopup(r, () => { focus = 0; keepUrl(); });
      }
    });
  }

  function portPicker(ports, lan, wan, onpick, blink, lockWan, wan2) {
    const role = (n) => n === wan ? "wan" : wan2 !== undefined && n === wan2 ? "wan2" : lan.includes(n) ? "lan" : "off";
    const ROLES = wan2 !== undefined ? [["wan", "WAN"], ["wan2", "WAN 2"], ["lan", "LAN"], ["off", "Not used"]] : [["wan", "WAN"], ["lan", "LAN"], ["off", "Not used"]];
    return h("div.ports", ports.map((p) => h("div.portrow" + (p.here ? ".here" : ""),
      h("div", h("b", p.name), h("div." + (p.link ? "ok" : "mute"), p.link ? "● cable in" : "○ no cable")),
      h("div.mute",
        p.here ? h("span.pill.here", "You are here") : null, p.here ? " " : null,
        [p.link && p.speed ? p.speed + " now" : null, p.max_speed ? "up to " + p.max_speed : null, p.bus || null].filter(Boolean).join(" · ") || null, h("br"),
        p.ips.length ? p.ips.join(", ") : p.master ? "in bridge " + p.master + (bridgeIps && bridgeIps.length ? " (" + bridgeIps.join(", ") + ")" : "") : "no address", " · ", p.mac || "",
        blink && p.no_blink ? h("div.hint", p.no_blink) : null),
      h("div.acts",
        h("div.seg", ROLES.map(([k, t]) => h("button" + (role(p.name) === k ? ".on" : ""), { disabled: lockWan && (k === "wan" || p.name === wan) && role(p.name) !== k, onclick: () => onpick(p.name, k) }, t))),
        blink ? h("button.small.quiet", { disabled: !!p.no_blink || p.blinking, title: p.no_blink || "Flash this port's lights for 5 seconds", onclick: () => blink(p.name) }, p.blinking ? "Blinking…" : "Blink") : null))));
  }
  function pickRole(sel, name, role) {
    sel.lan = sel.lan.filter((x) => x !== name);
    if (sel.wan === name) sel.wan = "";
    if (sel.wan2 === name) sel.wan2 = "";
    if (role === "wan") sel.wan = name;
    if (role === "wan2") sel.wan2 = name;
    if (role === "lan") sel.lan.push(name);
  }
  function geoPanel(g) {
    let body;
    if (g.on && (g.phase === 1 || g.phase === 2)) {
      body = [geoProgress(g)];
    } else {
      body = [h("p", "The free DB-IP City Lite database puts connections on the map and makes country blocking possible. It's about " + g.size_note.replace(/^about /, "") + ", is never downloaded unless you turn this on, and updates once a month."),
        g.loaded ? h("p.ok", "Loaded: " + g.month + (g.fetched_at ? " (fetched " + when(g.fetched_at) + ")" : "")) : null,
        g.on && g.error ? geoFailed(g) : null,
        g.on && g.error && !g.loaded ? geoRetry() : null, " ",
        h("div.row.same",
          g.on && g.loaded ? h("button.quiet", { perm: "admin", title: "Download the latest database now instead of waiting for the monthly update.", onclick: () => change("/api/settings", { action: "geo_update" }) }, "Update now") : null,
          h("button" + (g.on ? ".danger" : ""), { onclick: () => change("/api/settings", { action: "geo", on: !g.on }) }, g.on ? "Turn off" : "Turn on and download"))];
    }
    return panel("Location database", null, body, h("div.attr", "Source ", g.source));
  }

  let helpBundle = null, helpQ = "", helpTab = "getting-started";
  function mdInline(s) {
    s = String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/(^|[^*])\*([^*]+)\*(?![*])/g, "$1<em>$2</em>");
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
    return s;
  }
  function mdToHtml(md) {
    const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0, inCode = false, code = [], inUl = false, inOl = false, inSub = false, table = [];
    const closeSub = () => { if (inSub) { out.push("</ul></li>"); inSub = false; } };
    const closeLists = () => { closeSub(); if (inUl) { out.push("</ul>"); inUl = false; } if (inOl) { out.push("</ol>"); inOl = false; } };
    const flushTable = () => {
      if (!table.length) return;
      out.push('<table class="help-table">');
      table.forEach((row, ri) => {
        if (ri === 1 && row.every((c) => /^:?-{3,}:?$/.test(c.trim()))) return;
        const tag = ri === 0 ? "th" : "td";
        out.push("<tr>" + row.map((c) => "<" + tag + ">" + mdInline(c.trim()) + "</" + tag + ">").join("") + "</tr>");
      });
      out.push("</table>");
      table = [];
    };
    while (i < lines.length) {
      const line = lines[i];
      if (line.startsWith("```")) {
        closeLists(); flushTable();
        if (inCode) { out.push('<pre class="help-pre"><code>' + code.join("\n").replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</code></pre>"); code = []; inCode = false; }
        else inCode = true;
        i++; continue;
      }
      if (inCode) { code.push(line); i++; continue; }
      if (/^\|.+\|$/.test(line.trim())) {
        closeLists();
        table.push(line.trim().replace(/^\||\|$/g, "").split("|"));
        i++; continue;
      }
      if (table.length) flushTable();
      if (!line.trim()) { closeLists(); i++; continue; }
      if (line.startsWith("# ")) { closeLists(); out.push("<h1>" + mdInline(line.slice(2).trim()) + "</h1>"); i++; continue; }
      if (line.startsWith("## ")) { closeLists(); out.push("<h2>" + mdInline(line.slice(3).trim()) + "</h2>"); i++; continue; }
      if (line.startsWith("### ")) { closeLists(); out.push("<h3>" + mdInline(line.slice(4).trim()) + "</h3>"); i++; continue; }
      const sub = line.match(/^\s{2,}[-*]\s+(.*)$/);
      if (sub && (inUl || inOl)) {
        if (!inSub) { const last = out.pop(); out.push(last.replace(/<\/li>$/, "")); out.push("<ul>"); inSub = true; }
        out.push("<li>" + mdInline(sub[1]) + "</li>"); i++; continue;
      }
      closeSub();
      const om = line.match(/^(\d+)\.\s+(.*)$/);
      if (om) { if (inUl) { out.push("</ul>"); inUl = false; } if (!inOl) { out.push("<ol>"); inOl = true; } out.push("<li>" + mdInline(om[2]) + "</li>"); i++; continue; }
      if (/^[-*]\s+/.test(line)) { if (inOl) { out.push("</ol>"); inOl = false; } if (!inUl) { out.push("<ul>"); inUl = true; } out.push("<li>" + mdInline(line.replace(/^[-*]\s+/, "")) + "</li>"); i++; continue; }
      closeLists();
      out.push("<p>" + mdInline(line.trim()) + "</p>");
      i++;
    }
    closeLists(); flushTable();
    if (inCode) out.push('<pre class="help-pre"><code>' + code.join("\n").replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</code></pre>");
    return out.join("\n");
  }
  function highlightHtml(htmlStr, q) {
    if (!q) return htmlStr;
    const esc = q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    try {
      return htmlStr.replace(/(<[^>]+>)|([^<]+)/g, (m, tag, text) => {
        if (tag) return tag;
        const re = new RegExp("(" + esc + ")", "ig");
        return text.split(/(&(?:[a-z]+|#\d+);)/i).map((part, i) => i % 2 ? part : part.replace(re, '<mark class="help-hit">$1</mark>')).join("");
      });
    } catch (e) { return htmlStr; }
  }
  async function loadHelp() {
    if (helpBundle) return helpBundle;
    const r = await fetch("./s/help/bundle.json", { cache: "no-store" });
    if (!r.ok) throw new Error("Couldn't load Help.");
    helpBundle = await r.json();
    return helpBundle;
  }

  function updatesPage() {
    every(2000, async () => {
      const d = await settingsOrStatus();
      const st = d.status || {};
      statusBox(st);
      let u;
      try { u = await api("/api/updates"); } catch (e) {
        render(header("Settings · Updates", st), h("p.notice", e.message || String(e)));
        return;
      }
      if (u.pending) { try { await api("/api/updates/ack", {}); u.pending = null; } catch (e) {} }
      const prog = u.progress || {};
      const whenChecked = u.last_checked ? when(u.last_checked) : "Never";
      const fmtLocalDate = (iso) => {
        if (!iso) return "—";
        const dt = new Date(iso);
        return isNaN(dt.getTime()) ? String(iso).slice(0, 10) : dt.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
      };
      const pub = fmtLocalDate(u.published_at);
      const err = u.error || (prog.phase === "Failed" ? prog.error : "") || "";
      const busy = !!prog.busy;
      const canInstall = u.newer && !busy && u.latest;
      const checkBtn = h("button", {
        perm: "updates_check",
        disabled: busy,
        onclick: async () => {
          try {
            await api("/api/updates/check", {});
            refresh();
          } catch (e) { showBox(h("h3", "Check Failed"), h("p", e.message || String(e)), h("div.acts", h("button", { onclick: hideBox }, "Close"))); }
        }
      }, "Check Now");
      const installBtn = (getLayout() === "v3" && (!u.newer || !u.latest)) ? null : h("button", {
        perm: "admin",
        disabled: !canInstall,
        onclick: () => updateInstallAsk(u)
      }, "Install Update");
      const rollBtn = (getLayout() === "v3" && !u.previous) ? null : h("button.quiet", {
        perm: "admin",
        disabled: !u.previous || busy,
        title: u.previous ? "" : "No earlier version kept",
        onclick: () => rollbackAsk({ previous: u.previous, current: u.current, lost: (d.release && d.release.lost) || [], schema_differs: !!(d.release && d.release.schema_differs) })
      }, "Roll Back To Previous Version");
      const notes = (u.notes || "").trim();
      let cachedNotes = [];
      try { cachedNotes = JSON.parse(localStorage.getItem("foilgw_recent_notes") || "[]"); } catch (e) { cachedNotes = []; }
      const freshNotes = Array.isArray(u.recent_notes) && u.recent_notes.length
        ? u.recent_notes.slice(0, 3)
        : (notes || u.latest ? [{ version: u.latest || "", published_at: u.published_at || "", notes }] : []);
      if (freshNotes.length) {
        try { localStorage.setItem("foilgw_recent_notes", JSON.stringify(freshNotes.slice(0, 3))); } catch (e) {}
      }
      const recentRaw = freshNotes.length ? freshNotes : (Array.isArray(cachedNotes) ? cachedNotes.slice(0, 3) : []);
      const recent = recentRaw.filter((r) => r && (r.version || (r.notes || "").trim()));
      const notesPill = recent.length > 1
        ? h("span.mute", "Last " + recent.length + " builds")
        : (u.latest ? h("span.mute", u.latest) : null);
      const notesBody = recent.length
        ? h("div", { "data-k": "rn-list" }, recent.map((r, i) => {
            const body = (r.notes || "").trim();
            const dt = r.published_at ? fmtLocalDate(r.published_at) : "";
            const ver = r.version ? (String(r.version).startsWith("v") ? r.version : "v" + r.version) : "Release";
            return h("div", {
              "data-k": "rn-" + (r.version || i),
              style: i > 0 ? "margin-top:12px;padding-top:12px;border-top:1px solid var(--line)" : ""
            },
              h("div.kv-row", { style: "margin-bottom:4px" }, h("b", ver), dt ? h("span.mute", dt) : null),
              body ? h("pre.help-pre", { style: "white-space:pre-wrap;max-height:none;margin:0" }, body)
                : h("p.hint", { style: "margin:0" }, "No release notes."));
          }))
        : h("p.empty", "Check Now to load the latest release notes.");
      render(
        header("Settings · Updates", st),
        h("div.body.two",
          h("div.col", { "data-k": "upd-main" },
            panel("Updates", (() => {
              const failed = !!err || u.check_ok === false;
              const never = !u.last_checked && !err;
              const label = failed ? (never ? "Not Checked Yet" : "Check Failed") : u.newer ? "Update Available" : "Up To Date";
              return h("span.pill." + (failed ? (never ? "warn" : "bad") : u.newer ? "ok" : ""), { id: "updates-status-pill" }, label);
            })(),
              h("div.stat-grid",
                h("div.kv-row", h("span.mute", "Current Version"), h("span", u.current || "—")),
                h("div.kv-row", h("span.mute", "Latest Version"), h("span", u.latest || "—")),
                h("div.kv-row", h("span.mute", "Release Date"), h("span", pub)),
                h("div.kv-row", h("span.mute", "Last Checked"), h("span", whenChecked)),
                u.previous ? h("div.kv-row", h("span.mute", "Previous Version"), h("span", u.previous)) : null),
              err ? h("div.v3-err-box", h("span", "Update check failed: " + err), h("button.small", { perm: "updates_check", type: "button", onclick: () => api("/api/updates/check", {}).then(() => refresh()).catch(() => refresh()) }, "Retry")) : null,
              prog.phase && prog.phase !== "Idle" ? h("p.hint", h("b", prog.phase + (prog.detail ? " — " : "")), prog.detail || "") : null,
              u.pending ? h("p.notice", "This update is waiting to be kept. Stay on this page so FoilGateway knows it came back; if nobody signs in within 10 minutes of the update, the previous version comes back.") : null,
              h("div.row.same", { style: "margin-top:12px;gap:8px;flex-wrap:wrap" }, checkBtn, installBtn, rollBtn))),
          h("div.col", { "data-k": "upd-notes" },
            grow(panel("Release Notes", notesPill, notesBody)),
            panel("About Updates", null,
              h("p.hint", "FoilGateway checks GitHub Releases shortly after it starts, every hour after that, and when you tap Check Now. If a check fails it tries again sooner. Installs only when you ask. After Install Update, the previous version is kept for Roll Back To Previous Version. If nobody signs in within 10 minutes after the restart (for example because the new version can't start), the previous version is put back automatically.")))));
    });
  }
  function updateInstallAsk(u) {
    const err = h("div.err");
    const go = h("button", { onclick: async () => {
      go.disabled = true;
      try {
        await api("/api/updates/install", {});
        const line = h("p.hint", "Starting…");
        showBox(h("h3", "Installing Update"), line, h("p.hint", "Do not close this page."));
        const t0 = Date.now();
        for (;;) {
          await new Promise((r) => setTimeout(r, 800));
          let p = {};
          try { p = await api("/api/updates/progress"); } catch (e) {   p = { phase: "Restarting" }; }
          line.textContent = (p.phase || "") + (p.detail ? " — " + p.detail : "") + (p.error ? " — " + p.error : "");
          if (p.phase === "Failed" || p.error) {
            err.textContent = p.error || "Update failed.";
            showBox(h("h3", "Update Failed"), h("p", err.textContent), h("div.acts", h("button", { onclick: hideBox }, "Close")));
            return;
          }
          if (p.phase === "Restarting" || Date.now() - t0 > 30 * 60 * 1000) {
            restartWait("Updating to " + u.latest);
            return;
          }
        }
      } catch (e) {
        err.textContent = e.message || String(e);
        go.disabled = false;
      }
    } }, "Install Update");
    showBox(h("h3", "Install FoilGateway " + u.latest + "?"),
      h("p", "Updates from " + u.current + " to " + u.latest + ". The gateway restarts."),
      h("ul.warn",
        h("li", "Every device behind the gateway loses the internet for a few seconds."),
        h("li", "Everyone signed in to this page has to sign in again."),
        h("li", "The current version is kept so you can roll back."),
        h("li", h("b", "Sign in again within 10 minutes after the restart. "), "If nobody does (for example because the new version can't start), FoilGateway puts the previous version back.")),
      err,
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
  }

  function helpPage() {
    every(0, async () => {
      const d = await settingsOrStatus();
      const st = d.status || {};
      statusBox(st);
      let bundle;
      try { bundle = await loadHelp(); } catch (e) {
        render(header("Settings · Help", st), h("p.notice", e.message || String(e)));
        return;
      }
      const chapters = bundle.chapters || [];
      if (!chapters.some((c) => c.id === helpTab)) helpTab = (chapters[0] && chapters[0].id) || "getting-started";
      const q = (helpQ || "").trim().toLowerCase();
      const matches = !q ? chapters : chapters.filter((c) => (c.title + " " + (c.search || c.markdown || "")).toLowerCase().includes(q));
      const active = matches.find((c) => c.id === helpTab) || matches[0] || null;
      if (active) helpTab = active.id;
      const tabs = h("div.help-tabs", { "data-ref": "", role: "tablist" },
        matches.length ? matches.map((c) => h("button.help-tab" + (c.id === helpTab ? ".on" : ""), {
          type: "button", role: "tab", "aria-selected": String(c.id === helpTab),
          onclick: () => { helpTab = c.id; refresh(); }
        }, c.title)) : h("p.empty", "No matches."));
      const bodyHtml = active ? highlightHtml(mdToHtml(active.markdown), q) : "";
      const article = h("article.help-article", { "data-k": "help-body" });
      article.innerHTML = bodyHtml || '<p class="empty">No matches.</p>';
      const tools = h("div.help-tools",
        searchBox("help-q", helpQ, (v) => { helpQ = v; refresh(); }, "Search Help"),
        h("a.btn.quiet", { href: "./s/manual.html", download: "foilgateway-manual.html" }, "Download Manual"));
      render(
        header("Settings · Help", st), updateNote(st),
        h("p.hint", "Copyright (C) 2026 iBGeek · Manual matches this build."),
        h("div.body.one", grow(panel("Help", tools, h("div.help-layout", tabs, h("div.help-scroll.fillin", { "data-k": "help-scroll" }, article))))));
    });
  }
  function githubStarNote() {
    return h("p.hint", { "data-k": "github-star-note" },
      "If FoilGateway has made your home or office network safer or easier to manage, a star on GitHub is appreciated. It helps the project stay visible so more people can benefit from it, and it motivates ongoing updates and hardening improvements. Thanks for checking it out! ",
      h("a", { href: "https://github.com/iBgeek/FoilGateway-Network", target: "_blank", rel: "noopener noreferrer" }, "Star on GitHub"));
  }
  function aboutPage() {
    every(0, async () => {
      const d = await settingsOrStatus();
      const s = d.status || {};
      statusBox(s);
      let license = "";
      try {
        const r = await fetch("./s/LICENSE", { cache: "no-store" });
        if (r.ok) license = await r.text();
      } catch (e) {}
      const kv = (label, val) => h("div.kv-row", h("span.mute", label), h("span", val || h("span.mute", "—")));
      render(
        header("Settings · About", s), updateNote(s),
        h("div.body.two",
          h("div.col", { "data-k": "about-l" },
            panel("FoilGateway Network", h("div.row",
              h("a.btn.quiet", { href: "./s/manual.html", download: "foilgateway-manual.html" }, "Download Manual"),
              h("a.btn.quiet", { href: "https://github.com/iBgeek/FoilGateway-Network", target: "_blank", rel: "noopener" }, "Star on GitHub")),
              h("div.stat-grid",
                kv("Product", "FoilGateway Network"),
                kv("Version", s.version || d.release && d.release.current || ""),
                kv("OS", s.os || ""),
                kv("Architecture", s.arch || ""),
                kv("Board", s.board || ""),
                kv("Host", s.host || "")),
              h("p.hint", dualUp(s)),
              h("p.hint", "Copyright (C) 2026 iBGeek. For commercial licensing, contact iBGeek."),
              h("p.hint", h("a", { href: "https://github.com/iBgeek/FoilGateway-Network/discussions/1", target: "_blank", rel: "noopener" }, "Support")),
              githubStarNote())),
          h("div.col", { "data-k": "about-r" },
            grow(panel("Software License", null,
              h("pre.help-pre.license", { "data-k": "license" }, license || "License text unavailable."))))));
    });
  }

  function speedTestPanel() {
    let state = null, polling = false, next = null, actionError = "";
    const action = h("button", { id: "speed-test-action", onclick: async () => {
      action.disabled = true;
      actionError = "";
      try { await api("/api/speed-test", { action: state && state.running ? "cancel" : "run" }); }
      catch (e) { actionError = e.message; message.textContent = actionError; }
      finally { action.disabled = false; clearTimeout(next); await poll(); }
    } }, "Run speed test");
    action.hidden = !can("speed_run");
    const values = h("div.row", { style: "justify-content:space-between;gap:16px;margin:12px 0" });
    const message = h("p.hint", { style: "margin-bottom:0", "aria-live": "polite" }, "Loading test status…");
    const progress = h("progress", { max: 100, value: 0, hidden: true, style: "width:100%;accent-color:var(--blue)" });
    const root = panel("Internet speed test", action,
      h("p.hint", "Tests gateway internet, not client Wi-Fi; uses up to 80 MiB and may slow other traffic."), values, progress, message);
    root.id = "internet-speed-test";
    root.setAttribute("data-ref", "");
    const metric = (name, number, unit) => h("div", h("span.mute", name), h("div", { style: "font-size:var(--fs-value);font-weight:var(--fw-bold);color:var(--strong)" }, number, h("span", { style: "font-size:var(--fs-body)" }, " " + unit)));
    async function poll() {
      if (!root.isConnected || polling) return;
      polling = true;
      try {
        const v = await api("/api/speed-test");
        if (!root.isConnected) return;
        state = v;
        action.textContent = v.running ? "Cancel" : "Run speed test";
        action.className = v.running ? "quiet" : "";
        action.disabled = v.state === "cancelling";
        progress.hidden = !v.running;
        progress.value = v.progress;
        const r = v.running ? null : v.last;
        values.replaceChildren(metric("Download", r ? r.download_mbps.toFixed(1) : "—", "Mbps"), metric("Upload", r ? r.upload_mbps.toFixed(1) : "—", "Mbps"), metric("HTTP response latency", r ? r.latency_ms.toFixed(0) : "—", "ms"));
        let text = v.running ? (v.state === "cancelling" ? "Cancelling…" : v.phase + " · " + v.progress + "% · " + v.elapsed_secs + " s")
          : v.state === "failed" ? "Test failed: " + v.error
          : v.state === "cancelled" ? "Test cancelled. No partial result saved."
          : v.last ? "Last run: " + when(v.last.at) : "Not run yet.";
        if (v.last && (v.state === "failed" || v.state === "cancelled")) text += " Last completed result: " + when(v.last.at) + ".";
        message.textContent = actionError || text;
      } catch (e) { if (root.isConnected) message.textContent = "Cannot read speed-test status: " + e.message; }
      finally { polling = false; if (root.isConnected) next = setTimeout(poll, state && state.running ? 500 : 5000); }
    }
    next = setTimeout(poll, 0);
    return root;
  }

  const yesMark = () => h("span.ok", "✓");
  const noMark = () => h("span.mute", "-");
  const dayOf = (t) => t ? fmtDate(local(t)) : "";
  function copyText(input, btn) {
    const done = () => { btn.textContent = "Copied"; };
    input.select();
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(input.value).then(done, () => { document.execCommand("copy"); done(); });
    else { document.execCommand("copy"); done(); }
  }
  function copyNowBox(title, text, value) {
    const input = h("textarea.copyval", { readonly: true, rows: 1, spellcheck: false }, value);
    const copy = h("button", { onclick: () => copyText(input, copy) }, "Copy");
    showBox(h("h3", title), h("p", text), h("div.row", input, copy), h("div.acts", h("button", { onclick: () => { hideBox(); refresh(); } }, "Done")));
    const fit = () => { input.style.height = "auto"; input.style.height = input.scrollHeight + 2 + "px"; };
    fit();
    new ResizeObserver(fit).observe(overlay.firstChild);
    input.focus(); input.select();
  }
  function keyBox(key) {
    copyNowBox("Copy the Key Now", "This is the only time the whole key is shown. Paste it where the API will be used, such as Home Assistant or your own script.", key);
  }
  function usersPage() {
    let errText = "";
    every(5000, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/users")]);
      statusBox(st);
      const users = d.users.map((u) => h("tr", { "data-key": u.name },
        h("td", u.name, u.name === d.me ? [" ", h("span.mute", "(you)")] : null),
        h("td", h("span.pill." + (u.role === "admin" ? "trusted" : "normal"), u.role === "admin" ? "Admin" : "Custom")),
        h("td", u.web ? yesMark() : noMark()), h("td", u.api ? yesMark() : noMark()),
        h("td.num", h("button.small.quiet", { onclick: () => userEdit(d, u) }, "Edit"),
          u.name === d.me ? null : [" ", h("button.small.danger", { onclick: () => ask("Remove " + u.name + "?", "Their sign-ins end and their API key stops working at once.", "Remove", () => userPost({ action: "remove", name: u.name })) }, "Remove")])));
      const sessions = d.sessions.map((x) => h("tr", { "data-key": x.id },
        h("td", x.user), h("td", x.ip), h("td", when(x.started)),
        h("td.num", h("button.small.quiet", { onclick: () => userPost({ action: "end_session", id: x.id }) }, "Sign out"))));
      const keys = d.users.filter((u) => u.has_key).map((u) => h("tr", { "data-key": u.name },
        h("td", u.name), h("td", u.key_hint), h("td", u.key_used ? when(u.key_used) : "never"), h("td", u.key_from || h("span.mute", "-")),
        h("td.num", h("button.small.danger", { onclick: () => ask("Revoke the key for " + u.name + "?", "Anything using this key stops working at once.", "Revoke", () => userPost({ action: "revoke_key", name: u.name })) }, "Revoke"))));
      render(
        header("Settings · Users", st), pendingNote(st), errText ? h("p.err", errText) : null,
        h("div.body.two",
          h("div.col", { "data-k": "users-l" },
            panel("Users", h("button", { onclick: () => userEdit(d, null) }, "Add User"),
              table(["Name", "Type", "Web", "API", "#"], users, "No users."),
              h("p.hint", "Admins can do everything. Custom users can only do what you tick for them. Each user can sign in on this page, use the API with a key, or both.")),
            grow(panel("Your Password", null,
              h("p.hint", "Changing it asks for your current password and the new one twice, and signs you out everywhere else."),
              h("div.row", h("button", { onclick: () => passwordBox() }, "Change Your Password"))))),
          h("div.col", { "data-k": "users-r" },
            panel("Signed In", null, table(["User", "From", "Since", "#"], sessions, "Nobody is signed in.")),
            grow(panel("API Keys", null,
              table(["User", "Key", "Last used", "From", "#"], keys, "No API keys yet. Edit a user and turn on Use the API with a key."),
              h("p.hint", "Every key has the same access: it can read everything and change protection settings, but never users, keys, passwords, certificates, backups, updates, restart or setup. A key works until it's revoked or its user is removed. Send it in the Authorization header as ", h("b", "Bearer fgk_…")),
              h("div.row", { style: "margin-top:8px" }, h("a.btn.quiet", { href: "/settings/api" }, "Open the API Reference")))))));
      async function userPost(body) {
        errText = "";
        try { await api("/api/users", body); refresh(); return true; }
        catch (e) { errText = e.message; refresh(); return false; }
      }
    });
  }
  function userEdit(d, u) {
    const isNew = !u;
    u = u || { name: "", role: "custom", perms: [], web: false, api: true, has_password: false, has_key: false };
    let role = u.role;
    const err = h("p.err");
    const name = h("input", { id: "ue-name", value: u.name, autocomplete: "off" });
    const web = h("input", { type: "checkbox", checked: u.web });
    const apiOn = h("input", { type: "checkbox", checked: u.api });
    const pw = h("input", { id: "ue-pw", type: "password", autocomplete: "new-password", placeholder: u.has_password ? "Leave empty to keep the current one" : "10 or more characters", disabled: !u.web });
    const pwWrap = h("div", { hidden: getLayout() === "v3" && !u.web }, h("label", { for: "ue-pw" }, "Password (for signing in on this page)"), pw);
    web.addEventListener("change", () => { pw.disabled = !web.checked; if (getLayout() === "v3") pwWrap.hidden = !web.checked; });
    const segBtn = (k, t) => h("button" + (role === k ? ".on.isOn" : ""), { type: "button", "data-role": k, onclick: (e) => {
      role = k;
      seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b === e.currentTarget));
      seg.querySelectorAll("button").forEach((b) => b.classList.toggle("isOn", b === e.currentTarget));
      lockViews();
    } }, t);
    const seg = h("div.seg", segBtn("admin", "Admin"), segBtn("custom", "Custom"));
    const chk = (p) => h("label.check", h("input", { type: "checkbox", value: p.id, checked: u.perms.includes(p.id), disabled: role === "admin" }), " " + p.label);
    const group = (g) => [h("h4", g), d.perms.filter((p) => p.group === g).map(chk)];
    const permBox = h("div", group("Monitoring"), group("Actions"));
    const lockViews = () => {
      const box = (id) => permBox.querySelector('input[value="' + id + '"]');
      if (getLayout() === "v3") permBox.hidden = role === "admin";
      permBox.querySelectorAll("input").forEach((i) => { i.disabled = role === "admin"; i.parentNode.title = ""; });
      if (role === "admin") return;
      (d.implies || []).forEach(([a, v]) => {
        const ai = box(a), vi = box(v);
        if (ai && vi && ai.checked) { vi.checked = true; vi.disabled = true; vi.parentNode.title = "Needed by another ticked permission"; }
      });
    };
    permBox.addEventListener("change", lockViews);
    lockViews();
    const keyLine = isNew ? h("div.row", h("span.mute", "A key is made when you save."))
      : h("div.row", h("span.mute", u.has_key ? u.key_hint + ", made " + dayOf(u.key_made) : "No key yet"));
    const keyAsk = (text, label, go) => {
      const back = () => keyBtns.replaceChildren(...keyBtnKids());
      keyBtns.replaceChildren(h("span.notice", text), h("button.small.quiet", { type: "button", onclick: back }, "Cancel"),
        h("button.small.danger", { type: "button", onclick: async () => { err.textContent = ""; try { await go(); } catch (e) { err.textContent = e.message; back(); } } }, label));
    };
    const keyBtnKids = () => [
      h("button.small.quiet", { type: "button", onclick: () => keyAsk(u.has_key ? "Replace " + u.name + "'s key? Anything using the old key stops working now." : "Make a key for " + u.name + "?", u.has_key ? "Replace Key" : "Make Key",
        async () => { const r = await api("/api/users", { action: "new_key", name: u.name }); keyBox(r.key); }) }, "New Key"),
      u.has_key ? h("button.small.danger", { type: "button", onclick: () => keyAsk("Revoke the key for " + u.name + "? Anything using this key stops working at once.", "Revoke",
        async () => { await api("/api/users", { action: "revoke_key", name: u.name }); hideBox(); refresh(); }) }, "Revoke") : null].filter(Boolean);
    const keyBtns = isNew ? null : h("div.row", { style: "margin-top:6px" }, keyBtnKids());
    const save = h("button", { onclick: async () => {
      err.textContent = "";
      const perms = [...permBox.querySelectorAll("input:checked")].map((i) => i.value);
      const body = { action: "save", old_name: isNew ? "" : u.name, name: name.value.trim(), role, perms: role === "admin" ? [] : perms, web: web.checked, api: apiOn.checked, password: web.checked ? pw.value : "" };
      try {
        await api("/api/users", body);
        if (isNew && apiOn.checked) { const r = await api("/api/users", { action: "new_key", name: body.name }); keyBox(r.key); return; }
        hideBox(); refresh();
      } catch (e) { err.textContent = e.message; }
    } }, "Save");
    showBox(h("h3", isNew ? "Add User" : "Edit User: " + u.name),
      h("div.grid2",
        h("div",
          h("h4", "Who"), h("label", { for: "ue-name" }, "Name"), name,
          h("label", "Type"), seg,
          h("h4", "How This User Gets In"),
          h("label.check", web, " Sign in on this page"), h("label.check", apiOn, " Use the API with a key"),
          pwWrap,
          h("label", "API key"), keyLine, keyBtns),
        permBox),
      h("p.hint", "Firewall mode, ports, settings, updates, backup, certificates and users stay with admins."),
      err,
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), save));
    overlay.firstChild.classList.add("wide");
  }

  const EVENT_TEXT = {
    new_device: ["New device on the network", "A device that hasn't been seen before."],
    look: ["Needs a look", "Alerts the gateway thinks you should check: threats, scans, bursts."],
    blocked: ["Blocked connections", "Every stopped connection. This can be many per minute."],
    audit: ["Audit (would have been blocked)", ""],
    settings: ["Settings changed", "Who changed what, and whether it was kept."],
    update: ["Update available", ""],
    started: ["Gateway started", "After a restart or power loss."],
    signins: ["Sign-ins", "Each successful sign-in on the settings page, with who and from where. Off unless ticked."],
  };
  function plainOverInternet(u) {
    const m = /^http:\/\/(\[[^\]]*\]|[^/:?#]*)/i.exec((u || "").trim());
    if (!m || !m[1]) return false;
    const host = m[1].replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
    const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
    if (v4) {
      const [a, b] = [+v4[1], +v4[2]];
      return !(a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
    }
    if (host.includes(":")) return !(/^(fc|fd|fe8|fe9|fea|feb)/.test(host) || host === "::1");
    if (!host.includes(".")) return false;
    return !/\.(local|lan|home\.arpa|internal|localhost)$/.test(host);
  }
  const shortWhen = (t) => {
    if (!t) return "never";
    const today = local(Math.floor(Date.now() / 1000)).toISOString().slice(0, 10);
    return local(t).toISOString().slice(0, 10) === today ? fmtTime(local(t)) : when(t);
  };

  const hostOf = (u) => { try { return new URL(u).host; } catch (e) { return u; } };
  function sendResult(r) {
    const cell = (cls, word) => h("span.s-res." + cls, word);
    if (r.result === "delivered") return r.tries > 1 ? cell("warn", "Retried, delivered " + shortWhen(r.done_at)) : cell("ok", "Delivered");
    if (r.result === "retrying") return cell("warn", "Retrying", r.error);
    if (r.result === "failed") return cell("bad", "Not delivered", r.error);
    return cell("bad", "Dropped", r.error);
  }
  function sendLines(what, events) {
    const full = shortIp6(what);
    const ev = (events || []).find((e) => full.startsWith(e.title + ": ")) || null;
    if (!ev) return [full, "", full];
    let rest = full.slice(ev.title.length + 2), sum = ev.title, more = "";
    const grouped = rest.match(/^(\d+) more like this in 5 minutes\. Latest: ([\s\S]*)$/);
    if (grouped) { more = (Number(grouped[1]) + 1) + " in 5 min"; rest = grouped[2]; }
    let who = "", det = rest;
    const blocked = ev.id === "blocked" && rest.match(/^(.+?) to (.+): ([^:]+)$/);
    const look = !blocked && rest.match(/^([^:]+): ([\s\S]+)$/);
    if (blocked) { who = blocked[1]; det = "To " + blocked[2] + ": " + blocked[3]; }
    else if (look && (ev.id === "look" || ev.id === "new_device")) { who = look[1]; det = look[2]; }
    det = det
      .replace(/^TCP attempts (to|from) (\d+) different addresses on port (\d+) were refused or unanswered within 60 seconds \(.*\)\.?$/, (m, dir, n, port) => dir === "to" ? "Tried port " + port + " on " + n + " addresses in 60 seconds; none answered" : n + " addresses tried port " + port + " in 60 seconds; none answered")
      .replace(/^too many new connections (to|from) (.+) to check one by one \((\d+) at once, possibly a scan\)\.?$/, (m, dir, remote, n) => n + " new connections " + dir + " " + remote + " at once, possibly a scan")
      .replace(/^(\d+) distinct TCP destination ports (to|from) (.+) in 60 seconds\.?$/, (m, n, dir, remote) => n + " different TCP ports " + dir + " " + remote + " in 60 seconds")
      .replace(/^(\d+) TCP attempts (to|from) (.+) were refused or had no SYN-ACK within 10 seconds\.?$/, (m, n, dir, remote) => n + " TCP attempts " + dir + " " + remote + " got no answer in 10 seconds");
    const nb = (t) => t.replace(/-/g, "\u2011");
    return [nb(sum + (who ? ": " + who : "")), nb(det), full, more];
  }
  function shortIp6(text) {
    return String(text || "").replace(/\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}\b/gi, (a) => {
      const g = a.split(":").map((x) => x.replace(/^0+(?=.)/, "").toLowerCase());
      let best = -1, len = 0;
      for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && g[j] === "0") j++; if (j - i > len && j - i > 1) { best = i; len = j - i; } }
      if (best < 0) return g.join(":");
      return g.slice(0, best).join(":") + "::" + g.slice(best + len).join(":");
    });
  }
  function storagePage() {
    let errText = "";
    const where = { drive: "on the USB drive", builtin: "on built-in storage", ram: "in memory, which is cleared at restart" };
    const pbar = (pct) => h("div.pbar", { role: "progressbar", "aria-valuenow": pct || 0, "aria-valuemin": 0, "aria-valuemax": 100 }, h("span", { style: "width:" + Math.max(0, Math.min(100, pct || 0)) + "%" }));
    const size = (n) => { n = Number(n) || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i]; };
    const facts = (x) => [size(x.size), x.fs || "not formatted", x.conn].filter(Boolean).flatMap((t, i) => i ? [" · ", h("span.nowrap", t)] : [h("span.nowrap", t)]);
    const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    let draft = null;
    let snaps = [], snapErr = "", snapMsg = "";
    every(5000, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/storage")]);
      try { snaps = (await api("/api/snapshots")).snapshots || []; snapErr = ""; } catch (e) { snapErr = e.message || String(e); }
      statusBox(st);
      const post = async (body) => { errText = ""; try { await api("/api/storage", body); } catch (e) { errText = e.message; } refresh(); };
      const D = d.drive || {}, dest = d.dest || {};
      const nowLine = () => h("p.hint", "Logs are " + (where[dest.logs] || where.builtin) + ". Backups are " + (where[dest.backups] || where.builtin) + ".");
      const stopAsk = () => ask("Stop Using This Drive?", "Logs and backups move back to built-in storage. Nothing on the drive is erased.", "Stop Using It", () => post({ action: "off" }));
      const formatAsk = (x) => {
        const ok = h("input", { type: "checkbox", style: "width:auto;flex:none;margin:0", onchange: () => { go.disabled = !ok.checked; } });
        const go = h("button.danger", { disabled: true, onclick: () => { hideBox(); post({ action: "format", uuid: x.uuid }); } }, "Erase and Format");
        showBox(h("h3", "Erase This Drive?"),
          h("p", h("b", x.name), " (" + size(x.size) + ") is erased and set up for the gateway."),
          h("ul.warn",
            h("li", "Everything on it is erased" + (x.fs ? ", including its " + x.fs + " files." : ".")),
            h("li", "It's formatted as ext4, which the gateway needs. Windows and Mac computers can't read ext4 without extra software.")),
          h("label.check", ok, " I understand everything on this drive is erased."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
      };
      const sw = qs(swBtn(!!d.on, () => d.on ? stopAsk() : post({ action: "on" })), "Use an Extra Drive",
        "Keep logs and backups on a second drive, internal or USB, so the gateway's built-in storage lasts longer and backups live on a separate disk.");
      let body = [];
      if (!d.on) body = [nowLine()];
      else if (d.state === "choose") {
        const list = (d.drives || []).map((x) => h("div.kv-row", { "data-key": x.uuid },
          h("span", h("b", x.name), h("br"), h("span.mute", facts(x))),
          h("span", x.fs === "ext4" ? h("button.small", { onclick: () => post({ action: "use", uuid: x.uuid }) }, "Use This Drive")
                                    : h("button.small.danger", { onclick: () => formatAsk(x) }, "Erase and Use"))));
        body = [h("h4", "Pick a Drive"),
          list.length ? h("div", list) : h("p.empty", "No extra drives found. Plug in a USB drive or add an internal one, and it shows up here."),
          h("p.hint", "The gateway never picks a drive on its own. A drive that isn't ext4 has to be erased first."), nowLine()];
      } else if (d.state === "formatting") {
        const F = d.format || {};
        body = [h("div.sect", h("b", spinner(), " Formatting " + D.name), F.pct != null ? [pbar(F.pct), h("p.mute", F.pct + "%")] : h("p.mute", "Getting the drive ready…"),
          h("p.hint", "Logs and backups stay on built-in storage until it's done. Keep the drive plugged in."))];
      } else if (d.state === "format_failed") {
        const F = d.format || {};
        body = [h("div.notice.bad", h("b", "The drive couldn't be formatted. "), "Nothing else changed, and logs and backups are still on built-in storage.",
          h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, F.error || "The gateway gave no reason."),
          h("div.row", { style: "margin-top:8px" }, h("button.small.danger", { onclick: () => formatAsk(D) }, "Try Again"),
            h("button.small.quiet", { onclick: () => post({ action: "choose" }) }, "Pick Another Drive")))];
      } else if (d.state === "missing") {
        body = [h("div.notice", h("b", D.name + " isn't connected. "), "Until it's back, logs are " + (where[dest.logs] || where.builtin) + " and backups are " + (where[dest.backups] || where.builtin) + ". Your network keeps working. Reconnect it and it's used again."),
          h("div.row", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: stopAsk }, "Stop Using It"))];
      } else {
        const pct = D.size ? Math.round(100 * (D.used || 0) / D.size) : 0;
        const rpct = D.size && D.reserve ? Math.max(1, Math.round(100 * D.reserve / D.size)) : 0;
        body = [h("div.kv", h("span.mute", "Drive"), h("span", h("b", D.name), " · ", facts(D)),
            h("span.mute", "Space"), h("span", D.used != null ? size(D.used) + " used, " + size(D.free) + " free" : "Checking…"),
            D.reserve ? [h("span.mute", "Kept for logs"), h("span", size(D.reserve) + ". Backups never use it, so logging always has room.")] : null),
          D.used == null ? null : h("div.pbar.stor" + (d.space === "full" ? ".bad" : d.space === "low" ? ".warn" : ""), { role: "progressbar", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100 },
            h("span", { style: "width:" + Math.min(pct, 100 - rpct) + "%" }), h("i"), rpct ? h("em", { style: "width:" + rpct + "%" }) : null),
          d.space === "full" ? h("div.notice.bad", h("b", "The drive is full. "), "New backups can't be saved without using the space kept for logs. Lower Backups to Keep, or free up space on the drive.")
            : d.space === "low" ? h("div.notice", h("b", "The drive is nearly full. "), "Lower Backups to Keep, or free up space on the drive.") : null,
          nowLine()];
      }
      const schedPanel = (S) => {
        if (!draft) draft = { every: S.every || "daily", days: (S.days || [0]).slice(), time: S.time || "", keep: S.keep || "" };
        const redraw = () => refresh();
        const seg = h("div.seg", [["daily", "Daily"], ["weekly", "Weekly"], ["custom", "Custom"]].map(([k, t]) =>
          h("button" + (draft.every === k ? ".on" : ""), { type: "button", onclick: () => { draft.every = k; if (k === "weekly") draft.days = draft.days.slice(0, 1); redraw(); } }, t)));
        const time = h("input", { type: "time", value: draft.time, "aria-label": "Time", style: "width:130px", onchange: (e) => { draft.time = e.target.value; } });
        const day = h("select", { "aria-label": "Day", onchange: (e) => { draft.days = [Number(e.target.value)]; } }, DAYS.map((n, i) => h("option", { value: i, selected: draft.days[0] === i }, n)));
        const picks = h("div.seg.days", DAYS.map((n, i) => h("button" + (draft.days.includes(i) ? ".on" : ""), { type: "button", "aria-pressed": String(draft.days.includes(i)),
          onclick: () => { draft.days = draft.days.includes(i) ? draft.days.filter((x) => x !== i) : draft.days.concat(i).sort(); redraw(); } }, n.slice(0, 3))));
        const keep = h("input", { type: "number", min: 1, max: 365, value: draft.keep, "aria-label": "Backups to keep", style: "width:90px", oninput: (e) => { draft.keep = e.target.value; }, onchange: (e) => { draft.keep = e.target.value; } });
        const save = async () => {
          errText = "";
          try { await api("/api/storage", { action: "schedule", on: true, every: draft.every, days: draft.every === "daily" ? [0, 1, 2, 3, 4, 5, 6] : draft.days, time: draft.time, keep: Number(draft.keep) }); draft = null; } catch (e) { errText = e.message; }
          refresh();
        };
        return panel("Scheduled Backups", null,
          qs(swBtn(!!S.on, () => post({ action: "schedule", on: !S.on })), "Back Up Automatically", "Save a backup of your settings on a schedule. Backups go " + (where[dest.backups] || where.builtin).replace(/^(on|in) /, "to ") + "."),
          S.on ? [h("label", "How Often"), seg,
            draft.every === "weekly" ? [h("label", "Day"), day] : draft.every === "custom" ? [h("label", "Days"), picks] : null,
            h("label", "Time"), time,
            h("label", "Backups to Keep"), h("div.row", keep, h("button", { onclick: save }, "Save")),
            h("p.hint", "Scheduled and manual backups both count toward this number. When there are more, the oldest are removed, and lowering it removes the extra ones as soon as you save."),
            S.next ? h("p.hint", "Next backup: " + when(S.next) + ".") : null] : null);
      };
      const keptPanel = (K) => {
        const list = K.list || [], R = K.restore, L = K.last;
        const restoreAsk = (b) => {
          const go = h("button.danger", { onclick: () => { hideBox(); post({ action: "restore", id: b.id }); } }, "Restore");
          showBox(h("h3", "Replace Your Settings?"),
            h("p", "Settings go back to the backup from ", h("b", when(b.at)), ". Anything changed since then is lost."),
            h("ul.warn",
              h("li", "Ports, safety, firewall, lists and device policies are replaced."),
              h("li", "Admin accounts and passwords stay as they are.")),
            h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
        };
        const removeAsk = (b) => {
          const go = h("button.danger", { onclick: () => { hideBox(); post({ action: "delete", id: b.id }); } }, "Remove");
          showBox(h("h3", "Remove This Backup?"),
            h("p", "The backup from ", h("b", when(b.at)), " is deleted from the gateway. Your current settings stay as they are."),
            h("p.hint", "Download it first if you might want it later."),
            h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
        };
        const status = R && R.state === "running" ? h("div.sect", h("b", spinner(), " Restoring the backup from " + when(R.from)), h("p.hint", "This page reloads when it's done."))
          : R && R.state === "done" ? h("div.notice.ok", h("b", "Restored. "), "Settings are back to the backup from " + when(R.from) + ".", h("div.row", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: () => post({ action: "restore_clear" }) }, "OK")))
          : R && R.state === "failed" ? h("div.notice.bad", h("b", "The restore didn't work. "), "Your settings weren't changed.",
              h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, R.error || "The gateway gave no reason."),
              h("div.row", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: () => post({ action: "restore_clear" }) }, "OK")))
          : K.running ? h("div.sect", h("b", spinner(), " Backing up now"))
          : L && L.ok === false ? h("div.notice.bad", h("b", "The last backup failed. "), when(L.at) + ".",
              h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, L.error || "The gateway gave no reason."))
          : K.missed ? h("div.notice", h("b", "A backup was missed. "), "The one planned for " + when(K.missed) + " didn't run.")
          : L ? h("p.hint", "Last backup " + when(L.at) + ", saved.") : null;
        const busy = K.running || (R && R.state === "running");
        return panel("Kept Backups", h("button.small", { disabled: busy, onclick: () => post({ action: "backup_now" }) }, "Back Up Now"), status,
          list.length ? h("div", list.map((b) => h("div.kv-row", { "data-key": b.id },
            h("span", h("span.nowrap", when(b.at)), h("br"), h("span.mute", h("span.nowrap", size(b.size)), " · ", h("span.nowrap", b.kind === "manual" ? "made by hand" : "scheduled"))),
            h("span.row", { style: "gap:6px;flex-wrap:wrap;justify-content:flex-end" },
              h("a.btn.small.quiet", { href: "/api/storage/backup?id=" + encodeURIComponent(b.id), download: b.id, perm: "admin" }, "Download"),
              h("button.small.quiet", { disabled: busy, onclick: () => restoreAsk(b) }, "Restore"),
              h("button.small.quiet", { disabled: busy, perm: "admin", onclick: () => removeAsk(b) }, "Remove")))))
            : h("p.empty", "No backups kept yet."));
      };
      const snapAsk = (sn) => {
        const go = h("button.danger", { id: "snap-restore-go", onclick: async () => {
          hideBox();
          snapMsg = ""; errText = "";
          try {
            const res = await change("/api/snapshots/restore", { id: sn.id });
            if (res) snapMsg = "Settings restored from the snapshot taken " + when(sn.timestamp) + ".";
          } catch (e) { if (e.message !== "redirect") errText = e.message; }
          refresh();
        } }, "Restore Snapshot");
        showBox(h("h3", "Restore This Snapshot?"),
          h("p", "Settings go back to the automatic snapshot from ", h("b", when(sn.timestamp)), " (" + (sn.reason || "settings change") + "). Anything changed since then is lost."),
          h("ul.warn",
            h("li", "Ports, safety, firewall, lists and device policies are replaced."),
            h("li", "Admin accounts and passwords stay as they are."),
            h("li", "A snapshot of the current settings is saved first, so you can undo this.")),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
      };
      const snapPanel = panel("Automatic Config Snapshots", h("span.mute", snaps.length + " of 10 kept"),
        h("p.hint", { style: "margin-top:0" }, "The gateway saves a snapshot of your settings by itself before important changes. The newest 10 are kept."),
        snapErr ? h("p.err", snapErr) : null,
        snapMsg ? h("p.notice.ok", { role: "status" }, snapMsg) : null,
        snaps.length ? h("div", { id: "snap-list" }, snaps.map((sn) => h("div.kv-row", { "data-key": sn.id },
          h("span", h("span.nowrap", when(sn.timestamp)), h("br"), h("span.mute", sn.reason || "settings change", " · ", h("span.nowrap", size(sn.size_bytes)))),
          h("span", h("button.small.quiet", { perm: "admin", onclick: () => snapAsk(sn) }, "Restore")))))
          : h("p.empty", "No automatic snapshots yet."));
      render(header("Settings · Storage and Backups", st), errText ? h("p.err", errText) : null,
        h("div.body.two",
          h("div.col", { "data-k": "stor-l" }, panel("External Storage", null, sw, body)),
          h("div.col", { "data-k": "stor-r" }, snapPanel, schedPanel(d.schedule || {}), keptPanel(d.backups || {}), panel("About External Storage", null,
            h("p.hint", "The gateway finds the drive by its ID, so it's the same drive after a restart, even on another port."),
            h("p.hint", "If the drive is unplugged or fails, the gateway keeps working and uses built-in storage until it's back.")))));
    });
  }

  function notifyPage() {
    let errText = "";
    let sel = null, draft = null, showEditor = false;
    every(5000, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/notify")]);
      statusBox(st);
      if (sel !== "new" && !d.dests.some((x) => x.id === sel)) { sel = d.dests.length ? d.dests[0].id : "new"; draft = null; }
      const saved = d.dests.find((x) => x.id === sel) || { id: "", name: "", url: "", events: ["new_device", "look", "settings", "update", "started"], secret_made: 0 };
      if (!draft) draft = { name: saved.name, url: saved.url, pin: saved.pin || "", events: saved.events.slice(), local_ok: !!saved.local_ok };
      const pick = (id) => { sel = id; draft = null; errText = ""; showEditor = true; refresh(); };
      const post = async (body) => {
        errText = "";
        try { const r = await api("/api/notify", body); return r; } catch (e) { errText = e.message; refresh(); return null; }
      };
      const secretBox = (sec) => copyNowBox("Copy the Signing Secret Now", "This is the only time the secret is shown. Paste it into the receiver, such as Home Assistant or your own script, so it can check each message.", sec);
      const dests = d.dests.map((x) => h("tr" + (x.id === sel ? ".on" : ""), { "data-key": x.id },
        h("td.nowrap", x.name), h("td.nowrap", hostOf(x.url)),
        h("td.nowrap" + (x.last_result === "delivered" ? ".ok" : x.last_result === "retrying" ? ".warn" : x.last_result ? ".bad" : ""),
          x.last_sent ? shortWhen(x.last_sent) + ", " + (x.last_result === "failed" ? "not delivered" : x.last_result) : "never"),
        h("td.num", h("button.small.quiet", { onclick: () => pick(x.id) }, "Edit"), " ",
          h("button.small.quiet", { onclick: async () => { if (await post({ action: "test", id: x.id })) refresh(); } }, "Send Test"))));
      const recent = d.recent.map((r) => {
        const [sum, det, full, count] = sendLines(r.what, d.events);
        const failed = r.error && r.result !== "delivered";
        const note = failed ? r.error : count;
        return h("div.send", { "data-key": "r" + r.seq },
          h("span.s-when", shortWhen(r.at)), h("span.s-sum", { title: full }, sum), sendResult(r),
          h("span.s-to", r.to), h("span.s-det" + (note ? ".short" : ""), { title: full }, det + (failed && count ? " (" + count + ")" : "")),
          note ? h("span.s-err", note) : null);
      });
      const name = h("input", { id: "nd-name", value: draft.name, style: "width:100%", oninput: (e) => { draft.name = e.target.value; } });
      const urlNote = h("div.hint.warn");
      const noteUrl = () => { urlNote.textContent = plainOverInternet(draft.url) ? "This address uses plain http:// and isn't on your home network. Anyone along the way can read these messages (device names and addresses). Use https:// if the receiver supports it." : ""; };
      const url = h("input", { id: "nd-url", value: draft.url, placeholder: "http://192.168.1.40:8797/foilgateway", style: "width:100%", oninput: (e) => { draft.url = e.target.value; noteUrl(); } });
      noteUrl();
      const localOk = h("label.check", h("input", { type: "checkbox", checked: draft.local_ok, onchange: (e) => { draft.local_ok = e.target.checked; } }), " Send to an address on this gateway or link-local (127.x, localhost, 169.254.x, fe80::)");
      const pin = h("input", { id: "nd-pin", value: draft.pin, placeholder: "Optional", spellcheck: "false", style: "width:100%", oninput: (e) => { draft.pin = e.target.value; } });
      const evs = d.events.map((ev) => {
        const [label, hint] = EVENT_TEXT[ev.id] || [ev.title, ""];
        const box = h("input", { type: "checkbox", checked: draft.events.includes(ev.id), onchange: (e) => {
          draft.events = draft.events.filter((x) => x !== ev.id);
          if (e.target.checked) draft.events.push(ev.id);
        } });
        return [h("label.check", box, " " + label), hint ? h("div.hint", { style: "margin:-4px 0 4px 26px" }, hint) : null];
      });
      const isNew = sel === "new";
      const save = async () => {
        const r = await post({ action: "save", id: saved.id, name: draft.name, url: draft.url, pin: draft.pin, events: draft.events, local_ok: draft.local_ok });
        if (!r) return;
        if (isNew) { sel = (r.dests.find((x) => x.name.toLowerCase() === draft.name.trim().toLowerCase()) || {}).id || null; draft = null; secretBox(r.secret); }
        else { draft = null; refresh(); }
      };
      render(
        header("Settings · Notifications", st), pendingNote(st), errText ? h("p.err", errText) : null,
        h("div.body.two",
          h("div.col", { "data-k": "notify-l" },
            panel("Where Notifications Go", h("button", { onclick: () => pick("new") }, "Add Destination"),
              table(["Name", "Address", "Last sent", "#"], dests, "No destinations yet."),
              h("p.hint", "When something happens, the gateway sends it to each address straight away as a short JSON message. New devices, needs-a-look and blocked messages go once per device every 5 minutes; the rest of those 5 minutes arrive as one message with a count. Sign-ins are sent only when you tick Sign-ins. If an address can't be reached, the gateway tries again for 10 minutes. Email comes in a later version.")),
            grow(panel("Recent Sends", null, recent.length ? h("div.sends", recent) : h("p.empty", "Nothing sent yet.")))),
          h("div.col", { "data-k": "notify-r" },
            grow(panel(isNew ? "New Destination" : "Destination: " + saved.name, null,
              h("label", { for: "nd-name" }, "Name"), name,
              h("label", { for: "nd-url" }, "Address"), url, urlNote, localOk,
              h("label", { for: "nd-pin" }, "Certificate fingerprint"), pin,
              h("p.hint", "Only for an https:// address whose receiver uses its own self-made certificate, such as a home server. Paste the SHA-256 fingerprint the receiver shows, with or without colons. The gateway then sends only to that certificate. Leave empty to use the usual public certificates."),
              h("label", "Signing secret"),
              h("div.row", isNew ? h("span.mute", "Made when you save") : [h("span.mute", "Set " + dayOf(saved.secret_made)),
                h("button.small.quiet", { onclick: () => ask("Make a New Secret?", "The old secret stops working at once. Messages are rejected until the receiver has the new one.", "Make New Secret", async () => { const r = await post({ action: "new_secret", id: saved.id }); if (r) secretBox(r.secret); }) }, "New Secret")]),
              h("p.hint", "Each message is signed with this secret so the receiver can tell it came from this gateway."),
              h("label", "Send these"), evs,
              h("div.row", { style: "margin-top:14px;justify-content:flex-end" },
                isNew ? null : h("button.danger", { onclick: () => ask("Remove " + saved.name + "?", "Nothing more is sent to this address.", "Remove", async () => { if (await post({ action: "remove", id: saved.id })) { sel = null; draft = null; refresh(); } }) }, "Remove"),
                h("button.quiet", { onclick: () => { if (isNew) sel = null; draft = null; errText = ""; refresh(); } }, "Cancel"),
                h("button", { onclick: save }, "Save")))))));
      if (showEditor) { showEditor = false; const ed = document.querySelector('[data-k="notify-r"]'); if (ed && ed.getBoundingClientRect().top > window.innerHeight - 80) ed.scrollIntoView({ behavior: "smooth", block: "start" }); }
    });
  }
  function apiRefPage() {
    every(0, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/reference")]);
      statusBox(st);
      const label = {};
      d.perms.forEach((p) => { label[p.id] = p.label; });
      const needs = (n) => n === "any" ? h("span.mute", "Anyone signed in") : h("code", n);
      render(
        header("Settings · API Reference", st),
        h("div.body.two",
          h("div.col", { "data-k": "ref-l" },
            grow(panel("Calls", null,
              table(["Method", "Path", "Needs", "What it does"], d.routes.map((r) => h("tr", h("td", r.method), h("td.nowrap", h("code", r.path)), h("td.nowrap", needs(r.needs)), h("td", r.what))), "No calls."),
              h("p.hint", "Admins can make every call, including ones not listed here. Anything not listed is for admins only. A call the key's user isn't allowed to make gets 403.")))),
          h("div.col", { "data-k": "ref-r" },
            panel("Using a Key", null,
              h("p", "Send the key in the Authorization header as ", h("b", "Bearer fgk_…"), ". Make a key in Settings, Users. The user must have Use the API with a key turned on."),
              h("p.hint", "Wrong keys count toward the same lockout as wrong passwords. Answers are JSON. Calls that change something take a JSON body.")),
            panel("Permissions", null,
              table(["Name", "Group", "Lets the user"], d.perms.map((p) => h("tr", h("td.nowrap", h("code", p.id)), h("td", p.group), h("td", p.label))), "")),
            grow(panel("Notifications", null,
              h("p", "Each message is a POST with a JSON body: gateway, version, event, title, text, device and at (Unix time)."),
              h("p", "Headers: ", h("code", "X-FoilGateway-Event"), ", ", h("code", "X-FoilGateway-Timestamp"), " and ", h("code", "X-FoilGateway-Signature"), "."),
              h("p.hint", "The signature is sha256= followed by the HMAC-SHA256, in hex, of the timestamp, a dot, and the raw body, keyed with the destination's signing secret. An https:// destination with a certificate fingerprint is sent only to the certificate whose SHA-256 matches it. Events: " + Object.keys(EVENT_TEXT).join(", ") + ", and test from Send Test. For new_device, look and blocked, the first message for a device goes at once; later ones within 5 minutes come as one message whose text starts with the count."))))));
    });
  }
  function speedOnlyPage() {
    every(0, async () => {
      const st = await api("/api/status");
      statusBox(st);
      render(header("Settings · Speed Test", st), h("div.body.two", h("div.col", { "data-k": "speed-l" }, speedTestPanel()), h("div.col", { "data-k": "speed-r" })));
    });
  }

  function settings() {
    shell("Settings");
    if (PATH === "/settings/help") return helpPage();
    if (PATH === "/settings/about") return aboutPage();
    if (PATH === "/settings/updates" || PATH === "/updates") return updatesPage();
    if (PATH === "/settings/users" || PATH === "/settings/account") return usersPage();
    if (PATH === "/settings/notify") return notifyPage();
    if (PATH === "/settings/storage" && ME.admin) return storagePage();
    if (PATH === "/settings/api") return apiRefPage();
    if (!ME.admin) return speedOnlyPage();
    if (new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search).has("confirm")) api("/api/confirm", {}).catch(() => {});
    let picked = null, unlocked = false, addr = null, sshErr = "";
    every(0, async () => {
      const d = await api("/api/settings");
      const cd = PATH === "/settings/certs" ? await api("/api/certs") : null;
      bridgeIps = d.bridge_ips || [];
      statusBox(d.status);
      const c = d.cfg || {};
      picked = picked || { lan: (c.lan || []).slice(), wan: c.wan, wan2: c.wan2 || "" };
      addr = addr || Object.assign({ mode: c.ip_mode || "dhcp" }, c.fixed || { ip: "", mask: "255.255.255.0", gateway: "", dns: "" });
      const errBox = h("div.err", { "data-ref": "" });
      const run = (body) => change("/api/settings", body).catch((e) => { errBox.textContent = e.message; });
      const saveDays = (confirm) => change("/api/settings", { action: "log_days", days: Number(keep.value), confirm }, (res) => {
        if (!res.confirm_delete) return refresh();
        showBox(h("h3", "Delete old log lines?"),
          h("p", "This permanently deletes " + res.confirm_delete + (res.confirm_delete === 1 ? " line" : " lines") + " older than " + res.days + (res.days === 1 ? " day" : " days") + ". It can't be undone."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button.danger", { onclick: () => { hideBox(); saveDays(true); } }, "Delete")));
      }).catch((e) => { errBox.textContent = e.message; });
      const hosts = h("input", { value: (c.safety_hosts || []).join(", "), style: "min-width:0;flex:1 1 220px" });
      const safeOn = h("input", { type: "checkbox", checked: c.safety });
      const sure = h("input", { type: "checkbox" });
      const port = h("input", { type: "number", min: 1, max: 65535, value: c.admin_port, style: "width:110px" });
      const tz = h("select", { "aria-label": "Time zone" }, d.timezones.map((z) => h("option", { value: z, selected: z === d.timezone }, z)));
      const file = h("input", { type: "file", accept: ".json,application/json" });
      const savePorts = () => {
        const moved = picked.wan !== c.wan;
        const go = () => run(Object.assign({ action: "ports", lan: picked.lan, wan: picked.wan, wan_unlocked: moved }, ROUTER_MOD ? { wan2: picked.wan2 || "" } : {}));
        if (moved) ask("Move WAN to " + picked.wan + "?", "The gateway’s link to your router moves from " + c.wan + " to " + picked.wan + ". " + undoHint(c.rollback_secs) + " Moving this can cut every device off.", "Move WAN", go);
        else go();
      };
      const wanLock = unlocked
        ? h("button.quiet", { onclick: () => { unlocked = false; picked.wan = c.wan; refresh(); } }, "Lock WAN Again")
        : h("button.quiet", { onclick: () => ask("Unlock the Port to Your Router (WAN)?", "Moving this can cut every device off. " + undoHint(c.rollback_secs), "Unlock", () => { unlocked = true; refresh(); }) }, "Unlock WAN");
      const dnsMod = !!(d.modules && d.modules.dns && d.modules.dns.on);
      const fld = (k, label, ph) => {
        const locked = k === "dns" && dnsMod;
        return h("div", h("label", label + (locked ? " (DNS module)" : "")), h("input", { id: "addr-" + k, value: locked ? "" : addr[k], placeholder: locked ? "Uses the DNS module" : ph, title: locked ? "The DNS module is on, so the gateway uses it. Its upstream servers are on the DNS → Upstreams page." : "", disabled: addr.mode !== "fixed" || locked, oninput: (e) => { addr[k] = e.target.value; } }));
      };
      const ipv4 = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(v || "").trim()) && String(v).trim().split(".").every((n) => +n <= 255);
      const addrProblems = () => {
        if (addr.mode !== "fixed") return [];
        const p = [];
        if (!ipv4(addr.ip)) p.push("Address: type the gateway's new address, like 10.10.10.5.");
        if (!ipv4(addr.mask)) p.push("Mask: type the network mask, like 255.255.255.0.");
        if (!ipv4(addr.gateway)) p.push("Gateway: type your router's address, like 10.10.10.1. A fixed address needs one to reach the internet.");
        else if (ipv4(addr.ip) && addr.gateway.trim() === addr.ip.trim()) p.push("Gateway: it can't be the gateway's own address.");
        if (!dnsMod && !String(addr.dns || "").trim()) p.push("DNS servers: type at least one, like 10.10.10.1, 9.9.9.9 (or turn on the DNS module).");
        return p;
      };
      const saveAddr = async () => {
        errBox.textContent = "";
        const probs = addrProblems();
        if (probs.length) {
          showBox(h("h3", "Finish the fixed address first"), h("p", "Nothing was changed. Fill in:"), h("ul", probs.map((x) => h("li", x))), h("div.acts", h("button", { onclick: hideBox }, "OK")));
          return;
        }
        const body = { action: "address", ip_mode: addr.mode, ip: addr.ip.trim(), mask: addr.mask.trim(), gateway: addr.mode === "fixed" ? addr.gateway.trim() : addr.gateway, dns: dnsMod ? "" : addr.dns };
        let res;
        try { res = await api("/api/settings", body); } catch (e) { errBox.textContent = e.message; return; }
        if (res.pending && addr.mode === "fixed" && location.hostname !== addr.ip.trim()) {
          const base = location.protocol + "//" + addr.ip.trim() + (location.port ? ":" + location.port : "");
          const dest = base + "/settings?confirm=1";
          let left = 6;
          const cnt = h("b", String(left));
          showBox(h("h3", "Moving to the new address"), h("p", "The gateway is switching to " + addr.ip.trim() + ". This page opens there in ", cnt, " s. Sign in there within " + res.secs + " seconds to keep the change. " + undoHint(res.secs)),
            h("p.hint", "The gateway makes its certificate for the new address by itself. If the browser warns for a moment, reload once it has."),
            h("div.acts", h("a.btn", { href: dest }, "Open " + base + " now")));
          const t = setInterval(() => { left -= 1; cnt.textContent = String(Math.max(left, 0)); if (left <= 0) { clearInterval(t); window.__fgNavigate(dest && dest.startsWith("/") ? dest : "/", true); } }, 1000);
          return;
        }
        await confirmChange(res);
        refresh();
      };
      const keep = h("input", { type: "number", min: 1, max: 3650, value: d.log_days, style: "width:90px" });
      let lfv = "", ltv = "";
      const lf = datePicker("dl-from", "", (v) => { lfv = v; }), lt = datePicker("dl-to", "", (v) => { ltv = v; });
      const rerun = () => {
        const yes = h("input", { placeholder: "YES", autocomplete: "off" });
        const go = h("button.danger", { disabled: true, onclick: () => { hideBox(); run({ action: "rerun_setup", confirm: yes.value }); } }, "Run Setup");
        yes.addEventListener("input", () => { go.disabled = yes.value.trim() !== "YES"; });
        showBox(h("h3", "Run Setup Again?"),
          h("p", "Devices keep working until the last step, and that step undoes itself within the rollback timer (usually 3 minutes) if this browser loses the gateway. Admins stay as they are."),
          h("label", "Type YES to go on"), yes, helpLink(),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
        yes.focus();
      };
      const P = {
        modules: () => modulesPanels(d.modules, refresh),
        speed: () => speedTestPanel(),
        ports: () => panel("Ports", wanLock, h("p.hint", gloss("WAN"), " is the cable to your router; ", gloss("LAN"), " goes to your switch or devices. You can have more than one LAN port. The WAN port is locked until you unlock it. ", gloss("SSH"), (c.ssh_from_wan ? " answers from both sides" : " answers only from the LAN") + (c.admin_from === "lan" ? "; this page only from the LAN." : "; this page from both sides.")),
              ROUTER_MOD ? h("p.hint", { style: "margin-top:0" }, "With Router on, the same port picker gets one more role: WAN 2 for failover. ", xlink("/router/wan", "Failover settings on Router, WAN")) : null,
              portPicker(d.ports, picked.lan, picked.wan, (n, r) => { pickRole(picked, n, r); refresh(); }, null, !unlocked, ROUTER_MOD ? picked.wan2 : undefined),
              h("div.row", { style: "margin-top:10px" }, h("button", { onclick: savePorts }, "Save Ports"))),
        address: () => (ROUTER_MOD || c.address_used === false)
          ? (getLayout() === "v3" ? null : panel("Gateway Address", null,
              h("div.notice.calm", h("b", "Off while Router is on. "), "The gateway now uses its router LAN IP" + (c.router_lan_ip ? " (" + c.router_lan_ip + ")" : "") + (c.router_dns_ip && c.router_dns_ip !== c.router_lan_ip ? " and its DNS address (" + c.router_dns_ip + ")" : "") + ". These settings are used again if Router is turned off. ", xlink("/router/dhcp", "Router LAN settings")),
              h("div.locked", { "aria-disabled": "true" },
                h("label.check", h("input", { type: "radio", name: "ipm", disabled: true }), "From the router (DHCP)"),
                h("label.check", h("input", { type: "radio", name: "ipm", disabled: true }), "Fixed address"),
                h("div.fixed", ["Address", "Mask", "Gateway", "DNS servers"].map((t) => h("div", h("label", t), h("input", { value: "", disabled: true })))),
                h("div.row", { style: "margin-top:10px" }, h("button", { disabled: true }, "Save address")))))
          : panel("Gateway Address", null, h("p.hint", "The gateway's own address on your network. Now: " + ((d.bridge_ips || []).join(", ") || "none") + ". A fixed address needs a gateway. Saving one moves this page to the new address, where you sign in to keep it; if nobody does, the old address comes back when the countdown ends."),
              h("label.check", h("input", { type: "radio", name: "ipm", checked: addr.mode === "dhcp", onchange: () => { addr.mode = "dhcp"; refresh(); } }), "From the router (DHCP)"),
              h("label.check", h("input", { type: "radio", name: "ipm", checked: addr.mode === "fixed", onchange: () => { addr.mode = "fixed"; refresh(); } }), "Fixed address"),
              (getLayout() === "v3" && addr.mode !== "fixed") ? null : h("div.fixed", fld("ip", "Address", "10.10.10.5"), fld("mask", "Mask", "255.255.255.0"), fld("gateway", "Gateway", "10.10.10.1"), (getLayout() === "v3" && dnsMod) ? null : fld("dns", "DNS servers", "10.10.10.1, 9.9.9.9")),
              h("div.row", { style: "margin-top:10px" }, h("button", { onclick: saveAddr }, "Save address"))),
        safety: () => panel("Management Safety", null, h("p.hint", "Add at least the computer you’re using now. It can always open this page and SSH, whatever else you change later — but it does not get a free pass to the internet. Ports: " + (c.safety_ports || []).join(", ") + "."),
              h("label.check", safeOn, "Safety on"), h("label", "Always-allowed computers (IPv4 or IPv6 addresses, comma separated)"), h("div.row", hosts),
              h("label.check", sure, "I understand turning safety off can lock everyone out"),
              h("div.row", { style: "margin-top:8px" }, h("button", { onclick: () => run({ action: "safety", safety: safeOn.checked, safety_hosts: hosts.value, confirm_off: sure.checked }) }, "Save safety"))),
        who: () => panel("Who Can Open This Page", null, (ROUTER_MOD || c.placement === "internet_switch")
              ? h("p.hint", "Your WAN port faces the internet. With Only Devices Behind the Gateway, this page answers only your own devices. The safety computers always get in.")
              : h("p.hint", "Anyone on the home network or the router side is the default. Only devices behind the gateway is safer: a stranger on your home network (router side) can't reach the sign-in page. The safety computers always get in."),
              (ROUTER_MOD || c.placement === "internet_switch") && c.admin_from !== "lan" ? h("p.notice", "Anyone on the internet can reach this sign-in page. Pick Only Devices Behind the Gateway unless you really need it from outside.") : null,
              h("label.check", h("input", { type: "radio", name: "af", value: "both", checked: c.admin_from !== "lan" }), (ROUTER_MOD || c.placement === "internet_switch") ? "Anyone on the Internet Side or Behind the Gateway" : "Anyone on the Home Network or the Router Side"),
              h("label.check", h("input", { type: "radio", name: "af", value: "lan", checked: c.admin_from === "lan" }), "Only Devices Behind the Gateway (Safer)"),
              h("div.row", { style: "margin-top:8px" }, h("button", { onclick: () => {
                const pick = (document.querySelector('input[name="af"]:checked') || {}).value || "both";
                if (pick === (c.admin_from === "lan" ? "lan" : "both")) return;
                if (pick === "lan") ask("Only devices behind the gateway?", "Devices on the home network or router side can no longer open this page. If this browser is on that side it loses the page too, and the change undoes itself when the countdown ends. " + undoHint(c.rollback_secs), "Change", () => run({ action: "admin_from", admin_from: "lan" }), true);
                else run({ action: "admin_from", admin_from: "both" });
              } }, "Save"))),
        ssh: () => {
          const wi = ROUTER_MOD || c.placement === "internet_switch", on = !!c.ssh_from_wan;
          const side = wi ? "The Internet Side" : "The Home Network (Router Side)";
          return panel("SSH", null,
            h("div.stat-grid", h("div.stat-row", h("span", "SSH From Your LAN"), h("span.ok", "On"))),
            h("p.hint", "Devices behind the gateway and the safety computers can always use SSH. Signing in is still required."),
            qs(swBtn(on, () => { sshErr = ""; change("/api/settings", { action: "ssh_from_wan", ssh_from_wan: !on }).catch((e) => { sshErr = e.message; refresh(); }); }), "SSH From " + side,
              wi ? "Off is safer. Turn it on only if you need to reach FoilGateway over SSH from outside your home."
                : "Your WAN port goes to your home router, so this side is your home network, not the internet. Off means only devices behind the gateway can use SSH."),
            on && wi ? h("p.notice.bad", h("b", "SSH is open to the internet. "), "Anyone on the internet can try to sign in on TCP 22. Turn this off unless you really need it from outside. ", can("firewall_view") ? xlink("/firewall", "See it on Firewall") : null) : null,
            sshErr ? h("p.notice.bad", h("b", "Couldn't change SSH. "), sshErr, " Nothing changed, so SSH from " + side.toLowerCase() + " is still " + (on ? "On" : "Off") + ".") : null,
            h("p.hint", "A change goes in with the usual countdown. If this browser doesn't keep it, it goes back."));
        },
        adminport: () => panel("Settings Port", null, h("p.hint", "The HTTPS port for this page. It’s kept open for the safety computers. After a change, open the new address within the countdown — " + undoHint(c.rollback_secs)), h("div.row", port, h("button", { onclick: () => run({ action: "admin_port", admin_port: Number(port.value) }) }, "Change Port"))),
        geo: () => h("div", { id: "geo" }, geoPanel(d.geo)),
        tz: () => panel("Time and Formats", null,
              h("p.hint", "Used for times on these pages and for when “today” starts."),
              h("label", "Time Zone"), h("div.row", tz, h("button", { onclick: () => run({ action: "timezone", timezone: tz.value }) }, "Save")),
              h("label", "Clock"), h("div.seg",
                h("button" + (d.hour12 !== false ? ".on" : ""), { onclick: () => run({ action: "time_prefs", hour12: true }) }, "12-Hour"),
                h("button" + (d.hour12 === false ? ".on" : ""), { onclick: () => run({ action: "time_prefs", hour12: false }) }, "24-Hour")),
              h("label", "Date Format"), h("div.seg",
                [["ymd", "2026-11-04"], ["mdy", "11/04/2026"], ["dmy", "04/11/2026"]].map(([k, lab]) =>
                  h("button" + ((d.date_fmt || "ymd") === k ? ".on" : ""), { onclick: () => run({ action: "time_prefs", date_fmt: k }) }, lab))),
              h("p.hint", dualUp(d.status))),
        log: () => panel("Capture Log", h("a.btn.quiet", { href: "/log" }, "View"),
              h("p.hint", d.log_count + " lines kept" + (d.log_oldest ? ", the oldest from " + when(d.log_oldest) : "") + "."),
              h("label", "Keep lines for (days)"), h("div.row", keep, h("button", { onclick: () => saveDays(false) }, "Save")),
              h("label", "Download"), h("div.row", h("a.btn.quiet", { href: "/api/log.txt" }, "Everything"), "or from", lf, "to", lt,
                h("button.quiet", { onclick: () => { window.__demoDownload("/api/log.txt?" + new URLSearchParams({ from: lfv, to: ltv })); } }, "Download range"))),
        backup: () => {
          const bPass = h("input", { type: "password", id: "backup-pass", placeholder: "Optional passphrase (8+ chars)", autocomplete: "new-password", style: "width:360px;max-width:100%;flex:none" });
          const dlEnc = async () => {
            errBox.textContent = "";
            const pw = bPass.value;
            if (!pw) { window.__demoDownload("/api/backup"); return; }
            if (pw.length < 8) { errBox.textContent = "Use a backup passphrase of at least 8 characters, or leave it blank for an unencrypted backup."; return; }
            try {
              const r = await fetch("/api/backup", { method: "POST", credentials: "same-origin", cache: "no-store", headers: { "X-FG": "1", "Content-Type": "application/json" }, body: JSON.stringify({ passphrase: pw }) });
              if (!r.ok) { const ej = await r.json().catch(() => ({})); errBox.textContent = ej.error || "Could not create encrypted backup."; return; }
              const blob = await r.blob();
              const a = document.createElement("a");
              a.href = URL.createObjectURL(blob);
              a.download = "foilgateway-settings.enc.json";
              a.click();
              setTimeout(() => URL.revokeObjectURL(a.href), 5000);
              bPass.value = "";
              announce("Encrypted backup downloaded.");
            } catch (e) { errBox.textContent = e.message || "Could not download backup."; }
          };
          return panel("Backup and Restore", null, h("p.hint", "Ports, safety, firewall settings, lists and devices in one file. Admins and passwords aren’t in it. Add a passphrase to encrypt the backup with AES-256-GCM."),
              h("div.row", { style: "flex-wrap:wrap;margin-bottom:8px" }, bPass, h("button.quiet", { type: "button", onclick: dlEnc }, "Download Backup")),
              h("div.row", file, h("button", { onclick: async () => {
                const f = file.files[0]; if (!f) return;
                let j; try { j = JSON.parse(await f.text()); } catch (e) { errBox.textContent = "That file isn’t a backup."; return; }
                const stamp = f.name || "the chosen file";
                const rPass = j && j.encrypted ? h("input", { type: "password", placeholder: "Backup passphrase", autocomplete: "off" }) : null;
                const go = h("button.danger", { onclick: () => {
                  const payload = j && j.encrypted ? Object.assign({}, j, { passphrase: rPass ? rPass.value : "" }) : j;
                  hideBox();
                  change("/api/restore", payload).catch((e) => { errBox.textContent = e.message; });
                } }, "Restore");
                showBox(
                  h("h3", "Replace Your Settings?"),
                  h("p", "Settings go back to ", h("b", stamp), ". Anything changed since then is lost."),
                  h("ul.warn",
                    h("li", "Ports, safety, firewall, lists and device policies are replaced."),
                    h("li", "Admin accounts and passwords stay as they are.")),
                  rPass ? [h("label", "Encrypted backup passphrase"), rPass] : null,
                  h("p.hint", "Download today’s settings first if you want a copy before they are replaced."),
                  helpLink(),
                  h("div.acts",
                    h("button.quiet", { onclick: hideBox }, "Cancel"),
                    h("a.btn.quiet", { href: "/api/backup" }, "Download Current First"),
                    go));
              } }, "Restore")));
        },
        star: () => githubStarNote(),
        certs: () => {
          const day = (t) => t ? new Date(t * 1000).toLocaleDateString() : "no end date";
          const info = (title, c, rows) => c ? h("div.sect", h("h4", title),
            h("div.kv", h("span.mute", "Runs out"), h("span", day(c.not_after)),
              h("span.mute", "SHA-256"), h("code.fp", c.sha256),
              c.names && c.names.length ? [h("span.mute", "Names"), h("span", c.names.join(", "))] : null, rows)) : h("p.empty", title + ": none yet.");
          const renew = () => ask("Make a new certificate?", "The gateway issues a new certificate for this page from its own certificate authority, for " + cd.names.join(", ") + ". Computers that installed the gateway's certificate trust it straight away; others show a browser warning until they install it.", "Make a new certificate", async () => {
            try { await api("/api/certs", { action: "new" }); } catch (e) { errBox.textContent = e.message; return; }
            showBox(h("h3", "New certificate in use"), h("p", "New connections to this page use it now. Reload the page if your browser asks."), h("div.acts", h("button", { onclick: () => { hideBox(); refresh(); } }, "OK")));
          });
          return [
            panel("This Gateway's Certificate Authority", null,
              h("p.hint", "The gateway makes its own certificates. Its private key stays on the gateway and is never downloaded."),
              info("Certificate authority", cd.ca, cd.ca_thumbprint ? [h("span.mute", "Windows thumbprint"), h("code.fp", cd.ca_thumbprint)] : null),
              h("div.row", { style: "margin-top:10px" },
                h("a.btn", { href: "/api/certs/foilgateway-ca.crt" }, "Download certificate (.crt)"),
                h("a.btn.quiet", { href: "/api/certs/foilgateway-ca.cer" }, "Download certificate (.cer)"))),
            panel("This page's certificate", null,
              info("Page certificate", cd.server),
              h("div.row", { style: "margin-top:10px" }, h("button.quiet", { onclick: renew }, "Make a new certificate"))),
          ];
        },
        certs_side: () => {
          const day = (t) => t ? new Date(t * 1000).toLocaleDateString() : "no end date";
          return panel("About Certificates", null,
            cd.ca_replaced && cd.served_by_old_ca ? h("p.notice", h("b", "Replaced " + day(cd.ca_replaced) + ". "), "The old certificate authority could vouch for any website, so it was replaced by this limited one. Install the new one on your computers, remove the old one (Windows: certmgr, Trusted Root Certification Authorities; Mac: Keychain Access), then press Make a New Certificate.") : null,
            h("p.hint", "Install the certificate authority on a computer once, and that computer trusts this page without a warning, at the gateway's local names and private addresses."),
            h("p.notice", h("b", "Only install it on your own computers. "), "It is limited to local names (like foilgateway.local) and private addresses, so it can't vouch for banks, mail or any other website, even if someone copied the gateway's files. You can also skip it and accept the browser's warning for this page."),
            h("div.sect.howto", h("h4", "Install It on Windows"),
              h("ol.howto-steps",
                h("li", "Open the downloaded ", h("b", "foilgateway-ca.crt"), "."),
                h("li", "Choose ", h("b", "Install Certificate…"), "."),
                h("li", "Store Location: ", h("b", "Current User"), ", then ", h("b", "Next"), "."),
                h("li", "Choose ", h("b", "Place all certificates in the following store"), ", then ", h("b", "Browse…"), "."),
                h("li", "Pick ", h("b", "Trusted Root Certification Authorities"), ", ", h("b", "OK"), ", ", h("b", "Next"), ", ", h("b", "Finish"), "."),
                h("li", "Windows warns that you are about to install a certificate. Check that the Thumbprint it shows matches the Windows thumbprint on the left, then choose ", h("b", "Yes"), "."),
                h("li", "Close every browser window and open this page again.")),
              h("h4", "Mac"),
              h("p.hint", "Open the .crt (it goes into Keychain Access), double-click FoilGateway local CA, open Trust and set When using this certificate to Always Trust."),
              h("h4", "Phones and tablets"),
              h("p.hint", "iPhone/iPad: open the .crt, install the profile in Settings, then turn it on under General > About > Certificate Trust Settings. Android: Settings > Security > Encryption & credentials > Install a certificate > CA certificate, and pick the .crt.")));
        },
        view: () => h("div",
          panel("Interface Layout", h("span.pill.ok", getLayout() === "v3" ? "New v3" : "Classic v2"),
            h("p.hint", "Switch anytime between the new FoilGateway v3 layout and the classic v2 layout. Saved in this browser immediately."),
            h("div.v3-layout-pick",
              h("button.v3-layout-opt" + (getLayout() === "v3" ? ".on" : ""), { id: "layout-opt-v3", type: "button", onclick: () => setLayout("v3") },
                h("b", "New v3 Layout"),
                h("span", "Streamlined dark-mode shell, slim top status strip, Ctrl+K Quick Find, grouped sub-tabs, and phone slide-out menu.")),
              h("button.v3-layout-opt" + (getLayout() === "v2" ? ".on" : ""), { id: "layout-opt-v2", type: "button", onclick: () => setLayout("v2") },
                h("b", "Classic v2 Layout"),
                h("span", "Original FoilGateway v2 sidebar navigation and classic page banners.")))),
          h("div", { style: "height:14px" }),
          panel("Dashboard Cards", null, h("p.hint", "Pick which cards show along the top of the dashboard. This is saved on the gateway, so it's the same in every browser. Turning a card off also stops any measuring only that card needs."),
              table(["Card", ""], CARDS.map((c) => {
                const on = cardOn(d.status, c);
                return h("tr", { "data-key": c.id }, h("td", c.label), h("td.num", h("div.seg.onoff", h("button" + (on ? ".on" : ""), { type: "button", "aria-pressed": String(on), onclick: () => on || run({ action: "card", id: c.id, on: true }) }, "On"), h("button" + (on ? "" : ".on"), { type: "button", "aria-pressed": String(!on), onclick: () => !on || run({ action: "card", id: c.id, on: false }) }, "Off"))));
              }), ""))),
        setup: () => panel("Setup", null,
              h("p.hint", "Go through ports, the settings port and safety again. Admin accounts aren't changed."), h("button.quiet", { onclick: rerun }, "Run Setup Again"),
              h("div.ver", { id: "versions" }, h("div.ok", h("span.vl", "Active version:"), " " + d.release.current),
                d.release.previous ? h("div.warn", h("span.vl", "Roll back version:"), " " + d.release.previous) : h("div.hint", "Nothing to roll back to yet. The current version is kept at the next update.")),
              h("p.hint", "Restart is only needed after an update, or if support asks. Roll back if this version misbehaves."),
              h("div.row.same", h("button.danger", { id: "restart", onclick: restartAsk }, "Restart"),
                (getLayout() === "v3" && !d.release.previous) ? null : h("button.danger", { id: "rollback", disabled: !d.release.previous, title: d.release.previous ? "" : "No earlier version kept", onclick: () => rollbackAsk(d.release) }, "Roll back"))),
      };
      const TOPICS = {
        "/settings": [["ports", "address", "speed"], ["who", "ssh", "adminport", "safety"]],
        "/settings/certs": [["certs"], ["certs_side"]],
        "/settings/general": [["tz"], ["geo"]],
        "/settings/log": [["log"], []],
        "/settings/setup": [["setup"], ["backup", "star"]],
        "/settings/view": [["view"], []],
        "/settings/modules": [["modules"], []],
      };
      const [left, right] = TOPICS[PATH] || TOPICS["/settings"];
      const title = (SUBS.settings.find(([u]) => u === PATH) || SUBS.settings[0])[1];
      const tips = {
        "/settings/log": panel("About Capture Log", null, h("p.hint", "Download or trim kept lines here. Open the full log from Capture Log in the sidebar.")),
        "/settings/view": panel("About View", null, h("p.hint", "Cards you turn off stop measuring work the dashboard no longer shows. Saved on the gateway for every browser.")),
        "/settings/modules": panel("About Modules", null, h("p.hint", "While a module is on, its settings live only in its own pages. Turning it off puts them back where they were, with the same values."), h("p.hint", "Turning a module off never changes your firewall settings."), h("p.hint", h("b", "Now: "), modulesNow(d.modules))),
      };
      const rightKids = right.length ? right.map((k) => P[k]()) : (tips[PATH] ? [tips[PATH]] : []);
      render(
        header("Settings · " + title, d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), errBox,
        h("div.body.two",
          h("div.col", { "data-k": "set-l" }, left.map((k) => P[k]())),
          h("div.col", { "data-k": "set-r" }, rightKids)));
      if ((window.__demoHash ? window.__demoHash() : location.hash) === "#geo" && $("#geo")) $("#geo").scrollIntoView();
      clearTimeout(geoSoon);
      if (d.geo.on && (d.geo.phase === 1 || d.geo.phase === 2)) geoSoon = setTimeout(refresh, 1500);
    });
  }

  function login() {
    document.title = "Sign in - FoilGateway";
    const u = h("input", { id: "login-name", autocomplete: "username", placeholder: "Name" }), p = h("input", { id: "login-pass", type: "password", autocomplete: "current-password", placeholder: "Password" });
    const err = h("div.err", { "data-ref": "" });
    const next = sameSitePath(new URLSearchParams(window.__demoSearch ? window.__demoSearch() : location.search).get("next") || "") || "/";
    const go = async (e) => { e.preventDefault(); err.textContent = ""; try { await api("/api/login", { user: u.value, password: p.value }); window.__fgNavigate(next || "/", true); } catch (x) { err.textContent = x.message; } };
    const upd = h("div");
    $("#app").replaceChildren(h("div.solo", h("form.login", { onsubmit: go },
      h("div.brand", h("img", { src: "./s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition"))),
      h("section.panel", h("h2", "Sign in"), upd, h("label", { for: "login-name" }, "Name"), u, h("label", { for: "login-pass" }, "Password"), p, err, h("div", { style: "margin-top:12px" }, h("button", { type: "submit" }, "Sign in"))))));
    fetch("/api/update-pending", { cache: "no-store" }).then((r) => r.ok ? r.json() : null).then((d) => {
      if (d && d.pending) upd.replaceChildren(h("p.notice", h("b", "FoilGateway was just updated. Sign in within " + Math.max(1, Math.ceil((d.left || 0) / 60)) + " minutes to keep the new version, or the previous version comes back.")));
    }).catch(() => {});
    u.focus();
  }

  function setup() {
    document.title = "Setup - FoilGateway";
    const STEPS = ["Welcome", "Admin", "Mode", "Ports", "Settings port", "Safety", "Review", "Apply"];
    const F = { password: "", password2: "" };
    let I = null, W = null, err = "", lost = 0, seen = "", confirming = false, done = null, asked = false, kept = null;
    const root = h("div.solo");
    $("#app").replaceChildren(root);
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const listing = (l) => l.length > 1 ? l.slice(0, -1).join(", ") + " or " + l[l.length - 1] : l[0] || "";
    const steps = () => (done ? done.first : W.first) ? STEPS : STEPS.filter((x) => x !== "Admin");

    async function timed(url, opt, ms) {
      const c = new AbortController();
      const t = setTimeout(() => c.abort(), ms);
      try { return await fetch(url, Object.assign({ cache: "no-store", signal: c.signal }, opt)); } finally { clearTimeout(t); }
    }
    async function info() {
      const r = await timed("/api/setup/info", { credentials: "same-origin" }, 3000);
      const d = await r.json().catch(() => ({}));
      if (r.status === 401 && d.redirect) {
        if (done || confirming) return null;
        if (asked && W && W.applied && d.redirect !== "/setup") { done = Object.assign({ here: I && I.here, kept_setup_addr: false, ip_mode: "" }, kept || W); draw(); return null; }
        window.__fgNavigate(d.redirect || "/", true); return null;
      }
      if (!r.ok) throw new Error(d.error || "The gateway answered " + r.status + ".");
      return d;
    }
    async function save(fields) {
      err = "";
      try { W = await api("/api/setup/state", fields); } catch (e) { if (e.message !== "redirect") err = e.message; }
      draw();
    }
    let go = (step, fields) => save(Object.assign({ step }, fields || {}));

    function moveNote(when) {
      if (!I.here || !W.lan.length || W.lan.includes(I.here) || W.wan === I.here || I.here === "br-fgw") return null;
      return h("p.notice", "This computer is on " + I.here + ", which you haven't picked. ", when, h("b", "move this computer's cable to " + listing(W.lan)),
        ". The page finds the gateway again by itself. It can take your computer up to a minute to get an address there.");
    }

    function stepBody(name) {
      if (name === "Welcome") {
        return [h("h2", "Set up FoilGateway"), h("p", "FoilGateway sits in the cable path and filters what crosses it. Next you choose whether it sits between the internet and your switch, or between your existing router and your switch."),
          h("p", "Until setup is done, every port answers, so it doesn't matter where the cable is right now. You pick which port does what in a moment."),
          h("p", "Nothing on the network changes until the last step, and that step undoes itself unless this browser can still reach the gateway afterwards."),
          h("p.mute", "Connected from " + I.client_ip + (I.here ? " on " + I.here : "") + ". Gateway " + (I.hostname || "") + ".")];
      }
      if (name === "Admin") {
        const u = h("input", { value: W.user || "admin", autocomplete: "username", id: "su", style: "width:100%" });
        const p1 = h("input", { type: "password", value: F.password, oninput: (e) => F.password = e.target.value, autocomplete: "new-password", style: "width:100%" });
        const p2 = h("input", { type: "password", value: F.password2, oninput: (e) => F.password2 = e.target.value, autocomplete: "new-password", style: "width:100%" });
        return [h("h2", "Admin account"), h("p", "This is who signs in to these pages. You can add more admins later."), h("label", "Name"), u, h("label", "Password (at least 10 characters)"), p1, W.has_password ? h("p.hint", "Already set. Leave both boxes empty to keep it.") : null, h("label", "Same password again"), p2];
      }
      if (name === "Mode") {
        const pick = (id) => () => save({ placement: id });
        const card = (id, label, plain, when, pros, cons, see, no, caution) => {
          const on = (W.placement || "router_switch") === id;
          return h("div.portrow" + (on ? ".here" : ""), { onclick: pick(id), role: "button", tabindex: 0 },
            h("b", label),
            h("div",
              h("div", plain),
              h("div.mute", when),
              h("div", { style: "margin-top:6px" }, h("b", "Pros"), h("ul.compact", pros.map((x) => h("li", x)))),
              cons.length ? h("div", h("b", "Cons"), h("ul.compact", cons.map((x) => h("li", x)))) : null,
              caution ? h("p.hint", h("b", "Caution: "), caution) : null,
              h("p.hint", "Can see: " + see),
              h("p.hint", "Cannot see: " + no)),
            h("div.acts", on ? h("span.pill.handled", "Selected") : h("button.quiet", { onclick: (e) => { e.stopPropagation(); pick(id)(); } }, "Select")));
        };
        return [h("h2", "Where Does FoilGateway Sit?"),
          h("p", "Both options place FoilGateway as a bridge (a transparent connection that filters traffic without changing IP addresses). Connect WAN (the cable going out to your internet/router) and LAN (the cable going to your switch, Wi-Fi, or devices). Everything behind the LAN port is protected."),
          h("div.ports",
            card("internet_switch", "Between Internet and Switch",
              "Modem / fiber box (ONT) → FoilGateway → switch (and Wi-Fi access points).",
              "Plugged straight into your modem / fiber box, with your switch or Wi-Fi behind FoilGateway. Turn on the Router module after setup so FoilGateway handles internet sharing (NAT) and automatic device IP addresses (DHCP).",
              ["WAN faces your modem / fiber box", "LAN faces your switch and Wi-Fi", "Devices behind the LAN port are protected"],
              [],
              "Traffic between devices behind FoilGateway and the rest of the network. Not traffic between two devices on the same switch or Wi-Fi.",
              "Anything upstream of the WAN port.",
              "Place the cables correctly; a WAN/LAN swap means no path through."),
            card("router_switch", "Between Router and Switch",
              "Modem / fiber box (ONT) → existing router → FoilGateway → switch / Wi-Fi.",
              "Plugged between your existing router and your switch or devices (an invisible inline bridge). Your current router keeps handing out IP addresses (DHCP), and FoilGateway filters traffic without changing any device settings.",
              ["WAN faces your existing router", "LAN faces your switch and Wi-Fi", "Devices behind the LAN port are protected", "Simple setup if a router is not needed."],
              ["Anything upstream of the WAN port (including the router and its upstream) is not filtered", "If your router is your Wi-Fi provider, then Wi-Fi devices are not filtered."],
              "Traffic between devices behind FoilGateway and the rest of the network. Not traffic between two devices on the same switch or Wi-Fi.",
              "Anything upstream of the WAN port (including the router and its own upstream).")),
          h("p.mute", "You can change cables later; re-run Setup if ports move.")];
      }
      if (name === "Ports") {
        const guess = I.wan_guess ? h("p.hint", I.wan_guess + " got its address from another router, so it's picked as WAN. Change it if that's wrong.") : null;
        return [h("h2", "Which port is which"),
          W.placement === "internet_switch"
            ? h("p", "Select ", h("b", "WAN"), " (the cable going out to your internet/router) for your modem / fiber box (ONT), and ", h("b", "LAN"), " (the cable going to your switch, Wi-Fi, or devices). You can pick more than one LAN port. Use Blink to see which socket is which.")
            : h("p", "Select ", h("b", "WAN"), " (the cable going out to your internet/router) for your existing router, and ", h("b", "LAN"), " (the cable going to your switch, Wi-Fi, or devices). You can pick more than one LAN port. Use Blink to see which socket is which."),
          h("p.hint", W.placement === "internet_switch" ? "Your WAN port faces the internet, so settings and SSH (secure remote command-line access) answer only from your own devices." : "Your devices keep the addresses your router gives them. Settings and SSH (secure remote command-line access) answer from both sides."),
          h("div", { id: "portlist" }, portPicker(I.ports, W.lan, W.wan, (n, r) => { const sel = { lan: W.lan.slice(), wan: W.wan }; pickRole(sel, n, r); save(sel); }, blink)),
          guess,
          W.wan && !(I.ports.find((p) => p.name === W.wan) || {}).link ? h("p.hint", "No cable in " + W.wan + " yet. That's fine; plug it in whenever you like.") : null,
          moveNote("After you press Apply, ")];
      }
      if (name === "Settings port") {
        return [h("h2", "Settings port"), h("p", "These pages answer over HTTPS on this port. 8443 is fine unless something else uses it."),
          h("input", { type: "number", min: 1, max: 65535, value: W.admin_port, id: "sp" }),
          h("p.hint", "The certificate is made on the gateway itself, so the browser warns about it once for each address. That's expected.")];
      }
      if (name === "Safety") {
        return [h("h2", "Management safety"), h("p", "The computers listed here can always open these pages and SSH, whatever rules you set later. They do not get extra internet access. Their rules come first and can't be overridden from these pages."),
          h("p.notice", "Add at least the computer you’re using now. It can always get back in, whatever you change later. Safety computers can open the settings pages and connect over SSH. Both require signing in."),
          h("label.check", h("input", { type: "checkbox", checked: W.safety, onchange: (e) => save({ safety: e.target.checked, safety_hosts: $("#sh").value }) }), "Keep Management Safety On (Recommended)"),
          h("label", "Always-Allowed Computers"), h("input", { value: W.safety_hosts || (I.client_ip.includes(".") ? I.client_ip : ""), id: "sh", style: "width:100%" }),
          h("p.hint", "Filled in with this computer (" + I.client_ip + "). Add more separated by commas."),
          h("label", "New devices get"), h("div.seg", ["normal", "lan_only"].map((p) => h("button" + ((W.new_devices || "normal") === p ? ".on." + p : ""), { onclick: () => save({ new_devices: p, safety_hosts: $("#sh").value }) }, POLICY[p])))];
      }
      if (name === "Review") {
        return [h("h2", "Check before applying"),
          W.note ? h("p.notice", W.note) : null,
          h("dl.review",
            W.first ? [h("dt", "Admin"), h("dd", W.user)] : null,
            h("dt", "WAN"), h("dd", W.wan), h("dt", "LAN"), h("dd", W.lan.join(", ")),
            h("dt", "Placement"), h("dd", (W.placement === "internet_switch") ? "Between Internet and Switch" : "Between Router and Switch"),
            h("dt", "Mode"), h("dd", "Bridge"),
            h("dt", "Settings page"), h("dd", "https://" + I.name + ":" + W.admin_port + ", or the address your router gives the gateway, port " + W.admin_port),
            h("dt", "Safety"), h("dd", W.safety ? "on, always allowed: " + W.safety_hosts : "off"),
            h("dt", "New devices"), h("dd", POLICY[W.new_devices || "normal"])),
          h("p", "Applying loads the rules and joins the ports into one bridge. The network drops for a few seconds while that happens. Then this page has to reach the gateway again; if it can't within a few minutes, the bridge comes apart and the ports go back the way they were."),
          moveNote("When you press Apply, "),
          W.safety ? null : h("p.notice", "Safety is off. A bad rule could lock you out.")];
      }
      if (done) {
        W = done;
        return [h("h2", "Done"), h("p.notice.ok", W.placement === "internet_switch" ? "The bridge stays. " + done.wan + " goes to your modem or fiber box, " + done.lan.join(", ") + " to your switch or devices." : "The bridge stays. " + done.wan + " goes to your existing router, " + done.lan.join(", ") + " to your devices."),
          done.ip_mode === "fixed"
            ? h("p", "Find the gateway at https://" + I.name + ":" + W.admin_port + " or at the fixed address you gave it." + (W.placement === "internet_switch" ? " This page and SSH answer only from your own devices." : " SSH works from both sides."))
            : h("p", "From now on, open FoilGateway at ", h("b", "https://" + I.name + ":" + W.admin_port + "/"), ". In a few seconds the gateway may move to the address your router keeps for it, and this page would stop answering. If that name doesn't open on this computer, use the address your router lists for FoilGateway." + (W.placement === "internet_switch" ? " This page and SSH answer only from your own devices." : " SSH works from both sides.")),
          h("p", "Remote Desktop from outside (port 3389) stays blocked by default. Devices on your home network can still use it; FortNox (the strictest protection level) blocks that too. Open it for one device on Ports only if you need it."),
          h("p", "You start in Audit (logs what would be blocked without blocking it). When you leave Audit, FoilGateway applies the Normal protection level. ", h("a", { href: "/firewall/coach" }, "Best Practices"), " can walk you through the rest."),
          done.ip_mode === "fixed" ? h("p", h("a.btn", { href: W.first ? "/login" : "/" }, W.first ? "Sign in" : "Open the dashboard"))
            : h("p", h("a.btn", { href: "/", onclick: (e) => { e.preventDefault(); window.__fgNavigate("/", true); } }, (W.first ? "Sign In at " : "Open the Dashboard at ") + I.name))];
      }
      const a = W.applied || {};
      return [h("h2", "Waiting for this page to check in"), h("p", { id: "applying" }, "The bridge is up. It's kept once this page reaches the gateway through it. If that doesn't happen in ", h("b", { id: "left" }, String(a.left || 0)), " seconds, it comes apart again."),
        moveNote("Now ")];
    }

    function draw() {
      if (!I || !W) return;
      const list = steps();
      const name = done ? "Apply" : W.applied ? "Apply" : list.includes(W.step) ? W.step : list[0];
      const at = list.indexOf(name);
      const next = list[at + 1], prev = list[at - 1];
      const fields = () => {
        if (name === "Admin") {
          const user = $("#su").value.trim();
          if (!W.has_password || F.password) {
            if (F.password.length < 10) return "The password needs at least 10 characters.";
            if (F.password !== F.password2) return "The two passwords aren't the same.";
          }
          return { user, password: F.password };
        }
        if (name === "Ports" && (!W.wan || !W.lan.length)) return "Pick one WAN port and at least one LAN port.";
        if (name === "Settings port") return { admin_port: Number($("#sp").value) };
        if (name === "Safety") {
          if (W.safety && !$("#sh").value.trim()) return "Add at least one computer, or turn safety off.";
          return { safety_hosts: $("#sh").value };
        }
        return {};
      };
      const onNext = async () => {
        const f = fields();
        if (typeof f === "string") { err = f; draw(); return; }
        if (name === "Review") { apply(); return; }
        await go(next, f);
        if (!err) { F.password = ""; F.password2 = ""; }
      };
      const nav = name === "Apply" ? null : h("div.nav-btns", prev ? h("button.quiet", { onclick: () => go(prev) }, "Back") : h("span"),
        h("button", { onclick: onNext }, name === "Review" ? "Apply" : name === "Welcome" ? "Start" : "Next"));
      root.replaceChildren(h("div.wizard",
        h("div.brand", h("img", { src: "./s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition · " + (W.first ? "first setup" : "setup")))),
        h("div.steps", list.map((x, k) => h("span" + (k === at ? ".on" : k < at ? ".done" : ""), x))),
        h("section.panel", stepBody(name), h("div.err", err), nav),
        done ? null : h("p.foot", "During setup the gateway answers on every port, also at https://" + I.name + ":" + I.port + " where your computer supports .local names. If your network has no router handing out addresses, connect to https://" + I.fallback_addr + ":" + I.port + ".")));
    }

    async function blink(port) {
      try { await api("/api/setup/blink", { port }); } catch (e) {   }
      tick();
    }

    async function apply() {
      err = "";
      try {
        await api("/api/setup", {});
        await tick();
      } catch (e) { if (e.message !== "redirect") { err = e.message; draw(); } }
    }

    async function confirm() {
      if (confirming) return;
      confirming = true;
      try {
        asked = true;
        const r = await timed("/api/setup/confirm", { method: "POST", headers: { "X-FG": "1" }, credentials: "same-origin" }, 30000);
        const d = await r.json().catch(() => ({}));
        if (r.ok && d.kept) { done = Object.assign({ here: d.here, kept_setup_addr: d.kept_setup_addr, ip_mode: d.ip_mode }, kept || W); draw(); }
        else if (r.ok && !d.applied && d.wizard) { W = d.wizard; draw(); }
      } catch (e) {   }
      confirming = false;
    }

    function others() {
      const port = I ? I.port : location.port;
      const list = [location.origin, "https://" + (I ? I.name : "foilgateway.local") + ":" + port, "https://" + (I ? I.fallback_addr : "192.168.30.1") + ":" + port,
        "https://" + (I ? I.last_try : "169.254.42.1") + ":" + port];
      return list.filter((x, k) => list.indexOf(x) === k).map((o, k, all) => ({ o, quiet: k === all.length - 1 && o.includes("169.254.") }));
    }
    async function reachable(origin) {
      try {
        const same = origin === location.origin;
        const r = await timed(origin + "/api/ping", { mode: same ? "same-origin" : "no-cors" }, 2500);
        return same ? r.ok : true;
      } catch (e) { return false; }
    }
    async function reconnect() {
      const tries = others().map((t) => Object.assign(t, { state: "trying" }));
      const draw2 = () => root.replaceChildren(h("div.wizard",
        h("div.brand", h("img", { src: "./s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition · setup"))),
        h("section.panel.lost",
          h("h2", "Lost the gateway, looking for it"),
          h("p", "That's expected after a cable moves or the gateway restarts. Setup is saved on the gateway; you'll be back on the same step (" + (W ? W.step : "") + ")."),
          h("ul.tries", tries.filter((t) => !t.quiet).map((t) => h("li", h("span.dot." + (t.state === "found" ? "ok" : "warn"), ""), h("a", { href: t.o + "/setup" }, t.o), h("span.mute", " " + (t.state === "found" ? "found" : "not answering yet"))))),
          W && W.applied ? h("p", "While the bridge comes up the gateway's address can change. It's usually back within a minute.") : null,
          h("p.hint", "If a link doesn't open by itself, click it. The browser may warn about the certificate once for a new address."))));
      draw2();
      for (;;) {
        for (const t of tries) {
          if (await reachable(t.o)) {
            t.state = "found"; draw2();
            if (t.o === location.origin) { lost = 0; seen = ""; await tick(); return; }
            window.__fgNavigate("/setup", true); return;
          }
        }
        await sleep(1500);
      }
    }

    async function tick() {
      let d;
      try { d = await info(); } catch (e) { d = undefined; }
      if (d === null || done) return;
      if (d === undefined) {
        if (++lost >= 2 && !done) await reconnect();
        return;
      }
      lost = 0;
      const firstLoad = !I;
      I = d; W = d.wizard;
      if (firstLoad && W.step === "Ports" && !W.wan && !W.lan.length) prefill();
      const key = JSON.stringify([I.ports, I.here, W.step, W.applied && W.applied.left, W.note]);
      const typing = ["Admin", "Settings port", "Safety"].includes(W.step) && !W.applied;
      if (key !== seen && (!typing || firstLoad)) { seen = key; draw(); }
      if (W.applied && !kept) kept = { wan: W.wan, lan: W.lan, first: W.first, placement: W.placement, admin_port: W.admin_port };
      if (W.applied) confirm();
    }
    function prefill() {
      const sel = { wan: I.wan_guess || "", lan: [] };
      const here = I.here && I.here !== sel.wan ? I.here : (I.ports.find((p) => p.name !== sel.wan) || {}).name;
      if (here) sel.lan.push(here);
      save(sel);
    }
    const _go = go;
    go = async (step, fields) => { await _go(step, fields); if (step === "Ports" && !W.wan && !W.lan.length) prefill(); };

    (async function loop() {
      for (;;) { if (!done) await tick(); await sleep(1500); }
    })();
  }

  const routerOn = (st) => !!(st && st.modules && st.modules.router && st.modules.router.on);
  const ROUTER_SUBS = [["/router", "Overview"], ["/router/wan", "WAN"], ["/router/dualwan", "Dual-WAN"], ["/router/dhcp", "DHCP"], ["/router/vlans", "VLANs"], ["/router/forwards", "Port Forwards"], ["/router/vpn", "VPN"], ["/router/qos", "QoS"]];
  const mbps = (bps) => { const n = Number(bps) || 0; return n >= 1e9 ? (n / 1e9).toFixed(n < 1e10 ? 1 : 0) + " Gb/s" : n >= 1e6 ? Math.round(n / 1e6) + " Mb/s" : n >= 1e3 ? Math.round(n / 1e3) + " kb/s" : n > 0 ? Math.round(n) + " b/s" : "0 Mb/s"; };
  const atTime = (t) => when(t).replace(/^Today /, "");
  const linkSpeed = (m) => m >= 1000 ? (m / 1000) + " Gb/s" : m + " Mb/s";
  const v6 = (a) => String(a || "").split(":").flatMap((g, i) => i ? [":", h("wbr"), g] : [g]);
  const xlink = (href, t) => h("a.xlink", { href }, t + " ›");
  const ip4n = (v) => { const p = String(v || "").trim().split("."); return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && +x <= 255) ? p.reduce((a, x) => a * 256 + +x, 0) : null; };
  const n2ip = (n) => [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255].join(".");
  function dnsIpProblem(v, lan, plen, start, end, reserved) {
    v = String(v || "").trim(); if (!v) return null;
    const n = ip4n(v), l = ip4n(lan); if (n == null) return v + " isn't an IPv4 address, like 10.10.10.3.";
    if (l == null || !plen) return null;
    const mask = plen ? (0xffffffff << (32 - plen)) >>> 0 : 0, net = (l & mask) >>> 0, bc = (net | ~mask) >>> 0;
    const span = n2ip(net + 1) + " to " + n2ip(bc - 1);
    if (((n & mask) >>> 0) !== net) return v + " isn't on the LAN network " + n2ip(net) + "/" + plen + ". Use an address from " + span + ".";
    if (n === net || n === bc) return v + " is the network's own " + (n === net ? "start" : "end") + " address, not one a device can use. Use an address from " + span + ".";
    const s = ip4n(start), e = ip4n(end);
    if (s != null && e != null && n >= s && n <= e) return v + " is inside the DHCP range (" + start + " to " + end + "), so DHCP could give it to a device. Pick an address outside the range.";
    const r = (reserved || []).find((x) => x.ip === v);
    if (r) return v + " is reserved for " + (r.name || "a device") + ". Pick a free address.";
    return null;
  }
  let dnsLive = null;
  ["input", "change"].forEach((t) => document.addEventListener(t, (e) => { const id = e.target && e.target.id;
    if (dnsLive && id && id.startsWith(dnsLive.pre) && /(dns_ip|lan_ip|prefix_len|start|end)$/.test(id)) dnsLive.fn(); }));
  function dnsIpField(id, v, lan, plen, err, dnsOn) {
    if (!dnsOn) return h("div.fld", { style: "margin-top:4px" }, h("label", { for: id }, "DNS address"),
      h("input", { id, value: "", placeholder: "Not in use", disabled: true, style: "max-width:260px" }),
      h("p.hint", { style: "margin:4px 0 0" }, "Used only while the DNS module is on. Until then, DHCP hands out your provider's DNS servers or the custom ones you choose. ", xlink("/settings/modules", "Modules")));
    return h("div.fld", { style: "margin-top:4px" }, h("label", { for: id }, "DNS address"),
      h("input" + (err ? ".bad" : ""), { id, value: v, placeholder: lan || "", style: "max-width:260px" }),
      err ? h("p.err", { style: "margin:4px 0 0" }, err)
        : h("p.hint", { style: "margin:4px 0 0" }, "Leave this as the default" + (lan ? " (" + lan + ", the router's own address)" : "") + " for most networks. If you want devices to use a different address for DNS, enter it here and this gateway also takes that address and answers DNS on it. Example: router 192.168.1.1, DNS 192.168.1.2. This does not point devices to an outside DNS server. It must be on the same subnet and outside the DHCP range."));
  }

  const kv = (pairs) => h("div.kv", pairs.filter(Boolean).map(([k, v]) => [h("span", k), h("span", v)]));
  const spinner = () => h("span.spin");
  const loadingPanel = (t) => panel(t, null, h("p.empty", spinner(), "Loading"));
  function routerStatusLines(st) {
    const r = st.router || {}, w = r.wan || {}, ms = st.modules.router.state;
    const wanLine = { up: () => h("span.ok", "WAN " + w.port + " up"), down: () => h("span.bad", "WAN " + w.port + " no IP"), connecting: () => h("span.warn", "WAN " + w.port + " connecting"), failover: () => h("span.warn", "WAN failover to " + w.active_port) }[w.state];
    const lan = r.lan || [];
    const lanUp = lan.filter((p) => p.link).map((p) => p.name), lanDown = lan.filter((p) => !p.link).map((p) => p.name);
    return [
      h("div", "Router ", ms === "switching" ? h("span.warn", "switching over") : h("span.ok", "on")),
      h("div", wanLine ? wanLine() : h("span.mute", "WAN checking")),
      h("div", lan.length ? [lanUp.length ? h("span.ok", "LAN " + lanUp.join(", ") + " link") : null, lanUp.length && lanDown.length ? " " : null, lanDown.length ? h("span.bad", "LAN " + lanDown.join(", ") + " no cable") : null] : h("span.bad", "LAN missing")),
    ];
  }

  function router() {
    const sub = ROUTER_SUBS.find(([u]) => u === PATH) || ROUTER_SUBS[0];
    shell("Router · " + sub[1]);
    ({ "/router": overview, "/router/wan": wan, "/router/dhcp": dhcp, "/router/vlans": vlans, "/router/forwards": forwards, "/router/vpn": vpn, "/router/qos": qos, "/router/dualwan": dualwan })[sub[0]]();

    function page(d, notice, ...body) {
      statusBox(d.status);
      if (!routerOn(d.status)) { window.__fgNavigate("/settings/modules", false); return; }
      render(header("Router · " + sub[1], d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), notice, ...body);
    }
    function loading(...body) { render(h("div.head", h("h1", "Router · " + sub[1])), ...body); }

    let NATMORE = false;
    function natNotice(w, where) {
      if (!w || !(w.double_nat || w.cgnat) || !w.ip) return null;
      const self = w.double_nat && /^169\.254\./.test(w.ip);
      const lead = w.cgnat ? "Your provider shares this address. " : self ? "No address from upstream. " : "Another router is in front of FoilGateway. ";
      const what = w.cgnat ? w.ip + " is a carrier-grade NAT address, so other customers share the same public address."
        : self ? w.ip + " is a self\u2011assigned address, so nothing upstream handed FoilGateway a real one" + (w.gateway ? " (the router at " + w.gateway + " didn't answer)" : "") + "."
        : w.ip + " is a private address" + (w.gateway ? " from the router at " + w.gateway : "") + ", so traffic is translated twice (double NAT).";
      const more = w.cgnat ? "Browsing and streaming work normally. Port forwards, UPnP, and the VPN can't be reached from the internet, and no setting here can change that. Ask your provider for a public IPv4 address, or use IPv6 where your devices and the service support it."
        : self ? "Devices on the LAN still reach each other, but not the internet. Check the cable and the device in front of FoilGateway."
        : "Browsing and streaming work normally. Port forwards, UPnP, and the VPN only reach your devices if that router also forwards the same ports to FoilGateway at " + w.ip + ", and some games and video calls may have trouble connecting. To fix it, set that router to bridge mode, or make " + w.ip + " its DMZ host.";
      const btn = h("button.small", { onclick: () => { NATMORE = !NATMORE; btn.textContent = NATMORE ? "Hide details" : "What this means"; box.hidden = !NATMORE; } }, NATMORE ? "Hide details" : "What this means");
      const box = h("p", { style: "margin:8px 0 0", hidden: !NATMORE }, more, where === "overview" && !self ? [" ", xlink("/router/forwards", "Port Forwards")] : null);
      return h("div.notice" + (self ? ".bad" : ""), h("b", lead), what, " ", btn, box);
    }

    function overview() {
      let first = true;
      loading(h("div.cards", ["WAN", "WAN IP", "DHCP Leases", "Connections", "Download", "Upload"].map((t) => dnsCard(t, spinner(), "", ""))),
        h("div", { style: "margin-top:14px" }, loadingPanel("Ports")),
        h("div.body.two", { style: "margin-top:14px" }, h("div.col", loadingPanel("WAN Events")), h("div.col")));
      every(5000, async () => {
        const d = await api("/api/router");
        let mwState = null;
        try { mwState = (await api("/api/router/multiwan")).state || null; } catch (e) { mwState = null; }
        first = false;
        const co = d.changeover;
        if (co && co.state === "pending") return page(d, null, h("div.body", h("div.col", panel("Switch-Over", null, switchOver(d, co)))));
        const w = d.wan || {}, L = d.leases || {}, R = d.rate || {}, Q = d.sqm || {};
        const up = w.state === "up" || w.state === "failover";
        let wanCard, ipCard, notice = null;
        const selfIp = w.double_nat && /^169\.254\./.test(w.ip || "");
        const natTag = w.cgnat ? "CGNAT" : selfIp ? "SELF\u2011ASSIGNED" : w.double_nat ? "DOUBLE NAT" : "";
        if (w.state === "up") {
          wanCard = dnsCard("WAN", "Up", "ok", w.port.toUpperCase() + (w.up_secs != null ? " · UP " + dur(w.up_secs).toUpperCase() : ""));
          ipCard = dnsCard("WAN IP", w.ip || "None", "", [natTag, w.pd_len ? "IPV6 /" + w.pd_len + " DELEGATED" : ""].filter(Boolean).join(" · "));
        } else if (w.state === "failover") {
          notice = h("div.notice", h("b", "WAN failover active. "), w.port + " stopped answering" + (w.since ? " at " + atTime(w.since) : "") + ", so traffic moved to WAN 2 on " + w.active_port + ". It moves back by itself once " + w.port + " is up for " + dur(d.failback_secs || 0) + ".");
          wanCard = dnsCard("WAN", "Failover", "warn", "WAN 2 · " + String(w.active_port).toUpperCase() + (w.since ? " SINCE " + atTime(w.since).toUpperCase() : ""));
          ipCard = dnsCard("WAN IP", w.ip || "None", "", String(w.active_port).toUpperCase() + (natTag ? " · " + natTag : ""));
        } else if (w.state === "connecting") {
          wanCard = dnsCard("WAN", "Connecting", "warn", w.step || "");
          ipCard = dnsCard("WAN IP", "Waiting", "", "");
        } else {
          notice = h("div.notice.bad", h("b", "WAN is down. "), w.why || (w.port + " has no IP address."), " Devices on the LAN still reach each other." + (w.retry_secs ? " FoilGateway retries every " + w.retry_secs + " seconds." : ""),
            h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => change("/api/router/wan", { action: "retry" }) }, "Retry Now"), xlink("/router/wan", "WAN settings")));
          wanCard = dnsCard("WAN", "Down", "bad", w.error_since ? "NO IP SINCE " + atTime(w.error_since).toUpperCase() : "NO IP");
          ipCard = dnsCard("WAN IP", "None", "", "NOT ASSIGNED");
        }
        const rateSub = (lim) => !up ? (w.state === "connecting" ? "NOT CONNECTED" : "WAN DOWN") : w.state === "failover" ? String(w.active_port).toUpperCase() : Q.on && lim ? "SQM LIMIT " + lim : "";
        const rateBig = (v) => w.state === "connecting" ? "—" : mbps(up ? v : 0);
        const cards = h("div.cards",
          wanCard, ipCard,
          h("a.card", { href: "/devices", title: "Open Devices" }, h("h2", "DHCP Leases ›"), h("div.big", num(L.used || 0)), h("div.sub", L.used ? "OF " + num(L.size) + " IN RANGE" : "NONE YET")),
          dnsCard("Connections", num(up ? d.conns || 0 : 0), "", "TRACKED NOW"),
          dnsCard("Download", rateBig(R.down_bps), "", rateSub(Q.down_mbps)),
          dnsCard("Upload", rateBig(R.up_bps), "", rateSub(Q.up_mbps)));
        const tiles = h("div.ptiles", (d.ports || []).map((p) => {
          const isWan = p.role === "WAN" || p.role === "WAN 2";
          const cls = p.role === "Unused" && !p.link ? "off" : !p.link ? "bad" : isWan && p.name === w.port && w.state !== "up" && w.state !== "failover" ? (w.state === "connecting" ? "warn" : "bad") : isWan && p.name === w.port && w.state === "failover" ? "bad" : "ok";
          return h("div.ptile.st-" + cls, h("div.ptop", h("b", p.name), h("span.pill.role", p.role)),
            h("div.plink", h("span.ldot"), p.link ? linkSpeed(p.speed_mbps) : "No cable"),
            p.link ? h("div.prate", h("span", h("i", "↓"), mbps(p.rx_bps)), h("span", h("i", "↑"), mbps(p.tx_bps))) : h("div.prate.mute", "No traffic"));
        }));
        const ev = d.events || [];
        const evt = ev.length ? h("ol.tl", ev.map((e) => h("li", h("time", when(e.t)), h("span" + (e.kind ? "." + e.kind : ""), e.text)))) : h("p.empty", "No WAN events yet.");
        const dnsLine = !d.dns ? null : d.dns.source === "module" ? ["FoilGateway DNS · " + (d.dns.servers || []).join(", ") + " ", xlink("/dns", "DNS")]
          : [(d.dns.source === "isp" ? "From your ISP" : "Custom") + ((d.dns.servers || []).length ? " (" + d.dns.servers.join(", ") + ")" : "") + ". " + (DNS_MOD ? "" : "DNS module is off. "), xlink("/router/dhcp", "Change on DHCP")];
        const wanInfo = w.state === "up" ? kv([
          w.gateway && ["Gateway", w.gateway],
          natTag && ["NAT", w.cgnat ? "CGNAT, address shared by your provider" : selfIp ? "Self\u2011assigned, no address from upstream" : "Double NAT, behind " + (w.gateway || "another router")],
          w.ipv6 && ["IPv6 address", v6(w.ipv6)],
          w.prefix && ["Delegated prefix", v6(w.prefix)],
          dnsLine && ["DNS (via DHCP)", dnsLine],
          ["SQM", Q.on ? ["On, " + Q.down_mbps + " down / " + Q.up_mbps + " up Mb/s ", xlink("/router/qos", "QoS")] : ["Off ", xlink("/router/qos", "QoS")]],
          mwState && mwState.enabled ? ["Dual-WAN", [h("span.pill." + (mwState.active === "backup" ? "warn" : "ok"), mwState.active === "backup" ? "On backup WAN" : "On primary WAN"), " ", xlink("/router/dualwan", "Dual-WAN")]] : null,
        ]) : null;
        const mwNotice = mwState && mwState.enabled ? h("p.hint.dw-overview", { id: "router-multiwan", style: "margin:10px 0 0" },
          h("span.pill." + (mwState.active === "backup" ? "warn" : "ok"), mwState.active === "backup" ? "On backup WAN" : "On primary WAN"),
          " Dual-WAN failover is on" + (mwState.backup_iface ? ", backup WAN " + mwState.backup_iface : "") + (mwState.manual_override ? " (manual switch)" : "") + ". ",
          xlink("/router/dualwan", "Dual-WAN settings")) : null;
        page(d, [notice, up ? natNotice(w, "overview") : null, mwNotice], cards,
          h("div", { style: "margin-top:14px" }, panel("Ports", null, (d.ports || []).length ? tiles : h("p.empty", "No ports found."))),
          h("div.body.two", { style: "margin-top:14px" },
            h("div.col", wanInfo ? panel("WAN", null, wanInfo) : panel("WAN Events", null, evt)),
            h("div.col", wanInfo ? panel("WAN Events", null, evt) : null)));
      });
    }

    function switchOver(d, co) {
      const w = d.wan || {};
      const left = () => Math.max(0, co.deadline - Math.floor(Date.now() / 1000));
      const mmss = (n) => Math.floor(n / 60) + ":" + String(n % 60).padStart(2, "0");
      const ring = h("div.ring", { "aria-label": "Time left to keep the router setup" }, mmss(left()));
      clearInterval(window.__fgRing);
      window.__fgRing = setInterval(() => { if (!ring.isConnected) return clearInterval(window.__fgRing); ring.textContent = mmss(left()); }, 1000);
      const wanTxt = w.state === "up" ? [h("span.ok", "up"), " on " + w.port] : w.state === "connecting" ? [h("span.warn", "connecting"), " on " + w.port] : [h("span.bad", "not up yet"), " on " + w.port];
      const leases = co.new_leases ? " and " + co.new_leases + (co.new_leases === 1 ? " device already has a new address" : " devices already have new addresses") : "";
      return h("div.countdown", ring, h("div", h("b", "Keep the new router setup?"),
        h("p", "WAN is ", wanTxt, leases + ". If you don't keep it, everything goes back to bridge mode when the timer ends."),
        h("div.row", { style: "margin-top:8px" },
          h("button", { perm: "admin", onclick: () => change("/api/modules", { module: "router", action: "keep" }) }, "Keep Router Setup"),
          h("button.quiet", { perm: "admin", onclick: () => change("/api/modules", { module: "router", action: "undo" }) }, "Go Back Now"))));
    }

    function wan() {
      let d = null, mode = null, v6mode = null, draft = {};
      const keep = () => document.querySelectorAll("main input[id^='w-'], main select[id^='w-']").forEach((e) => { if (e.type !== "password") draft[e.id] = e.value; });
      loading(h("div.body.two", h("div.col", loadingPanel("WAN"), loadingPanel("WAN IPv6")), h("div.col", loadingPanel("Dual-WAN Failover"))));
      const val = (id) => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
      const field = (id, label, value, attrs) => h("div", h("label", { for: id }, label), h("input", Object.assign({ id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }, attrs || {})));
      every(0, async () => {
        d = await api("/api/router/wan");
        mode = mode || d.mode || "dhcp"; v6mode = v6mode || (d.ipv6 || {}).mode || "pd";
        draw();
      });
      function draw() {
        const f = d.fixed || {}, P = d.pppoe || {}, I = d.ipv6 || {};
        const fields = mode === "pppoe" ? [
            d.pppd_installed === false ? h("div.notice.warn", { style: "margin-bottom:8px" }, h("b", "PPPoE isn't ready on this gateway. "), "Install the ppp package (pppd) on this device to use PPPoE.") : null,
            h("div.grid2", field("w-user", "Username", P.user, { autocomplete: "off" }), field("w-pass", "Password", "", { type: "password", autocomplete: "new-password", placeholder: P.has_password ? "Stored. Type to replace it." : "" }), field("w-mtu", "MTU", d.mtu, { inputmode: "numeric" })),
            h("p.hint", "The password is stored on the gateway only and never shown again.")]
          : mode === "fixed" ? h("div.grid2", field("w-ip", "Address", f.ip), field("w-mask", "Subnet mask", f.mask), field("w-gw", "Gateway", f.gateway), field("w-mtu", "MTU", d.mtu, { inputmode: "numeric" }))
          : h("div.grid2", field("w-mtu", "MTU", d.mtu, { inputmode: "numeric" }), field("w-mac", "MAC address clone (optional)", d.mac_clone, { placeholder: "Only if your ISP locks to one MAC" }));
        const save4 = () => {
          const b = { section: "wan", mode, mtu: val("w-mtu") };
          if (mode === "dhcp") b.mac_clone = val("w-mac");
          if (mode === "fixed") Object.assign(b, { ip: val("w-ip"), mask: val("w-mask"), gateway: val("w-gw") });
          if (mode === "pppoe") { b.user = val("w-user"); const pw = document.getElementById("w-pass").value; if (pw) b.password = pw; }
          change("/api/router/wan", b, () => { draft = {}; refresh(); });
        };
        const v4 = panel("WAN", null,
          h("p.hint", { style: "margin-top:0" }, "WAN port: ", h("b", d.port || "none"), ". Change it on ", xlink("/settings", "Settings, Network & Access, Ports")),
          h("label", "Connection type"), segPick([["dhcp", "DHCP"], ["fixed", "Static IP"], ["pppoe", "PPPoE"]], mode, (v) => { keep(); mode = v; draw(); }),
          fields, h("div.row", { style: "margin-top:10px" }, h("button", { perm: "admin", onclick: save4 }, "Save")));
        const v6f = v6mode === "pd" ? [h("div.grid2", h("div", h("label", { for: "w-pd" }, "Prefix delegation size"), h("select", { id: "w-pd" }, [[56, "/56 (256 networks)"], [60, "/60 (16 networks)"], [64, "/64 (1 network)"]].map(([n, t]) => h("option", { value: n, selected: Number(draft["w-pd"] || I.pd_len || 56) === n }, t))))),
            (I.prefix || I.addr) ? kv([I.prefix && ["Delegated prefix", v6(I.prefix)], I.addr && ["WAN IPv6", v6(I.addr)]]) : null]
          : v6mode === "static" ? h("div.grid2", field("w-v6a", "IPv6 address", I.static_addr), field("w-v6g", "IPv6 gateway", I.static_gw))
          : h("p.hint", "IPv6 is off. Devices use IPv4 only.");
        const save6 = () => change("/api/router/wan", Object.assign({ section: "ipv6", mode: v6mode }, v6mode === "pd" ? { pd_len: Number(val("w-pd")) } : v6mode === "static" ? { addr: val("w-v6a"), gateway: val("w-v6g") } : {}));
        const v6p = panel("WAN IPv6", null, segPick([["pd", "DHCPv6-PD"], ["static", "Static"], ["off", "Off"]], v6mode, (v) => { keep(); v6mode = v; draw(); }), v6f,
          h("div.row", { style: "margin-top:10px" }, h("button", { perm: "admin", onclick: save6 }, "Save")));
        const multi = panel("Dual-WAN Failover", null,
          h("p.hint", { style: "margin-top:0" }, "Automatic failover to a second internet connection is set up on the Dual-WAN Failover page."),
          h("div.row", { style: "margin-top:6px" }, xlink("/router/dualwan", "Open Dual-WAN Failover")));
        page(d, null, h("div.body.two", h("div.col", v4, v6p), h("div.col", multi)));
      }
    }


    function dualwan() {
      let mw = null, ov = null, draft = {}, errText = "", msgText = "", busy = false;
      loading(h("div.body.two", h("div.col", loadingPanel("Dual-WAN Failover")), h("div.col", loadingPanel("Switch Active WAN"))));
      const val = (id) => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
      const keep = () => document.querySelectorAll("main input[id^='dw-'], main select[id^='dw-']").forEach((e) => { draft[e.id] = e.type === "checkbox" ? e.checked : e.value; });
      const field = (id, label, value, attrs) => h("div", h("label", { for: id }, label), h("input", Object.assign({ id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }, attrs || {})));
      const check = (id, label, on, extra) => h("label.check", h("input", Object.assign({ id, type: "checkbox", checked: draft[id] != null ? !!draft[id] : !!on }, extra || {})), " " + label);
      const checked = (id) => { const e = document.getElementById(id); return !!(e && e.checked); };
      every(5000, async () => {
        const [d, r] = await Promise.all([api("/api/router/multiwan"), api("/api/router").catch(() => null)]);
        mw = d; ov = r;
        draw();
      });
      const post = async (path, body) => {
        errText = ""; msgText = ""; busy = true;
        try {
          const res = await api(path, body);
          busy = false;
          return res;
        } catch (e) {
          busy = false;
          errText = e.message === "Still applying…" ? "" : e.message;
          draw();
          return null;
        }
      };
      function switchAsk(target) {
        const names = { primary: "the primary WAN", backup: "the backup WAN", auto: "automatic failover" };
        const go = h("button", { onclick: async () => {
          hideBox();
          const res = await post("/api/router/multiwan/switch", { target });
          if (res) { msgText = target === "auto" ? "Dual-WAN is back on automatic failover." : "Active WAN set to " + names[target] + "."; announce(msgText); draft = {}; refresh(); }
        } }, target === "auto" ? "Use Automatic" : "Switch");
        showBox(h("h3", target === "auto" ? "Go Back to Automatic Failover?" : "Switch the Active WAN?"),
          h("p", target === "auto" ? "Dual-WAN will choose the active connection itself again, based on its health checks." : "Internet traffic moves to " + names[target] + " and stays there until you switch again or go back to automatic."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
      }
      function draw() {
        if (!mw) return;
        const c = mw.config || {}, s = mw.state || {};
        const st = mw.status || {};
        const ports = ((ov && ov.ports) || []).map((p) => p.name).filter((n) => n && n !== st.wan_name);
        const backup = draft["dw-iface"] != null ? draft["dw-iface"] : (c.backup_iface || "");
        if (backup && !ports.includes(backup)) ports.push(backup);
        const mode = draft["dw-mode"] != null ? draft["dw-mode"] : (c.backup_mode || "dhcp");
        const on = !!s.enabled;
        const activeName = s.active === "backup" ? "Backup WAN" + (s.backup_iface ? " (" + s.backup_iface + ")" : "") : "Primary WAN" + (st.wan_name ? " (" + st.wan_name + ")" : "");
        const linkPill = (ok, label) => h("span.pill." + (ok ? "ok" : "bad"), label + (ok ? " answering" : " not answering"));
        const status = panel("Dual-WAN Status", h("span.pill." + (on ? (s.active === "backup" ? "warn" : "ok") : ""), on ? (s.active === "backup" ? "On Backup WAN" : "On Primary WAN") : "Off"),
          kv([
            ["Failover", on ? "On" : "Off"],
            ["Active connection", on ? activeName : h("span.mute", "Primary WAN only")],
            ["Primary WAN", s.primary_ok ? h("span.ok", "Answering health checks") : h("span.bad", "Not answering health checks")],
            ["Backup WAN", !s.backup_iface ? h("span.mute", "Not set") : s.backup_ok ? h("span.ok", "Answering health checks") : h("span.bad", "Not answering health checks")],
            ["Control", s.manual_override ? "Manual: held on " + (s.manual_override === "backup" ? "backup" : "primary") + " WAN" : "Automatic"],
            ["Failovers so far", String(s.failover_count || 0)],
            ["Last switch", s.last_switch_at ? when(s.last_switch_at) : h("span.mute", "Never")],
            ["Last health check", s.last_probe_at ? when(s.last_probe_at) : h("span.mute", "Not yet")],
          ]),
          on ? h("div.row", { style: "margin-top:8px;gap:6px;flex-wrap:wrap" }, linkPill(!!s.primary_ok, "Primary"), s.backup_iface ? linkPill(!!s.backup_ok, "Backup") : null) : null);
        const sw = (target, label) => h("button.small" + (target === "auto" ? ".quiet" : ""), { perm: "admin", disabled: busy || !on || (target === "backup" && !s.backup_iface) || (target !== "auto" && s.manual_override === target) || (target === "auto" && !s.manual_override), onclick: () => switchAsk(target) }, label);
        const switchPanel = panel("Switch Active WAN", null,
          h("p.hint", { style: "margin-top:0" }, "Move internet traffic by hand, or hand control back to automatic failover."),
          h("div.row", { style: "gap:8px;flex-wrap:wrap" }, sw("primary", "Use Primary WAN"), sw("backup", "Use Backup WAN"), sw("auto", "Automatic")),
          !on ? h("p.hint", "Turn on Dual-WAN failover to switch connections.") : null);
        const save = async () => {
          keep();
          const targets = val("dw-targets").split(/[\s,]+/).filter(Boolean);
          const body = {
            enabled: checked("dw-on"),
            backup_iface: val("dw-iface"),
            backup_mode: mode,
            backup_ip: val("dw-ip"),
            backup_prefix: Number(val("dw-prefix")) || 24,
            backup_gateway: val("dw-gw"),
            probe_interval_secs: Number(val("dw-int")) || 5,
            fail_threshold: Number(val("dw-fail")) || 3,
            recover_threshold: Number(val("dw-recover")) || 5,
            auto_failback: checked("dw-failback"),
          };
          if (targets.length) body.probe_targets = targets;
          const res = await post("/api/router/multiwan", body);
          if (res) { draft = {}; msgText = "Dual-WAN settings saved."; announce(msgText); refresh(); }
        };
        const dwOn = draft["dw-on"] != null ? !!draft["dw-on"] : !!c.enabled;
        const dwFields = (getLayout() === "v3" && !dwOn) ? null : [
          h("div.grid2", { style: "margin-top:6px" },
            h("div", h("label", { for: "dw-iface" }, "Backup WAN port"),
              h("select", { id: "dw-iface" }, h("option", { value: "", selected: !backup }, "None"), ports.map((n) => h("option", { value: n, selected: n === backup }, n)))),
            h("div", h("label", { for: "dw-mode" }, "Backup WAN connection"),
              h("select", { id: "dw-mode", onchange: (e) => { keep(); draft["dw-mode"] = e.target.value; draw(); } }, [["dhcp", "DHCP"], ["static", "Static IP"]].map(([k, t]) => h("option", { value: k, selected: k === mode }, t))))),
          mode === "static" ? h("div.grid2", field("dw-ip", "Backup WAN address", c.backup_ip), field("dw-prefix", "Backup WAN prefix length", c.backup_prefix, { inputmode: "numeric" }), field("dw-gw", "Backup WAN gateway", c.backup_gateway)) : null,
          field("dw-targets", "Health check targets (host:port)", (c.probe_targets || []).join(", "), { placeholder: "1.1.1.1:53, 9.9.9.9:53" }),
          h("div.grid2",
            field("dw-int", "Check every (seconds, 2 to 60)", c.probe_interval_secs, { inputmode: "numeric" }),
            field("dw-fail", "Failed checks before failover (1 to 20)", c.fail_threshold, { inputmode: "numeric" }),
            field("dw-recover", "Good checks before moving back (1 to 30)", c.recover_threshold, { inputmode: "numeric" })),
          h("div", { style: "margin-top:6px" }, check("dw-failback", "Move back to the primary WAN by itself when it recovers", c.auto_failback))];
        const settings = panel("Dual-WAN Failover", null,
          h("p.hint", { style: "margin-top:0" }, "When the primary WAN stops answering, internet traffic moves to the backup WAN. A snapshot of your settings is saved before each change."),
          check("dw-on", "Turn on Dual-WAN failover", c.enabled, { onchange: (e) => { keep(); draft["dw-on"] = e.target.checked; draw(); } }),
          dwFields,
          errText ? h("p.err", { role: "alert" }, errText) : null,
          msgText ? h("p.notice.ok", { role: "status" }, msgText) : null,
          h("div.row", { style: "margin-top:10px" }, h("button", { perm: "admin", disabled: busy, onclick: save }, "Save Dual-WAN Settings")));
        page(mw, null, h("div.body.two", h("div.col", { "data-k": "dw-l" }, settings), h("div.col", { "data-k": "dw-r" }, status, (getLayout() === "v3" && !on) ? null : switchPanel)));
      }
    }
    function dhcp() {
      let d = null, err = null, dnsSrc = null, draft = {};
      const keep = () => document.querySelectorAll("main input[id^='d-'], main select[id^='d-']").forEach((e) => { draft[e.id] = e.value; });
      loading(h("div.body.two", h("div.col", loadingPanel("DHCP Server")), h("div.col", loadingPanel("DHCP Leases"))));
      const val = (id) => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
      const field = (id, label, value) => h("div", h("label", { for: id }, label), h("input" + (err && err.field === id.slice(2) ? ".bad" : ""), { id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }));
      const LEASE = [[3600, "1 hour"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"], [604800, "1 week"]];
      every(10000, async () => {
        d = await api("/api/router/dhcp");
        if (!dnsSrc) dnsSrc = (d.dns || {}).source === "custom" ? "custom" : "isp";
        draw();
      });
      async function save() {
        const b = { lan_ip: val("d-lan_ip"), prefix_len: Number(val("d-prefix_len")), start: val("d-start"), end: val("d-end"), lease_secs: Number(val("d-lease_secs")) };
        if (DNS_MOD) { b.dns_ip = val("d-dns_ip") === d.lan_ip ? "" : val("d-dns_ip");
          if (dnsIpProblem(val("d-dns_ip"), b.lan_ip, b.prefix_len, b.start, b.end, (d.leases || []).filter((l) => l.reserved))) return; }
        if (!DNS_MOD) { b.dns_source = dnsSrc; if (dnsSrc === "custom") b.dns_servers = val("d-dns").split(/[\s,]+/).filter(Boolean); }
        err = null; keep();
        try { await change("/api/router/dhcp", b, () => { draft = {}; refresh(); }); }
        catch (e) { err = { msg: e.message, field: e.field || (e.data && e.data.field) }; hideBox(); draw(); }
      }
      function draw() {
        const D = d.dns || {};
        const cur = (id, v) => draft[id] != null ? draft[id] : v;
        const why = DNS_MOD ? dnsIpProblem(cur("d-dns_ip", d.dns_ip || d.lan_ip), cur("d-lan_ip", d.lan_ip), Number(cur("d-prefix_len", d.prefix_len)), cur("d-start", d.start), cur("d-end", d.end), (d.leases || []).filter((l) => l.reserved)) : null;
        dnsLive = DNS_MOD ? { pre: "d-", fn: () => { keep(); draw(); } } : null;
        const dnsIp = dnsIpField("d-dns_ip", cur("d-dns_ip", d.dns_ip || d.lan_ip || ""), d.lan_ip, d.prefix_len, why || (err && err.field === "dns_ip" ? err.msg : null), DNS_MOD);
        const dnsRow = DNS_MOD ? dnsIp
          : D.source === "module"
          ? [h("label", "DNS servers (DHCP option 6)"), h("p.hint", { style: "margin:0" }, "FoilGateway DNS" + ((D.servers || []).length ? " (" + D.servers.join(", ") + ")" : "") + ", set by the DNS module. ", xlink("/dns/settings", "DNS Settings"))]
          : [h("label", "DNS servers (DHCP option 6)"), segPick([["isp", "From ISP"], ["custom", "Custom"]], dnsSrc, (v) => { keep(); dnsSrc = v; draw(); }),
             dnsSrc === "custom" ? h("input" + (err && err.field === "dns" ? ".bad" : ""), { id: "d-dns", value: draft["d-dns"] != null ? draft["d-dns"] : D.source === "custom" ? (D.servers || []).join(", ") : "", placeholder: "For example 9.9.9.9, 149.112.112.112", style: "margin-top:6px" })
               : h("p.hint", { style: "margin:6px 0 0" }, (D.isp_servers || []).length ? "Your ISP's servers now: " + D.isp_servers.join(", ") + "." : "Your ISP hasn't given any DNS servers yet."), dnsIp];
        const prefixes = [[22, "/22 (255.255.252.0)"], [23, "/23 (255.255.254.0)"], [24, "/24 (255.255.255.0)"], [25, "/25 (255.255.255.128)"], [26, "/26 (255.255.255.192)"]];
        const left = panel("DHCP Server", null,
          h("label", "LAN ports"), h("p.hint", { style: "margin:0" }, ((d.lan_ports || []).join(", ") || "None") + ". ", xlink("/settings", "Change on Settings, Network & Access, Ports")),
          h("div.grid2",
            field("d-lan_ip", "LAN IP", d.lan_ip),
            h("div", h("label", { for: "d-prefix_len" }, "Subnet"), h("select" + (err && err.field === "prefix_len" ? ".bad" : ""), { id: "d-prefix_len" }, prefixes.map(([n, t]) => h("option", { value: n, selected: Number(draft["d-prefix_len"] || d.prefix_len) === n }, t)))),
            field("d-start", "DHCP range start", d.start), field("d-end", "DHCP range end", d.end),
            h("div", h("label", { for: "d-lease_secs" }, "Lease time"), h("select", { id: "d-lease_secs" }, LEASE.map(([n, t]) => h("option", { value: n, selected: Number(draft["d-lease_secs"] || d.lease_secs) === n }, t))))),
          dnsRow,
          h("div.row", { style: "margin-top:10px" }, h("button", { id: "d-save", perm: "admin", disabled: !!why, onclick: save }, "Save")));
        const L = d.leases || [];
        const rows = L.map((l) => h("tr",
          h("td", { "data-l": "Device" }, h("div", l.name || h("span.mute", "No name given"), h("br"), h("span.mute", l.private_mac ? "Private MAC address" : l.mac))),
          h("td", { "data-l": "Address" }, h("div", l.ip, l.reserved ? [" ", h("span.pill.off", "Reserved")] : null, l.ipv6 ? [h("br"), h("span.mute", v6(l.ipv6))] : null)),
          h("td", { "data-l": "Lease Ends" }, h("div", l.expires == null ? "Never" : h("span.nowrap", dur(Math.max(0, l.expires - Math.floor(Date.now() / 1000))))))));
        const right = panel("DHCP Leases", L.length ? h("span.mute", num(d.used) + " of " + num(d.size) + " used") : null,
          L.length ? h("table.rtab", h("thead", h("tr", h("th", "Device"), h("th", "Address"), h("th", "Lease Ends"))), h("tbody", rows)) : h("p.empty", "No DHCP leases yet. Devices show here as soon as they ask."),
          h("p.hint", "To add a DHCP reservation, open the device on Devices. ", xlink("/devices", "Open Devices")));
        page(d, err && err.field !== "dns_ip" ? h("div.notice.bad", h("b", "Not saved. "), err.msg) : null, h("div.body.two", h("div.col", left), h("div.col", right)))
      }
    }
    const keepIn = (draft, pre) => document.querySelectorAll("main input[id^='" + pre + "'], main select[id^='" + pre + "']").forEach((e) => { draft[e.id] = e.type === "checkbox" ? e.checked : e.value; });
    const inp = (draft, err, id, label, value, attrs) => h("div", label ? h("label", { for: id }, label) : null,
      h("input" + (err && err.field && id.endsWith("-" + err.field) ? ".bad" : ""), Object.assign({ id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }, attrs || {})));
    const sel = (draft, id, label, opts, cur, cls) => h("div.fld" + (cls ? "." + cls : ""), label ? h("label", { for: id }, label) : null,
      h("select", { id }, opts.map(([v, t]) => h("option", { value: v, selected: String(draft[id] != null ? draft[id] : cur) === String(v) }, t))));
    const vOf = (id) => { const e = document.getElementById(id); return e ? (e.type === "checkbox" ? e.checked : e.value.trim()) : ""; };
    const failNote = (err) => err ? h("div.notice.bad", h("b", "Not saved. "), err.msg) : null;
    const tryChange = async (path, body, st, after) => {
      st.err = null;
      try { await change(path, body, () => { st.draft = {}; st.edit = null; if (after) after(); refresh(); }); }
      catch (e) { st.err = { msg: e.message, field: e.field || (e.data && e.data.field) }; hideBox(); st.draw(); }
    };
    const removeBtn = (st, key, label, run) => st.sure === key
      ? h("button.danger.small", { perm: "admin", onclick: run }, "Remove " + label + "?")
      : h("button.danger.small", { perm: "admin", onclick: () => { st.sure = key; st.draw(); } }, "Remove");
    const acts = (...b) => h("span.acts", b);

    function vlans() {
      const st = { d: null, draft: {}, err: null, edit: null, rules: null, sure: null, pick: null };
      loading(h("div.body.two", h("div.col", loadingPanel("VLANs"), loadingPanel("Inter-VLAN Rules")), h("div.col", loadingPanel("DNS Filtering By VLAN"))));
      every(10000, async () => {
        st.d = await api("/api/router/vlans");
        st.draw();
      });
      const RULE = { allowed: ["Allowed", "ok"], blocked: ["Blocked", "bad"] };
      const post = (b) => tryChange("/api/router/vlans", b, st);
      st.draw = () => {
        const d = st.d, V = d.vlans || [];
        const form = (v) => {
          const p = "v-";
          return h("div", { style: "margin-top:10px" },
            h("label", v.id ? "Edit VLAN " + v.name : "Add a VLAN"),
            h("div.grid2", inp(st.draft, st.err, p + "name", "Name", v.name, { placeholder: "For example IoT" }),
              v.untagged ? h("div", h("label", "Tag"), h("p.hint", { style: "margin:6px 0 0" }, "Untagged (VLAN 1). This is your main LAN."))
                : inp(st.draft, st.err, p + "tag", "Tag (2 to 4094)", v.tag, { inputmode: "numeric" }),
              inp(st.draft, st.err, p + "subnet", "Subnet", v.subnet, { placeholder: "For example 192.168.20.0/24" }), h("div"),
              inp(st.draft, st.err, p + "dhcp_start", "DHCP range start", v.dhcp_start), inp(st.draft, st.err, p + "dhcp_end", "DHCP range end", v.dhcp_end)),
            h("div.row", { style: "margin-top:10px" },
              h("button", { perm: "admin", onclick: () => { keepIn(st.draft, p); post({ action: v.id ? "edit" : "add", id: v.id, name: vOf(p + "name"), tag: v.untagged ? 1 : Number(vOf(p + "tag")), subnet: vOf(p + "subnet"), dhcp_start: vOf(p + "dhcp_start"), dhcp_end: vOf(p + "dhcp_end") }); } }, v.id ? "Save" : "Add VLAN"),
              h("button.quiet", { onclick: () => { st.edit = null; st.err = null; st.draft = {}; st.draw(); } }, "Cancel"),
              v.id && !v.untagged ? removeBtn(st, "v" + v.id, v.name, () => post({ action: "remove", id: v.id })) : null),
            v.id && !v.untagged && v.devices ? h("p.hint", "Removing it moves its " + v.devices + (v.devices === 1 ? " device" : " devices") + " back to " + ((V.find((x) => x.untagged) || {}).name || "the untagged VLAN") + ".") : null);
        };
        const tagPill = (v) => h("span.pill.off", v.untagged ? "VLAN 1 · untagged" : "VLAN " + v.tag);
        const editing = st.edit === "new" ? {} : V.find((v) => v.id === st.edit);
        let left;
        if (!V.length) {
          left = panel("VLANs", null, h("p.empty", "No VLANs. Everything is on one LAN. Add a VLAN to keep IoT devices or guests away from your computers."),
            editing ? form(editing) : h("div.row", h("button", { perm: "admin", onclick: () => { st.edit = "new"; st.draw(); } }, "Add VLAN")));
          return page(d, failNote(st.err), h("div.body.two", h("div.col", left),
            h("div.col", panel("About VLANs", null, h("p.hint", "Each VLAN is its own subnet with its own DHCP range. Your switch must support 802.1Q tagging to carry more than one VLAN on a cable.")))));
        }
        const t = h("table.rtab", h("thead", h("tr", ["VLAN", "Tag", "Subnet", "Devices", ""].map((c) => h("th", c)))),
          h("tbody", V.map((v) => h("tr", h("td", { "data-l": "VLAN" }, v.name), h("td", { "data-l": "Tag" }, tagPill(v)), h("td", { "data-l": "Subnet" }, v.subnet),
            h("td", { "data-l": "Devices" }, String(v.devices || 0)),
            h("td", { "data-l": "" }, acts(h("button.quiet.small", { perm: "admin", onclick: () => { st.edit = v.id; st.err = null; st.draft = {}; st.draw(); } }, "Edit")))))));
        left = panel("VLANs", null, t, editing ? form(editing) : h("div.row", { style: "margin-top:8px" }, h("button", { perm: "admin", onclick: () => { st.edit = "new"; st.draw(); } }, "Add VLAN")));
        const R = st.rules || d.rules || {};
        const nameOf = (id) => id === "wan" ? "WAN" : ((V.find((v) => v.id === id) || {}).name || String(id));
        const cell = (from, to) => {
          if (from === to) return "—";
          const r = (R[from] || {})[to] === "allowed" ? "allowed" : "blocked";
          if (!st.rules) return h("span." + RULE[r][1], RULE[r][0]);
          return h("div.seg.choice.rule", { role: "group", "aria-label": "From " + nameOf(from) + " to " + nameOf(to) },
            Object.entries(RULE).map(([k, [l]]) => h("button" + (k === r ? ".on." + k : ""), { "aria-pressed": String(k === r),
              onclick: () => { if (k !== r) { st.rules[from] = Object.assign({}, st.rules[from], { [to]: k }); st.draw(); } } }, l)));
        };
        const rules = h("table.rtab" + (st.rules ? ".cards" : ""), h("thead", h("tr", h("th", "From"), V.map((v) => h("th", "To " + v.name)), h("th", "To WAN"))),
          h("tbody", V.map((f) => h("tr", h("td", { "data-l": "From" }, f.name), V.map((v) => h("td", { "data-l": "To " + v.name }, cell(f.id, v.id))), h("td", { "data-l": "To WAN" }, cell(f.id, "wan"))))));
        const ruleBtns = st.rules
          ? h("div.row", { style: "margin-top:8px" }, h("button", { perm: "admin", onclick: () => tryChange("/api/router/vlans", { action: "rules", rules: st.rules }, st, () => { st.rules = null; }) }, "Save Rules"), h("button.quiet", { onclick: () => { st.rules = null; st.draw(); } }, "Cancel"))
          : h("div.row", { style: "margin-top:8px" }, h("button.quiet", { perm: "admin", onclick: () => { st.rules = JSON.parse(JSON.stringify(d.rules || {})); st.draw(); } }, "Edit Rules"));
        const reach = panel("Inter-VLAN Rules", null, rules, ruleBtns,
          h("p.hint", "Allowed lets devices on the From VLAN start connections to the other side. Replies to allowed traffic always get through, so a VLAN that's Allowed into another can still use devices there even when the way back is Blocked."),
          h("p.hint", "A new VLAN starts Blocked to your other VLANs, Allowed from your main LAN, and Allowed to WAN. Device rules on Firewall and Ports still apply inside every VLAN."));
        const ON = d.dns_on_lists || [], C = d.dns_choice || {};
        const choiceOf = (v) => C[v.id] && C[v.id].mode === "only" ? C[v.id] : { mode: "all", lists: [] };
        const listsCell = (v) => {
          if (!ON.length) return h("span.mute", "None. No blocklists are on.");
          const c = choiceOf(v);
          if (c.mode === "all") return h("div", h("span.mute", "Every list that's on"), h("br"), ON.join(", "));
          const live = (c.lists || []).filter((n) => ON.includes(n)), off = (c.lists || []).filter((n) => !ON.includes(n));
          return h("div", live.length ? live.join(", ") : h("span.mute", "None"),
            off.length ? h("div.warn", off.join(", ") + (off.length === 1 ? " is" : " are") + " off on Blocklists, so " + (off.length === 1 ? "it isn't" : "they aren't") + " blocking anything.") : null);
        };
        const picker = (v) => {
          const c = st.pick;
          return h("div.pick",
            h("label", "DNS blocklists for " + v.name),
            h("div.seg.choice.modepick", [["all", "Every list that's on"], ["only", "Only these lists"]].map(([k, l]) =>
              h("button" + (c.mode === k ? ".on" : ""), { "aria-pressed": String(c.mode === k), onclick: () => { c.mode = k; st.draw(); } }, l))),
            c.mode === "only" ? ON.map((n) => h("label.check", h("input", { type: "checkbox", checked: c.lists.includes(n),
              onchange: (e) => { c.lists = e.target.checked ? c.lists.concat(n) : c.lists.filter((x) => x !== n); } }), n)) : null,
            h("p.hint", c.mode === "only" ? "Only lists that are on in DNS, Blocklists show here. A list you add there later reaches this VLAN only if you tick it here."
              : "This VLAN follows DNS, Blocklists: every list you turn on there blocks here too."),
            h("div.row",
              h("button", { perm: "admin", onclick: () => tryChange("/api/router/vlans", { action: "dns_lists", id: v.id, mode: c.mode, lists: c.mode === "only" ? c.lists : [] }, st, () => { st.pick = null; }) }, "Save"),
              h("button.quiet", { onclick: () => { st.pick = null; st.draw(); } }, "Cancel")));
        };
        const picking = st.pick && V.find((v) => v.id === st.pick.id);
        const dnsp = DNS_MOD
          ? panel("DNS Filtering By VLAN", null, h("table.rtab", h("thead", h("tr", h("th", "VLAN"), h("th", "DNS Blocklists"), h("th", ""))),
              h("tbody", V.map((v) => h("tr", h("td", { "data-l": "VLAN" }, v.name), h("td", { "data-l": "DNS Blocklists" }, listsCell(v)),
                h("td", { "data-l": "" }, ON.length ? acts(h("button.quiet.small", { perm: "admin", onclick: () => { const c = choiceOf(v); st.pick = { id: v.id, mode: c.mode, lists: c.mode === "only" ? (c.lists || []).filter((n) => ON.includes(n)) : ON.slice() }; st.draw(); } }, "Choose")) : null))))),
              picking ? picker(picking) : null,
              ON.length ? xlink("/dns/lists", "Turn lists on or off on DNS, Blocklists") : h("p.hint", "Turn on lists on ", xlink("/dns/lists", "DNS, Blocklists")))
          : panel("DNS Filtering By VLAN", null, h("p.hint", { style: "margin:0" }, "Every VLAN uses the DNS servers set on ", xlink("/router/dhcp", "DHCP"), " The DNS module is off, so there's no ", h("span.nowrap", "per-VLAN"), " blocking. Turn it on in ", xlink("/settings/modules", "Settings, Modules")));
        const move = panel("Move a Device", null,
          d.mac_vlan_supported === false
            ? h("div.notice", h("b", "Per-MAC VLAN assignment isn't supported by this kernel. "),
                "Tagged 802.1Q VLANs through a managed switch or access point still work normally.",
                (d.mac_vlan_missing && d.mac_vlan_missing.length) ? h("p.hint", { style: "margin:6px 0 0" }, "Missing: " + d.mac_vlan_missing.join(", ") + ".") : null)
            : h("p.hint", { style: "margin:0" }, "Pick a device's VLAN on its card on Devices. ", xlink("/devices", "Open Devices")));
        page(d, failNote(st.err), h("div.body.two", h("div.col", left, reach), h("div.col", dnsp, move)));
      };
    }

    function forwards() {
      const st = { d: null, draft: {}, err: null, edit: null, sure: null };
      loading(h("div.body", h("div.col", loadingPanel("Port Forwards"))));
      every(10000, async () => {
        st.d = await api("/api/router/forwards");
        st.draw();
      });
      const post = (b) => tryChange("/api/router/forwards", b, st);
      const PROTO = [["tcp", "TCP"], ["udp", "UDP"], ["both", "Both"]];
      const extTxt = (f) => (f.proto === "both" ? "TCP and UDP" : f.proto.toUpperCase()) + " " + f.ext_from + (f.ext_to && f.ext_to !== f.ext_from ? " to " + f.ext_to : "");
      const STATE = { working: ["Working", "ok"], offline: ["Device offline", "warn"], error: ["Not working", "bad"] };
      st.draw = () => {
        const d = st.d, F = d.forwards || [], U = d.upnp || {}, M = U.mappings || [];
        const devOpts = [["", "Pick a device…"]].concat((d.devices || []).map((x) => [x.id, x.name]));
        const addRow = (f) => {
          const p = "f-";
          const ports = f.id ? String(f.ext_from) + (f.ext_to && f.ext_to !== f.ext_from ? "-" + f.ext_to : "") : "";
          const go = () => { keepIn(st.draft, p); post({ action: f.id ? "edit" : "add", id: f.id, name: vOf(p + "name"), proto: vOf(p + "proto"), ports: vOf(p + "ports"), device_id: vOf(p + "device_id"), int_port: vOf(p + "int_port") || null }); };
          return [h("label", f.id ? "Edit " + f.name : "Add a port forward"),
            h("div.row", inp(st.draft, st.err, p + "name", null, f.name, { placeholder: "Name", "aria-label": "Name", style: "width:140px" }),
              sel(st.draft, p + "proto", null, PROTO, f.proto || "tcp"),
              inp(st.draft, st.err, p + "ports", null, ports, { placeholder: "Port or range", "aria-label": "External port or range", style: "width:130px" }),
              sel(st.draft, p + "device_id", null, devOpts, f.device_id || "", "grow"),
              inp(st.draft, st.err, p + "int_port", null, f.int_port, { placeholder: "Internal port (same)", "aria-label": "Internal port, blank for the same", style: "width:170px" }),
              h("button", { perm: "admin", onclick: go }, f.id ? "Save" : "Add"),
              f.id ? h("button.quiet", { onclick: () => { st.edit = null; st.err = null; st.draft = {}; st.draw(); } }, "Cancel") : null)];
        };
        const t = F.length ? h("table.rtab", h("thead", h("tr", ["Name", "External Port", "Internal Device", "Internal Port", "Status", ""].map((c) => h("th", c)))),
          h("tbody", F.map((f) => h("tr", h("td", { "data-l": "Name" }, f.name), h("td", { "data-l": "External Port" }, h("span.nowrap", extTxt(f))),
            h("td", { "data-l": "Internal Device" }, f.device_name || h("span.mute", "Device removed")), h("td", { "data-l": "Internal Port" }, f.int_port == null ? "same" : String(f.int_port)),
            h("td", { "data-l": "Status" }, h("span." + (STATE[f.state] || STATE.error)[1], { title: f.error || "" }, (STATE[f.state] || STATE.error)[0]), f.state === "error" && f.error ? [h("br"), h("span.mute", f.error)] : null),
            h("td", { "data-l": "" }, acts(h("button.quiet.small", { perm: "admin", onclick: () => { st.edit = f.id; st.err = null; st.draft = {}; st.draw(); } }, "Edit"),
              removeBtn(st, "f" + f.id, f.name, () => post({ action: "remove", id: f.id }))))))))
          : h("p.empty", "No port forwards. All inbound WAN traffic is blocked unless a LAN device started the connection.");
        const editing = F.find((f) => f.id === st.edit);
        const main = panel("Port Forwards", null, t, addRow(editing || {}), h("p.hint", "Each forward also shows on Ports for that device. Blocking the device there blocks its forwards too."));
        const up = panel("UPnP", null, qs(swBtn(!!U.on, () => post({ action: "upnp", on: !U.on })), "UPnP", "Lets games and apps open ports on their own. Off is safer."),
          !U.on ? null : M.length ? h("table.rtab", h("thead", h("tr", ["Device", "Port", "Since", ""].map((c) => h("th", c)))),
            h("tbody", M.map((m) => h("tr", h("td", { "data-l": "Device" }, m.device || h("span.mute", "Unknown device")), h("td", { "data-l": "Port" }, h("span.nowrap", String(m.proto).toUpperCase() + " " + m.port)),
              h("td", { "data-l": "Since" }, atTime(m.since)), h("td", { "data-l": "" }, acts(h("button.quiet.small", { perm: "admin", onclick: () => post({ action: "upnp_close", id: m.id }) }, "Close")))))))
            : h("p.empty", "No UPnP mappings right now."));
        const opt = panel("Options", null, qs(swBtn(!!d.loopback, () => post({ action: "loopback", on: !d.loopback })), "NAT Loopback", "LAN devices can reach a port forward through your WAN IP."));
        page(d, [failNote(st.err), natNotice(d.wan, "forwards")], h("div.body", { style: "flex:0 0 auto" }, h("div.col", main)), h("div.body.two", { style: "margin-top:14px" }, h("div.col", up), h("div.col", opt)));
      };
    }

    function vpn() {
      const st = { d: null, draft: {}, err: null, sure: null, adding: false, qr: null };
      loading(h("div.body.two", h("div.col", loadingPanel("VPN")), h("div.col", loadingPanel("WireGuard Peers"))));
      every(10000, async () => {
        st.d = await api("/api/router/vpn");
        st.draw();
      });
      const post = (b, after) => tryChange("/api/router/vpn", b, st, after);
      const mb = (n) => n == null ? "" : n >= 1e9 ? (n / 1e9).toFixed(1) + " GB" : Math.round(n / 1e6) + " MB";
      st.draw = () => {
        const d = st.d, P = d.peers || [];
        const p = "w-";
        const hideVpn = getLayout() === "v3" && !d.on;
        const s = qs(swBtn(!!d.on, () => { keepIn(st.draft, p); post({ action: "settings", on: !d.on, port: Number(vOf(p + "port") || d.port), subnet: vOf(p + "subnet") || d.subnet }); }),
          "WireGuard", "Reach your home network from anywhere, and use your home internet on the go.",
          hideVpn ? null : h("div.grid2", { style: "margin-top:6px" }, inp(st.draft, st.err, p + "port", "Listen port", d.port, { inputmode: "numeric" }), inp(st.draft, st.err, p + "subnet", "Tunnel subnet", d.subnet)));
        const left = panel("VPN", null, s, hideVpn ? null : h("div.row", { style: "margin-top:4px" },
          h("button", { perm: "admin", onclick: () => { keepIn(st.draft, p); post({ action: "settings", on: !!d.on, port: Number(vOf(p + "port")), subnet: vOf(p + "subnet") }); } }, "Save")));
        const showQr = async (id) => { try { const r = await api("/api/router/vpn", { action: "qr", id }); st.qr = { id, png: r.qr_png }; } catch (e) { st.err = { msg: e.message }; } st.draw(); };
        const confName = (name) => { const s = String(name || "").replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40); return (s || "foilgateway-vpn") + ".conf"; };
        const downloadConf = async (id, name) => {
          st.err = null;
          try {
            const r = await api("/api/router/vpn", { action: "config", id });
            const a = document.createElement("a");
            a.href = URL.createObjectURL(new Blob([r.conf], { type: "text/plain" }));
            a.download = confName(name || r.name);
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(a.href), 5000);
            announce("WireGuard config downloaded.");
          } catch (e) { st.err = { msg: e.message }; st.draw(); }
        };
        const peers = P.length ? h("table.rtab", h("thead", h("tr", ["Peer", "Tunnel IP", "Allowed IPs", "Last Handshake", ""].map((c) => h("th", c)))),
          h("tbody", P.map((x) => h("tr", h("td", { "data-l": "Peer" }, x.name), h("td", { "data-l": "Tunnel IP" }, x.ip), h("td", { "data-l": "Allowed IPs" }, x.allowed === "all" ? "Everything" : "Trusted only"),
            h("td", { "data-l": "Last Handshake" }, x.connected ? [h("span.ok", "Connected"), x.bytes != null ? ", " + mb(x.bytes) : ""] : x.last_handshake ? atTime(x.last_handshake) : h("span.mute", "Never")),
            h("td", { "data-l": "" }, acts(h("button.quiet.small", { perm: "admin", onclick: () => showQr(x.id) }, "Show QR"), h("button.quiet.small", { perm: "admin", onclick: () => downloadConf(x.id, x.name) }, "Download Config"), removeBtn(st, "p" + x.id, x.name, () => post({ action: "remove", id: x.id }))))))))
          : h("p.empty", "No peers yet. Add one, then scan its QR code with the WireGuard app.");
        const qrPeer = st.qr && (P.find((x) => x.id === st.qr.id) || st.qr);
        const qrBox = st.qr ? h("div.qrbox", { style: "margin-top:10px" }, h("b", "Scan with the WireGuard app on " + (qrPeer.name || "the peer")),
          h("img", { src: st.qr.png, alt: "WireGuard setup QR code", width: 220, height: 220, style: "display:block;background:#fff;padding:8px;border-radius:8px;margin:8px 0;max-width:100%;height:auto" }),
          h("p.hint", "This code holds the peer's key. Anyone who scans it can join your network. On a computer, use Download Config instead and open the file in the WireGuard app."),
          h("div.row", { style: "gap:6px" }, h("button.quiet", { perm: "admin", onclick: () => downloadConf(st.qr.id, qrPeer.name) }, "Download Config"), h("button.quiet", { onclick: () => { st.qr = null; st.draw(); } }, "Done"))) : null;
        const addForm = st.adding ? h("div", { style: "margin-top:10px" }, h("label", "Add a peer"),
          h("div.row", inp(st.draft, st.err, "n-name", null, "", { placeholder: "Name, for example Pixel 10 Pro", "aria-label": "Peer name", style: "width:230px" }),
            sel(st.draft, "n-allowed", null, [["all", "Everything"], ["trusted", "Trusted only"]], "all"),
            h("button", { perm: "admin", onclick: () => { keepIn(st.draft, "n-"); const b = { action: "add", name: vOf("n-name"), allowed: vOf("n-allowed") }; st.err = null;
              change("/api/router/vpn", b, (r) => { st.adding = false; st.draft = {}; if (r && r.peer) st.qr = { id: r.peer.id, name: r.peer.name, png: r.peer.qr_png }; refresh(); })
                .catch((e) => { st.err = { msg: e.message, field: e.field }; hideBox(); st.draw(); }); } }, "Add Peer"),
            h("button.quiet", { onclick: () => { st.adding = false; st.err = null; st.draw(); } }, "Cancel"))) : null;
        const right = panel("WireGuard Peers", null, peers, qrBox, addForm || (st.qr ? null : h("div.row", { style: "margin-top:8px" }, h("button", { perm: "admin", disabled: !d.on, title: d.on ? "" : "Turn WireGuard on first", onclick: () => { st.adding = true; st.draw(); } }, "Add Peer"))),
          h("p.hint", "UDP " + (d.port || "") + " opens on WAN only while this is on. It shows on Firewall as a gateway rule."));
        page(d, failNote(st.err), h("div.body.two", h("div.col", left), h("div.col", hideVpn ? null : right)));
      };
    }

    function qos() {
      const st = { d: null, draft: {}, err: null, details: false };
      loading(h("div.body.two", h("div.col", loadingPanel("SQM")), h("div.col", loadingPanel("QoS Priorities"))));
      every(2000, async () => {
        st.d = await api("/api/router/qos");
        st.draw();
      });
      const post = (b) => tryChange("/api/router/qos", b, st);
      const pr = () => panel("QoS Priorities", null, h("table.rtab", h("thead", h("tr", h("th", "Priority"), h("th", "Traffic"))),
        h("tbody", [["Highest", "Calls and video meetings"], ["High", "Games"], ["Normal", "Everything else"], ["Low", "Big downloads and updates"]].map(([a, b]) => h("tr", h("td", { "data-l": "Priority" }, a), h("td", { "data-l": "Traffic" }, b))))),
        h("p.hint", "QoS priority per device is on its card on Devices. ", xlink("/devices", "Open Devices")));
      const bar = (pct) => h("div.pbar", { role: "progressbar", "aria-valuenow": pct || 0, "aria-valuemin": 0, "aria-valuemax": 100 }, h("span", { style: "width:" + Math.max(0, Math.min(100, pct || 0)) + "%" }));
      st.draw = () => {
        const d = st.d;
        const caps = d.capabilities || null;
        const capNote = caps && caps.supported && caps.note ? h("p.hint", { style: "margin-top:8px" }, "Shaper: " + caps.label + ". " + caps.note) : null;
        let body;
        if (d.state === "unsupported" || (caps && !caps.supported && d.state !== "preparing" && d.state !== "measuring")) {
          const miss = (caps && caps.missing && caps.missing.length) ? "Missing kernel modules or tools: " + caps.missing.join(", ") + "." : "";
          body = h("div.notice", h("b", "Traffic shaping isn't available on this kernel. "),
            (caps && caps.note) || "This device's Linux kernel does not include traffic shaping modules (CAKE or HTB/TBF + fq_codel). Your network works normally without SQM.",
            miss ? h("p.hint", { style: "margin:8px 0 0" }, miss) : null);
        } else if (d.state === "preparing") {
          const P = d.prep || {};
          body = h("div.prep", h("b", "Preparing traffic shaping"), h("p", "The gateway is building the parts SQM needs for this hardware. It takes a few minutes and only happens once. Your network keeps working."),
            bar(P.pct), h("p.mute", "Step " + P.step + " of " + P.steps + ": " + P.label + (P.pct != null ? " · " + P.pct + "%" : "")));
        } else if (d.state === "failed") {
          const F = d.fail || {};
          body = h("div.notice.bad", h("b", "Traffic shaping couldn't be prepared. "), "The gateway couldn't " + F.what + " (step " + F.step + " of " + F.steps + "). Nothing else changed and your network is working normally. ",
            h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => post({ action: "retry" }) }, "Try Again"),
              h("button.small.quiet", { onclick: () => { st.details = !st.details; st.draw(); } }, st.details ? "Hide Details" : "Show Details")),
            st.details ? h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, F.details || "No details were given.") : null);
        } else if (d.state === "setup") {
          body = h("div.prep", h("b", "One-click setup"), h("p", "FoilGateway measures your connection, sets the SQM limits just under your real speed, and keeps them tuned. You don't need to know your plan speeds."),
            h("div.row", { style: "margin-top:8px" }, h("button", { perm: "admin", onclick: () => post({ action: "setup" }) }, "Set Up SQM For Me")), h("p.hint", "The test uses your full connection for about 20 seconds."), capNote);
        } else if (d.state === "measuring") {
          const M = d.measure || {};
          body = h("div.prep", h("b", spinner(), "Measuring your connection"), h("p", M.phase === "upload" ? "Download done: " + num(M.down_mbps) + " Mb/s. Measuring upload now." : "Measuring download now."), bar(M.pct));
        }
        if (body) return page(d, failNote(st.err), h("div.body.two", h("div.col", panel("SQM", null, body)), h("div.col", pr())));
        const p = "q-";
        const save = (over) => { keepIn(st.draft, p); post(Object.assign({ action: "save", on: !!d.on, down_mbps: Number(vOf(p + "down_mbps")), up_mbps: Number(vOf(p + "up_mbps")), auto_tune: !!d.auto_tune }, over)); };
        const hideSqm = getLayout() === "v3" && !d.on;
        const s = panel("SQM", null,
          qs(swBtn(!!d.on, () => save({ on: !d.on })), "SQM", "Smart queue management keeps calls and games smooth while something big downloads (fixes bufferbloat).",
            hideSqm ? null : h("div.grid2", { style: "margin-top:6px" }, inp(st.draft, st.err, p + "down_mbps", "Download limit (Mb/s)", d.down_mbps, { inputmode: "numeric" }), inp(st.draft, st.err, p + "up_mbps", "Upload limit (Mb/s)", d.up_mbps, { inputmode: "numeric" }))),
          hideSqm ? null : qs(swBtn(!!d.auto_tune, () => save({ auto_tune: !d.auto_tune })), "Auto-Tune", "Re-measures every night at 3 AM and adjusts the limits if your speed changed."),
          hideSqm ? null : h("div.row", h("button.small", { perm: "admin", onclick: () => save({}) }, "Save"), h("button.small.quiet", { perm: "admin", onclick: () => post({ action: "test" }) }, "Run Speed Test")), capNote);
        const L = d.latency;
        const ms = (n, cls) => n == null ? h("b.mute", "Not measured") : h("b" + (cls ? "." + cls : ""), n + " ms");
        const lat = panel("Latency Under Load", null, L
          ? [h("div.lat", h("div", h("span.mute", "Idle"), ms(L.idle_ms)), h("div", h("span.mute", "Loaded, SQM off"), ms(L.loaded_off_ms, "bad")), h("div", h("span.mute", "Loaded, SQM on"), ms(L.loaded_on_ms, "ok"))),
             h("p.mute", "Last test: " + (L.at ? when(L.at).replace(/^Today/, "today") : "unknown"))]
          : h("p.empty", "No speed test yet. Run one to see how much SQM helps."));
        page(d, failNote(st.err), h("div.body.two", h("div.col", s), h("div.col", lat, pr())));
      };
    }

  }

  const dnsOn = (st) => !!(st && st.modules && st.modules.dns && st.modules.dns.on);
  const DNS_SUBS = [["/dns", "Overview"], ["/dns/log", "Query Log"], ["/dns/lists", "Blocklists"], ["/dns/upstreams", "Upstreams"], ["/dns/records", "Local Records"], ["/dns/settings", "DNS Settings"]];
  const num = (n) => n == null ? "—" : Number(n).toLocaleString();
  const dnsBar = (n, mx, blk) => h("td", { style: "width:90px" }, h("div.bar" + (blk ? ".blk" : ""), h("span", { style: "width:" + (mx ? Math.round(100 * n / mx) : 0) + "%" })));
  const topTable = (rows, cols, cells, blk, emptyText) => {
    if (!rows || !rows.length) return h("p.empty", emptyText);
    const mx = Math.max(...rows.map((r) => r.n));
    return h("table", h("thead", h("tr", cols.map((c) => h("th", c)), h("th.num", "Queries"), h("th"))),
      h("tbody", rows.map((r) => h("tr", cells(r).map((c) => h("td", c)), h("td.num", num(r.n)), dnsBar(r.n, mx, blk)))));
  };
  const dnsCard = (t, big, cls, sub) => h("div.card", h("h2", t), h("div.big" + (cls ? "." + cls : ""), big), h("div.sub", sub));
  const swBtn = (on, onclick, perm) => h("button.switch" + (on ? ".sw-on" : ".quiet"), { perm: perm || "admin", "aria-pressed": on ? "true" : "false", onclick }, on ? "On" : "Off");
  const qs = (left, title, text, extra) => h("div.qs", h("div", left), h("div", h("b", title), h("p", text), extra || null));
  const stackPick = (opts, cur, pick) => h("div.stack", opts.map(([v, l]) => v === cur ? h("button.isOn", { disabled: true, "aria-pressed": "true" }, l) : h("button.quiet", { perm: "admin", onclick: () => pick(v) }, l)));
  const segPick = (opts, cur, pick) => h("div.seg.choice", opts.map(([v, l]) => h("button" + (v === cur ? ".on" : ""), { onclick: () => pick(v) }, l)));
  const DNS_POST = { pause: "pause", resume: "pause", flush: "flush", list_add: "lists", list_update: "lists", list_update_all: "lists", list_toggle: "lists", list_remove: "lists", starter_set: "lists", record_add: "records", record_remove: "records", forward_add: "records", forward_remove: "records" };
  const dnsAct = (body, after) => {
    const b = Object.assign({}, body);
    if (b.action === "list_update" || b.action === "list_update_all") b.action = "update";
    change("/api/dns/" + (DNS_POST[body.action] || "settings"), b, after);
  };
  const SVC = { running: ["Running", "ok"], paused: ["Paused", "warn"], starting: ["Starting", ""], error: ["Error", "bad"], conflict: ["Conflict", "bad"], off: ["Off", "mute"] };
  const viaText = (via) => via === "caught" ? "CAUGHT ON PORT 53" : via === "both" ? "HANDED OUT AND CAUGHT" : "HANDED OUT BY DHCP";

  function dns() {
    const sub = (DNS_SUBS.find(([u]) => u === PATH) || DNS_SUBS[0]);
    shell("DNS · " + sub[1]);
    const view = { "/dns": overview, "/dns/log": queryLog, "/dns/lists": lists, "/dns/upstreams": upstreams, "/dns/records": records, "/dns/settings": dnsSettings }[sub[0]];
    view();

    function page(d, tools, notice, body) {
      statusBox(d.status);
      if (!dnsOn(d.status)) { window.__fgNavigate("/settings/modules", false); return; }
      render(header("DNS · " + sub[1], d.status, tools), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), notice, body);
    }

    function overview() {
      let range = "24h";
      const RANGES = [["1h", "1 Hour"], ["24h", "24 Hours"], ["7d", "7 Days"], ["30d", "30 Days"]];
      const RLABEL = { "1h": "LAST HOUR", "24h": "LAST 24 HOURS", "7d": "LAST 7 DAYS", "30d": "LAST 30 DAYS" };
      every(5000, async () => {
        const d = await api("/api/dns?range=" + range);
        const s = d.service || {}, t = d.totals, L = d.lists || {};
        const running = s.state === "running" || s.state === "paused";
        const rangeSeg = segPick(RANGES, range, (v) => { range = v; refresh(); });
        let notice = null;
        if (s.state === "paused") notice = h("div.notice", h("b", s.paused_minutes == null ? "Blocking is paused until you resume it. " : "Blocking is paused for " + s.paused_minutes + " more minute" + (s.paused_minutes === 1 ? "" : "s") + ". "), "Every name is being answered, including ads and trackers. ",
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "resume" }) }, "Resume Now")));
        else if (s.state === "conflict") notice = h("div.notice.bad", h("b", "DNS can't start. "), "Another DNS server is already answering on the gateway (" + s.why + "), and FoilGateway won't run a second one. Stop that program, or turn this module off and keep using it. Devices are using your router's DNS until then. ",
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "retry" }) }, "Try Again"), h("button.small.quiet", { perm: "admin", onclick: () => change("/api/modules", { module: "dns", on: false }, () => window.__fgNavigate("/settings/modules", false)) }, "Turn Off DNS Module")));
        else if (s.state === "error") notice = h("div.notice.bad", h("b", s.title || "DNS has a problem. "), s.why + " ",
          s.fix_href ? h("div.row", { style: "margin-top:8px" }, h("a.btn.small", { href: s.fix_href }, s.fix_label)) : null);
        const svc = SVC[s.state] || [s.state || "Unknown", ""];
        const svcSub = s.state === "paused" ? (s.resumes_at == null ? "UNTIL YOU RESUME" : "RESUMES " + when(s.resumes_at).toUpperCase()) : s.state === "conflict" ? "ANOTHER DNS SERVER" : s.state === "error" ? (s.short || "").toUpperCase() : viaText(s.via);
        const noRun = s.state === "conflict" || (s.state === "error" && !t);
        const stopped = "NOT RUNNING";
        const cards = h("div.cards",
          dnsCard("DNS Service", svc[0], svc[1], svcSub),
          dnsCard("Queries", noRun ? "—" : num(t.queries), "", noRun ? stopped : RLABEL[range]),
          dnsCard("Blocked", noRun ? "—" : num(t.blocked), "", noRun ? stopped : RLABEL[range]),
          dnsCard("Blocked Share", noRun ? "—" : t.queries ? (100 * t.blocked / t.queries).toFixed(1) + "%" : "n/a", "", noRun ? stopped : t.queries ? "OF ALL QUERIES" : "NO QUERIES YET"),
          dnsCard("Answered From Cache", noRun ? "—" : !d.cache_on ? "n/a" : t.queries ? Math.round(t.cached_pct) + "%" : "n/a", "", noRun ? stopped : !d.cache_on ? "CACHE OFF" : t.queries ? "AVG REPLY " + t.avg_ms + " MS" : "NO QUERIES YET"),
          L.fetched ? dnsCard("Domains On Lists", num(L.domains), "", L.on + " LIST" + (L.on === 1 ? "" : "S") + " ON") : dnsCard("Domains On Lists", "Not fetched", "warn", "FIRST UPDATE RUNNING"));
        let body;
        if (noRun) {
          const msg = "No queries while DNS isn't running.";
          body = h("div.body.two", { style: "margin-top:14px" }, h("div.col", panel("Queries Over Time", rangeSeg, h("p.empty", msg))), h("div.col", panel("Top Blocked Domains", null, h("p.empty", msg))));
        } else {
          const ch = d.chart || [];
          const mx = Math.max(1, ...ch.map((b) => b.allowed + b.blocked));
          const chart = t.queries ? [h("div.chart", ch.map((b) => h("div", h("span.a", { style: "height:" + Math.round(114 * b.allowed / mx) + "px" }), h("span.b", { style: "height:" + Math.round(114 * b.blocked / mx) + "px" })))),
            h("div.legend", h("span", h("i", { style: "background:#1d6f98" }), "Allowed"), h("span", h("i", { style: "background:#b8463e" }), "Blocked"), h("span", d.bar_label))]
            : h("p.empty", "No queries yet. Lookups show here as soon as a device asks for a name.");
          body = h("div.body.two", { style: "margin-top:14px" },
            h("div.col", panel("Queries Over Time", rangeSeg, chart), panel("Top Domains", null, topTable(d.top_domains, ["Domain"], (r) => [r.name], false, "Nothing yet."))),
            h("div.col", panel("Top Blocked Domains", null, topTable(d.top_blocked, ["Domain"], (r) => [r.name], true, "Nothing blocked yet.")),
              panel("Top Clients", null, topTable(d.top_clients, ["Device", "Address"], (r) => [r.label, r.ip], false, "No devices have asked yet."))));
        }
        const tools = s.state === "running" ? h("button.quiet", { perm: "admin", onclick: pauseAsk }, "Pause Blocking") : null;
        page(d, tools, notice, [cards, body]);
      });
      function pauseAsk() {
        const go = (secs) => { hideBox(); dnsAct({ action: "pause", secs }); };
        showBox(h("h3", "Pause Blocking?"), h("p", "Every name is answered, including ads and trackers, until the time runs out or you resume."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button", { onclick: () => go(900) }, "15 Min"), h("button", { onclick: () => go(3600) }, "1 Hour"), h("button", { onclick: () => go(0) }, "Until I Resume")));
      }
    }

    function queryLog() {
      let q = "", device = "", result = "", live = true, t = null;
      every(2000, async () => {
        if (!live && $("#dnslog")) return;
        const d = await api("/api/dns/log?" + new URLSearchParams({ q, device, result, limit: 500 }));
        const search = h("input", { id: "dns-qlog-search", type: "search", placeholder: "Search domain or device", style: "flex:1 1 240px", value: q, oninput: (e) => { q = e.target.value; clearTimeout(t); t = setTimeout(refresh, 250); } });
        const devSel = h("select", { id: "dns-qlog-dev", "aria-label": "Device", onchange: (e) => { device = e.target.value; refresh(); } }, h("option", { value: "", selected: device === "" }, "All devices"), (d.devices || []).map((x) => h("option", { value: x.id, selected: x.id === device }, x.label)));
        const filt = h("div.row", { style: "margin-bottom:8px" }, search, devSel,
          segPick([["", "All"], ["allowed", "Allowed"], ["blocked", "Blocked"], ["cached", "Cached"]], result, (v) => { result = v; refresh(); }),
          h("div.seg.choice.onoff", h("button" + (live ? ".on" : ""), { onclick: () => { live = true; refresh(); } }, "Live"), h("button" + (live ? "" : ".on"), { onclick: () => { live = false; refresh(); } }, "Paused")));
        const rows = (d.rows || []).map((r) => h("tr", h("td.nowrap", when(r.t)), h("td", r.device), h("td", r.domain.split(".").flatMap((p, i, a) => i < a.length - 1 ? [p + ".", h("wbr")] : [p])), h("td", r.type), h("td", h("span.pill." + r.result, r.result)), h("td.mute", r.why), h("td.num", r.ms + " ms"),
          h("td.acts", r.result === "blocked"
            ? h("button.small.quiet", { perm: "admin", onclick: () => change("/api/list", { list: "white", add: r.domain }) }, "Allow")
            : h("button.small.quiet", { perm: "admin", onclick: () => change("/api/list", { list: "black", add: r.domain }) }, "Block"))));
        const tbl = rows.length ? h("div.scroll", { id: "dnslog", style: "max-height:none" }, h("table", h("thead", h("tr", ["Time", "Device", "Domain", "Type", "Result", "Why"].map((x) => h("th", x)), h("th.num", "Reply"), h("th"))), h("tbody", rows)),
          h("p.foot", "Kept " + d.keep_days + " day" + (d.keep_days === 1 ? "" : "s") + " (change in DNS Settings). Allow adds the exact domain to the Firewall Whitelist, Block adds it to the Blacklist."))
          : h("p.empty", (q || device || result) ? "No queries match. Clear the search or pick All to see everything." : "No queries yet.");
        page(d, null, null, h("div.body.one", panel("Query Log", h("span.mute", "Showing newest " + num(rows.length) + " · " + num(d.total_today) + " today"), filt, tbl)));
      });
    }

    function lists() {
      let urlVal = "", nmVal = "";
      const add = () => [h("label", "Add a list"), h("div.row",
        h("input", { id: "dns-list-url", placeholder: "https://… list address (hosts file, domain list or Adblock format)", style: "flex:1 1 320px", value: urlVal, oninput: (e) => { urlVal = e.target.value; } }),
        h("input", { id: "dns-list-name", placeholder: "Name (optional)", style: "flex:0 1 200px", value: nmVal, oninput: (e) => { nmVal = e.target.value; } }),
        h("button", { perm: "admin", onclick: () => dnsAct({ action: "list_add", url: urlVal, name: nmVal }, () => { urlVal = ""; nmVal = ""; refresh(); }) }, "Add List"))];
      every(4000, async () => {
        const d = await api("/api/dns/lists");
        const L = d.lists || [];
        const busy = L.filter((x) => x.updating).length;
        const wb = (u) => { const out = []; u.split("/").forEach((p, i, a) => { out.push(p + (i < a.length - 1 ? "/" : "")); if (i < a.length - 1) out.push(h("wbr")); }); return out; };
        const rows = L.map((x) => {
          let upd = when(x.fetched_at), note = null;
          if (x.updating) upd = [h("span.spin"), "Updating, " + x.progress + "%"];
          else if (x.error) { upd = h("span.bad", "Failed " + when(x.failed_at)); note = h("div.bad", { style: "margin-top:3px" }, x.error + (x.last_good_at ? " Still using the copy from " + when(x.last_good_at) + "." : "")); }
          else if (!x.fetched_at) { upd = h("span.warn", "Never"); note = h("div.warn", { style: "margin-top:3px" }, "Not downloaded yet. Press Update to fetch it."); }
          return h("tr" + (x.on ? "" : ".off"), h("td.listcell", h("b", x.name), h("div.mute", wb(x.url)), note),
            h("td.num", x.domains == null ? "Not fetched" : num(x.domains)), h("td", upd),
            h("td.acts", h("button.quiet" + (x.updating ? ".busy" : ""), { perm: "admin", disabled: x.updating, onclick: () => dnsAct({ action: "list_update", id: x.id }) }, "Update"),
              x.on ? h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "list_toggle", id: x.id, on: false }) }, "Turn off") : h("button", { perm: "admin", onclick: () => dnsAct({ action: "list_toggle", id: x.id, on: true }) }, "Turn on"),
              h("button.danger", { perm: "admin", onclick: () => ask("Remove Blocklist?", "Remove " + (x.name || x.url) + " from DNS blocklists?", "Remove", () => dnsAct({ action: "list_remove", id: x.id }), true) }, "Remove")));
        });
        const main = L.length ? [h("table", h("thead", h("tr", h("th", "List"), h("th.num", "Domains"), h("th", "Updated"), h("th"))), h("tbody", rows)), add()]
          : [h("p.empty", "No lists yet, so nothing is blocked by list. Add one below, or use a starter set."), h("div.row", h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "starter_set" }) }, "Add Starter Set (StevenBlack, OISD Small)")), add()];
        const allBtn = L.length ? h("button.quiet" + (busy ? ".busy" : ""), { perm: "admin", disabled: !!busy, onclick: () => dnsAct({ action: "list_update_all" }) }, busy ? "Updating " + d.updating_index + " of " + busy : "Update All Now") : null;
        const side = panel("About Blocklists", null, h("p.hint", "Lists update by themselves every day at " + d.update_time + ". A list that fails keeps using its last good copy."),
          d.unique_domains != null ? h("p.hint", "Domains on more than one list count once: " + num(d.unique_domains) + " in use now.") : null,
          h("p.hint", "Each device can use its own lists, on its card in Devices."), h("p.hint", "Threat lists and telemetry stay in Firewall, Hardening, so they aren't offered here."));
        page(d, null, null, h("div.body.dash.dnswide", h("div.col.dnslists", panel("Blocklists", allBtn, main)), h("div.col", side)));
      });
    }

    function upstreams() {
      let provVal = "", cipVal = "", ctlsVal = "", proto = "dot";
      every(5000, async () => {
        const d = await api("/api/dns/settings");
        const PROTO = { plain: "Plain", dot: "DNS over TLS", doh: "DNS over HTTPS" };
        const prov = h("select", { id: "dns-up-prov", onchange: (e) => { provVal = e.target.value; refresh(); } },
          h("option", { value: "", selected: provVal === "" }, "Pick a provider…"),
          (d.providers || []).map((p) => h("option", { value: p.id, selected: p.id === provVal }, p.name)),
          h("option", { value: "custom", selected: provVal === "custom" }, "Other server, by IP address"));
        const cip = h("input", { id: "dns-up-ip", placeholder: "IP address, like 192.168.1.53", style: "flex:1 1 170px", value: cipVal, oninput: (e) => { cipVal = e.target.value; } });
        const ctls = h("input", { id: "dns-up-tls", placeholder: "Name on its certificate, like dns.example.com", style: "flex:1 1 220px", value: ctlsVal, oninput: (e) => { ctlsVal = e.target.value; } });
        const st = (u) => !u.on ? h("span.mute", "Off") : u.state === "ok" ? h("span.ok", "Answering · " + u.ms + " ms") : u.state === "down" ? h("span.bad", "Down since " + when(u.since)) : h("span.mute", "Not checked yet");
        const wb = (a) => { const out = []; a.split("/").forEach((p, i, arr) => { out.push(p + (i < arr.length - 1 ? "/" : "")); if (i < arr.length - 1) out.push(h("wbr")); }); return out; };
        const U = d.upstreams || [];
        const tbl = U.length ? h("table", h("thead", h("tr", ["Upstream", "Address", "Protocol", "Status"].map((x) => h("th", x)), h("th"))), h("tbody", U.map((u) => h("tr" + (u.on ? "" : ".off"),
          h("td.nowrap", h("b", u.name)), h("td", { style: "overflow-wrap:normal" }, wb(u.address)), h("td.nowrap", PROTO[u.proto]), h("td", st(u)),
          h("td.acts", h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "upstream_toggle", id: u.id, on: !u.on }) }, u.on ? "Turn off" : "Turn on"), h("button.danger", { perm: "admin", onclick: () => ask("Remove Upstream?", "Remove " + (u.name || u.addr) + " from DNS upstreams?", "Remove", () => dnsAct({ action: "upstream_remove", id: u.id }), true) }, "Remove"))))))
          : h("p.empty", "No upstreams. Add one so FoilGateway can look up names.");
        const pseg = h("div.seg.choice", [["plain", "Plain"], ["dot", "DNS over TLS"], ["doh", "DNS over HTTPS"]].map(([v, l]) => h("button" + (v === proto ? ".on" : ""), { onclick: () => { proto = v; refresh(); } }, l)));
        const custom = provVal === "custom";
        const addRow = [h("label", "Add an upstream"), h("div.row", prov, pseg, h("button", { perm: "admin", onclick: () => dnsAct(custom ? { action: "upstream_add", provider: "custom", proto, ip: cipVal, tls_name: ctlsVal } : { action: "upstream_add", provider: provVal, proto }, () => { if (custom) { cipVal = ""; ctlsVal = ""; } refresh(); }) }, "Add")),
          custom ? h("div.row", { style: "margin-top:6px" }, cip, proto === "plain" ? null : ctls) : null,
          custom ? h("p.hint", proto === "plain" ? "Any DNS server you can reach, like your ISP's or one on your own network. Plain lookups aren't encrypted." : "The server's address and the name on its TLS certificate, so FoilGateway can check it's really that server.") : null];
        const sec = [qs(swBtn(d.dnssec, () => dnsAct({ action: "set", dnssec: !d.dnssec })), "DNSSEC", "Checks that answers really come from the domain owner. Names that fail the check aren't answered."),
          qs(swBtn(d.encrypted_only, () => dnsAct({ action: "set", encrypted_only: !d.encrypted_only })), "Encrypted Only", "Never send a lookup unencrypted. While On, Plain upstreams are skipped."),
          qs(stackPick([["spread", "Share the Load"], ["fastest", "Fastest"], ["order", "In Order"]], d.order, (v) => dnsAct({ action: "set", order: v })), "Which Upstream Answers", "Share the Load takes turns among the working upstreams so none gets overwhelmed. Fastest asks the quickest one. In Order always tries the first one first. With two or more, a second is asked too if the first is slow.")];
        page(d, null, null, h("div.body.two", h("div.col", panel("Upstreams", null, tbl, addRow)), h("div.col", panel("Lookup Security", null, sec))));
      });
    }

    function records() {
      let rtype = "A", editing = null, rnVal = "", raVal = "", fmVal = "", ftVal = "";
      every(0, async () => {
        const d = await api("/api/dns/records");
        const R = d.records || [], F = d.forwards || [];
        const rn = h("input", { id: "dns-rec-name", placeholder: "name.home", style: "flex:1 1 160px", value: rnVal, oninput: (e) => { rnVal = e.target.value; } });
        const ra = h("input", { id: "dns-rec-ans", placeholder: "Address or name", style: "flex:1 1 160px", value: raVal, oninput: (e) => { raVal = e.target.value; } });
        const fm = h("input", { id: "dns-fwd-match", placeholder: "domain or range", style: "flex:1 1 160px", value: fmVal, oninput: (e) => { fmVal = e.target.value; } });
        const ft = h("input", { id: "dns-fwd-to", placeholder: "server address", style: "flex:1 1 140px", value: ftVal, oninput: (e) => { ftVal = e.target.value; } });
        const radd = [h("label", "Add a record"), h("div.row", rn, h("div.seg.choice", ["A", "AAAA", "CNAME"].map((v) => h("button" + (v === rtype ? ".on" : ""), { onclick: () => { rtype = v; refresh(); } }, v))), ra,
          h("button", { perm: "admin", onclick: () => dnsAct(Object.assign({ action: "record_add", name: rnVal, type: rtype, answer: raVal }, editing ? { replace: editing } : {}), () => { rnVal = ""; raVal = ""; editing = null; refresh(); }) }, editing ? "Save" : "Add"))];
        const fadd = [h("label", "Add a forward"), h("div.row", fm, ft, h("button", { perm: "admin", onclick: () => dnsAct({ action: "forward_add", match: fmVal, to: ftVal }, () => { fmVal = ""; ftVal = ""; refresh(); }) }, "Add"))];
        const rt = R.length ? h("table", h("thead", h("tr", h("th", "Name"), h("th", "Type"), h("th", "Answer"), h("th"))), h("tbody", R.map((r) => h("tr", h("td", r.name), h("td", r.type), h("td", r.answer),
          h("td.acts", h("button.quiet", { perm: "admin", onclick: () => { rnVal = r.name; raVal = r.answer; rtype = r.type; editing = r.id; refresh(); } }, "Edit"), h("button.danger", { perm: "admin", onclick: () => ask("Remove Local Record?", "Remove " + r.name + " (" + r.type + " → " + r.answer + ")?", "Remove", () => dnsAct({ action: "record_remove", id: r.id }), true) }, "Remove"))))))
          : h("p.empty", "No local records. Add one to give a device on your network a name, like nas.home.");
        const fintro = h("p.hint", { style: "margin:0 0 6px" }, "Send lookups for one domain or address range to a server you choose, for example a work network or your router's own names.");
        const ftb = F.length ? [fintro, h("table", h("thead", h("tr", h("th", "Domain or Range"), h("th", "Send To"), h("th"))), h("tbody", F.map((f) => h("tr", h("td", f.match), h("td", f.to), h("td.acts", h("button.danger", { perm: "admin", onclick: () => ask("Remove Forward?", "Stop forwarding " + f.match + " to " + f.to + "?", "Remove", () => dnsAct({ action: "forward_remove", id: f.id }), true) }, "Remove"))))))]
          : h("p.empty", "No forwards. Every lookup goes to your upstreams.");
        page(d, null, null, h("div.body.two", h("div.col", panel("Local Records", null, rt, radd)), h("div.col", panel("Conditional Forwarding", null, ftb, fadd))));
      });
    }

    function dnsSettings() {
      let csizeDraft = null, rlimDraft = null, rokDraft = null;
      every(5000, async () => {
        const d = await api("/api/dns/settings");
        const csizeVal = csizeDraft != null ? csizeDraft : String(d.cache_size == null ? "" : d.cache_size);
        const rlimVal = rlimDraft != null ? rlimDraft : String(d.rate_limit == null ? "" : d.rate_limit);
        const rokVal = rokDraft != null ? rokDraft : (d.rebind_ok || []).join("\n");
        const csize = h("input", { id: "dns-set-csize", style: "width:110px", value: csizeVal, oninput: (e) => { csizeDraft = e.target.value; } });
        const rlim = h("input", { id: "dns-set-rlim", style: "width:110px", value: rlimVal, oninput: (e) => { rlimDraft = e.target.value; } });
        const rok = h("textarea", { id: "dns-set-rok", rows: 4, spellcheck: "false", autocomplete: "off", readonly: !can("admin"), maxlength: 20000, style: "width:100%;margin-top:6px", placeholder: "One per line, like nas.example.com", value: rokVal, oninput: (e) => { rokDraft = e.target.value; } });
        const via = d.router_on
          ? qs(stackPick([["handed", "Handed Out"], ["caught", "Caught"], ["both", "Both"]], d.via, (v) => dnsAct({ action: "set", via: v })), "How Devices Use FoilGateway DNS", "Handed Out tells devices about it when they get an address. Caught also answers lookups devices send to any other DNS server, so hard-coded DNS can't skip your blocks.")
          : qs(h("button.switch.sw-on", { disabled: true }, "Caught"), "How Devices Use FoilGateway DNS", "Every lookup a device sends on port 53 is answered by FoilGateway, even on devices with a fixed DNS setting. Your router's settings aren't changed. Handing out the DNS address with each device's address becomes a choice when the Router module is on.");
        const v3 = getLayout() === "v3";
        const left = [via,
          qs(swBtn(d.cache_on, () => dnsAct({ action: "set", cache_on: !d.cache_on })), "Cache", "Remembers answers so repeat lookups are instant.", (v3 && !d.cache_on) ? null : h("div.row", { style: "margin-top:6px" }, csize, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "set", cache_size: Number(csizeVal) }, () => { csizeDraft = null; refresh(); }) }, "Save"))),
          qs(swBtn(d.rate_on, () => dnsAct({ action: "set", rate_on: !d.rate_on })), "Rate Limit", "A device asking more than " + num(d.rate_limit) + " times a minute is slowed down and flagged in Alerts.", (v3 && !d.rate_on) ? null : h("div.row", { style: "margin-top:6px" }, rlim, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "set", rate_limit: Number(rlimVal) }, () => { rlimDraft = null; refresh(); }) }, "Save"))),
          qs(stackPick([[1, "1 Day"], [7, "7 Days"], [30, "30 Days"]], d.keep_days, (v) => dnsAct({ action: "set", keep_days: v })), "Keep Query Log", "Older queries are deleted. Stats use the same history."),
          qs(swBtn(d.block_dot, () => dnsAct({ action: "set", block_dot: !d.block_dot })), "Block Encrypted DNS (Port 853)", "Keeps name-based blocks from being skipped by DNS over TLS."),
          qs(swBtn(d.rebind_protect, () => dnsAct({ action: "set", rebind_protect: !d.rebind_protect })), "DNS Rebinding Protection", "Removes private and local addresses (like 192.168.x.x, 10.x.x.x or 127.0.0.1) from answers for public names, so a website can't use DNS to reach devices on your network. Leave it on unless a service you trust needs it.",
            (v3 && !d.rebind_protect) ? null : h("div", { style: "margin-top:6px" }, h("p.hint", "Allowed domains (up to " + num(d.rebind_max || 64) + "): a name here and every name under it may answer with a private address. Use only domains you own or trust, like nas.example.com. Domains you forward to your own DNS server are already allowed."),
              rok, h("div.row", { style: "margin-top:6px" }, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "set", rebind_ok: rokVal.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean) }, () => { rokDraft = null; refresh(); }) }, "Save Allowed Domains"))))];
        const s = d.service || {}, svc = SVC[s.state] || [s.state || "Unknown", ""];
        const kv = (pairs) => h("div.kv.dns", pairs.flatMap(([k, v]) => [h("span", k), v]));
        const right = [
          (v3 && !d.cache_on) ? null : panel("Cache Now", null, d.cache_on ? kv([["Names cached", h("span", num(d.cache_count) + " of " + num(d.cache_size))], ["Answered from cache", h("span", d.cache_hit_pct == null ? "n/a" : Math.round(d.cache_hit_pct) + "% today")]]) : h("p.empty", "Cache is off."),
            h("div.row", { style: "margin-top:10px" }, h("button.quiet", { perm: "admin", disabled: !d.cache_on, onclick: () => dnsAct({ action: "flush" }) }, "Flush Cache")), h("p.hint", "Flushing makes every next lookup go to the upstreams once.")),
          panel("Service", null, kv([["Status", h("span" + (svc[1] ? "." + svc[1] : ""), svc[0])], ["Listening on", h("span", s.listen || "—")], ["Up", h("span", s.up_secs != null ? dur(s.up_secs) : "—")]]),
            h("div.row", { style: "margin-top:10px" }, h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "restart" }) }, "Restart DNS"))),
          panel("Encrypted DNS", null, h("p.hint", "Some apps and browsers look up names over encrypted DNS on port 443 (DNS over HTTPS), which FoilGateway can't read or answer. To close the gap, turn it off on the device:"),
            h("ul.hint", h("li", d.block_dot ? "Encrypted DNS on port 853 is already blocked." : "Turn on Block Encrypted DNS to stop it on port 853."),
              h("li", "Chrome: Settings, Privacy and security, Security, Use secure DNS, Off."), h("li", "Edge: Settings, Privacy, search, and services, Security, Use secure DNS, Off."),
              h("li", "Firefox: Settings, Privacy & Security, DNS over HTTPS, Off."), h("li", "Android: Settings, Network & internet, Private DNS, Off or Automatic."),
              h("li", "iPhone and Mac: remove any DNS profile you didn't add yourself (Settings, General, VPN & Device Management).")))];
        page(d, null, null, h("div.body.two", h("div.col", panel("DNS Settings", null, left)), h("div.col", right)));
      });
    }
  }
  function modulesNow(m) {
    const d = !!(m && m.dns && m.dns.on), r = !!(m && m.router && m.router.on);
    return r && d ? "Router and DNS are both on. The router hands out FoilGateway's own address as every device's DNS server."
      : r ? "Router is on, DNS is off. Devices get the DNS servers set on Router, DHCP."
      : d ? "DNS is on, Router is off. Your router still hands out addresses, and FoilGateway answers the lookups it sees."
      : "Neither module is on. FoilGateway is a firewall between your router and your switch.";
  }
  let RWIZ = null;
  function modulesPanels(m, refreshFn) {
    const dm = (m && m.dns) || { on: false, state: "off" };
    const rm = (m && m.router) || { on: false, state: "off" };
    let confirmOpen = false, rConfirm = false;
    const wrap = h("div");
    const draw = () => {
      requestAnimationFrame(() => { const b = wrap.closest(".body.two"); if (b) b.classList.toggle("rwiz", !!RWIZ); });
      if (RWIZ) { swap(wrap, [routerWizard()]); return; }
      const btn = dm.state === "starting" ? h("button.switch.busy", { disabled: true }, "Starting")
        : swBtn(dm.on, () => { if (dm.on) { confirmOpen = true; draw(); } else change("/api/modules", { module: "dns", on: true }, refreshFn); });
      const note = confirmOpen ? h("div.notice", h("b", "Turn off DNS? "), "The DNS service stops and devices go back to your router's DNS within a minute. Your lists, records and settings are kept for when you turn it on again.",
        h("div.row", { style: "margin-top:8px" }, h("button.small.danger", { perm: "admin", onclick: () => change("/api/modules", { module: "dns", on: false }, refreshFn) }, "Turn Off DNS"), h("button.small.quiet", { onclick: () => { confirmOpen = false; draw(); } }, "Keep On")))
        : dm.state === "conflict" ? h("div.notice.bad", h("b", "DNS didn't turn on. "), "Another DNS server is already answering on the gateway (" + dm.why + "), and FoilGateway won't run two. Stop that program and try again, or keep this module off and keep using it.",
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => change("/api/modules", { module: "dns", on: true }, refreshFn) }, "Try Again"))) : null;
      const rBtn = rm.state === "switching" ? h("button.switch.busy", { disabled: true }, "Switching")
        : swBtn(rm.on, () => { if (rm.on) { rConfirm = true; draw(); } else { RWIZ = { step: 0 }; draw(); } });
      const rb = rm.rolled_back;
      const rNote = rConfirm ? h("div.notice", h("b", "Turn off Router? "), "FoilGateway goes back to sitting between your router and your switch. Plug your old router back in between the modem and FoilGateway's WAN port first, or nothing on your network reaches the internet. Your Router settings are kept for when you turn it on again.",
          h("div.row", { style: "margin-top:8px" }, h("button.small.danger", { perm: "admin", onclick: () => change("/api/modules", { module: "router", on: false }, refreshFn) }, "Turn Off Router"), h("button.small.quiet", { onclick: () => { rConfirm = false; draw(); } }, "Keep On")))
        : rb ? h("div.notice.bad", h("b", "Router setup was undone at " + atTime(rb.at) + ". "), "This browser couldn't reach the gateway at " + rb.addr + " before the timer ended, so FoilGateway went back to bridge mode. Nothing else changed." + (rb.reason ? " Reason seen: " + rb.reason + "." : ""),
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => { RWIZ = { step: 0 }; draw(); } }, "Try Again"))) : null;
      wrap.replaceChildren(panel("Modules", null, h("p.hint", { style: "margin:0 0 8px" }, "Turn on what you want FoilGateway to do beyond the firewall. Each module can be off if you use your own."),
        qs(rBtn, "Router", "Makes FoilGateway your router: WAN, DHCP, NAT, port forwards, VLANs, VPN and QoS. Off: FoilGateway sits between your router and your switch, exactly as it does today, and the Router pages are hidden."), rNote,
        qs(btn, "DNS", "Answers name lookups for your network, blocks ads, trackers and bad domains with lists you pick, and keeps a searchable query log. Off: devices use the DNS server your router hands out, and the DNS pages are hidden."), note));
    };

    function routerWizard() {
      const STEPS = ["Check", "WAN", "DHCP", "Review", "Switch Over"];
      const steps = h("div.steps", STEPS.map((t, i) => h("span" + (i === RWIZ.step ? ".on" : i < RWIZ.step ? ".done" : ""), t)));
      const nav = (back, next) => h("div.nav-btns", back, next);
      const cancel = h("button.quiet", { onclick: () => { RWIZ = null; draw(); } }, "Cancel");
      const backBtn = h("button.quiet", { onclick: () => { keepWiz(); RWIZ.step--; draw(); } }, "Back");
      const nextBtn = (ok) => h("button", { disabled: ok === false, onclick: () => { keepWiz(); RWIZ.step++; draw(); } }, "Next");
      const val = (id) => RWIZ.vals[id] != null ? RWIZ.vals[id] : "";
      const field = (id, label, attrs) => h("div", h("label", { for: id }, label), h("input", Object.assign({ id, value: val(id) }, attrs || {})));
      let body, buttons;
      if (!RWIZ.check) {
        api("/api/router/check").then((c) => { RWIZ.check = c; const P = c.plan || {}; RWIZ.vals = Object.assign({ mode: "dhcp", v6: "pd", "z-lan_ip": P.lan_ip, "z-prefix_len": P.prefix_len, "z-start": P.start, "z-end": P.end, "z-lease_secs": P.lease_secs, "z-dns_ip": P.dns_ip || P.lan_ip }, RWIZ.vals || {}); draw(); })
          .catch((e) => { RWIZ.check = { error: e.message }; draw(); });
        return panel("Turn On Router", null, steps, h("p.empty", spinner(), "Checking your ports and network"), nav(cancel, nextBtn(false)));
      }
      const c = RWIZ.check;
      if (c.error) return panel("Turn On Router", null, steps, h("div.notice.bad", h("b", "The check didn't finish. "), c.error), nav(cancel, h("button", { onclick: () => { RWIZ.check = null; draw(); } }, "Check Again")));
      const DNSTXT = DNS_MOD ? "FoilGateway DNS (" + (RWIZ.vals["z-lan_ip"] || "") + ")" : null;
      if (RWIZ.step === 0) {
        const row = (k, v) => h("tr", h("td", { "data-l": "Check" }, h("div", k)), h("td", { "data-l": "Result" }, h("div", v)));
        body = [h("p.hint", "Before anything changes, FoilGateway checks the ports and your network. Nothing is changed until the last step."),
          h("table.rtab", h("thead", h("tr", h("th", "Check"), h("th", "Result"))), h("tbody",
            row("WAN port", c.wan_port ? (c.wan_link ? h("span.ok", c.wan_port + " picked, modem cable in.") : [h("span.ok", c.wan_port + " picked. No cable yet."), " Plug your modem into " + c.wan_port + " before the last step."]) : [h("span.bad", "No WAN port set. "), xlink("/settings", "Pick one on Settings, Network & Access, Ports")]),
            row("LAN ports", (c.lan_ports || []).length ? [h("span.ok", c.lan_ports.join(", ")), " (your switch is on these now)"] : h("span.bad", "No LAN port set.")),
            row("Your current router", c.current_router && c.current_router.found ? [h("span.warn", "Found at " + c.current_router.addr + "."), " It will stop being needed. Leave it plugged in until the switch-over is kept."] : h("span.ok", "None found.")),
            row("Address clash", c.clash && c.clash.found ? [h("span.bad", "The new LAN subnet is already used"), " (" + c.clash.where + "). Pick another on the DHCP step."] : [h("span.ok", "None."), " The new LAN subnet " + (RWIZ.vals["z-lan_ip"] || "") + "/" + (RWIZ.vals["z-prefix_len"] || "") + " isn't used anywhere you can reach."]),
            row("Management safety", c.safety_count ? [h("span.ok", c.safety_count + (c.safety_count === 1 ? " computer" : " computers")), " can always get back in. ", xlink("/settings", "Management safety")] : [h("span.warn", "No computer is set to always get back in. "), xlink("/settings", "Management safety")]))) ];
        buttons = nav(cancel, nextBtn(!!c.wan_port && (c.lan_ports || []).length > 0));
      } else if (RWIZ.step === 1) {
        const m = RWIZ.vals.mode;
        body = [h("label", "WAN connection type"), segPick([["dhcp", "DHCP"], ["fixed", "Static IP"], ["pppoe", "PPPoE"]], m, (v) => { keepWiz(); RWIZ.vals.mode = v; draw(); }),
          m === "fixed" ? h("div.grid2", { style: "margin-top:8px" }, field("z-ip", "Address"), field("z-mask", "Subnet mask"), field("z-gw", "Gateway"))
          : m === "pppoe" ? [
              c.pppd_installed === false ? h("div.notice.warn", { style: "margin-top:8px" }, h("b", "PPPoE isn't ready on this gateway. "), "Install the ppp package (pppd) on this device to use PPPoE.") : null,
              h("div.grid2", { style: "margin-top:8px" }, field("z-user", "Username", { autocomplete: "off" }), field("z-pass", "Password", { type: "password", autocomplete: "new-password" }))] : null,
          h("p.hint", "Most cable and fiber modems use DHCP. PPPoE is for DSL and some fiber. Your provider tells you which."),
          h("label", "IPv6"), segPick([["pd", "DHCPv6-PD"], ["static", "Static"], ["off", "Off"]], RWIZ.vals.v6, (v) => { keepWiz(); RWIZ.vals.v6 = v; draw(); }),
          RWIZ.vals.v6 === "static" ? h("div.grid2", { style: "margin-top:8px" }, field("z-v6a", "IPv6 address"), field("z-v6g", "IPv6 gateway")) : null];
        buttons = nav(backBtn, nextBtn());
      } else if (RWIZ.step === 2) {
        const wWhy = DNS_MOD ? dnsIpProblem(val("z-dns_ip"), val("z-lan_ip"), Number(val("z-prefix_len")), val("z-start"), val("z-end"), c.reserved) : null;
        dnsLive = DNS_MOD ? { pre: "z-", fn: () => { keepWiz(); draw(); } } : null;
        const prefixes = [[22, "/22 (255.255.252.0)"], [23, "/23 (255.255.254.0)"], [24, "/24 (255.255.255.0)"], [25, "/25 (255.255.255.128)"], [26, "/26 (255.255.255.192)"]];
        const LEASE = [[3600, "1 hour"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"], [604800, "1 week"]];
        body = [h("p.hint", { style: "margin-top:0" }, "The addresses FoilGateway hands out on the LAN. These are filled in from the check; change them only if you need to."),
          h("div.grid2", field("z-lan_ip", "LAN IP"),
            h("div", h("label", { for: "z-prefix_len" }, "Subnet"), h("select", { id: "z-prefix_len" }, prefixes.map(([n, t]) => h("option", { value: n, selected: Number(val("z-prefix_len")) === n }, t)))),
            field("z-start", "DHCP range start"), field("z-end", "DHCP range end"),
            h("div", h("label", { for: "z-lease_secs" }, "Lease time"), h("select", { id: "z-lease_secs" }, LEASE.map(([n, t]) => h("option", { value: n, selected: Number(val("z-lease_secs")) === n }, t))))),
          dnsIpField("z-dns_ip", val("z-dns_ip"), val("z-lan_ip"), Number(val("z-prefix_len")), wWhy, DNS_MOD),
          DNS_MOD ? null : h("p.hint", { style: "margin:6px 0 0" }, "DNS servers now: your provider's (from the WAN port). You can change this on Router, DHCP later.")];
        buttons = nav(backBtn, h("button", { id: "z-next", disabled: !!wWhy, onclick: () => { keepWiz(); const V = RWIZ.vals;
          RWIZ.dnsErr = DNS_MOD ? dnsIpProblem(V["z-dns_ip"], V["z-lan_ip"], Number(V["z-prefix_len"]), V["z-start"], V["z-end"], c.reserved) : null;
          if (!RWIZ.dnsErr) RWIZ.step++; draw(); } }, "Next"));
      } else {
        const V = RWIZ.vals, MODES = { dhcp: "DHCP", fixed: "Static IP", pppoe: "PPPoE" }, V6 = { pd: "IPv6 DHCPv6-PD", static: "IPv6 Static", off: "IPv6 off" };
        const leaseTxt = { 3600: "1 hour", 14400: "4 hours", 43200: "12 hours", 86400: "1 day", 604800: "1 week" }[V["z-lease_secs"]] || "";
        body = [h("dl.review",
            h("dt", "WAN"), h("dd", c.wan_port + ", " + MODES[V.mode] + ", " + V6[V.v6]),
            h("dt", "LAN ports"), h("dd", (c.lan_ports || []).join(", ")),
            h("dt", "LAN IP"), h("dd", V["z-lan_ip"] + "/" + V["z-prefix_len"]),
            h("dt", "DHCP range"), h("dd", V["z-start"] + " to " + V["z-end"] + (leaseTxt ? ", lease " + leaseTxt : "")),
            h("dt", "DNS address"), h("dd", DNS_MOD ? (V["z-dns_ip"] || V["z-lan_ip"]) + ((V["z-dns_ip"] || V["z-lan_ip"]) === V["z-lan_ip"] ? " (the router itself)" : "") + ". DHCP gives every device this address."
              : ["Not in use while the DNS module is off. DHCP gives devices your provider's DNS servers. ", h("span.mute", "Change on Router, DHCP after the switch-over.")]),
            h("dt", "Gateway address after"), h("dd", "https://" + V["z-lan_ip"] + (location.port ? ":" + location.port : ""))),
          h("div.notice", h("b", "Devices drop off for up to a minute "), "while they get new DHCP leases. If this browser can't reach the gateway at the new address within 3 minutes, everything goes back to how it is now by itself.")];
        const go = () => {
          const plan = { wan: { mode: V.mode, ip: V["z-ip"], mask: V["z-mask"], gateway: V["z-gw"], user: V["z-user"], ipv6: V.v6, v6_addr: V["z-v6a"], v6_gateway: V["z-v6g"] },
            lan: { lan_ip: V["z-lan_ip"], prefix_len: Number(V["z-prefix_len"]), start: V["z-start"], end: V["z-end"], lease_secs: Number(V["z-lease_secs"]), dns_ip: V["z-dns_ip"] === V["z-lan_ip"] ? "" : (V["z-dns_ip"] || "") } };
          const pw = RWIZ.pass; if (V.mode === "pppoe" && pw) plan.wan.password = pw;
          change("/api/modules", { module: "router", on: true, plan }, refreshFn);
        };
        buttons = nav(backBtn, h("button.danger", { perm: "admin", onclick: go }, "Switch Over Now"));
      }
      return panel("Turn On Router", null, steps, body, buttons);
    }
    function keepWiz() {
      document.querySelectorAll("main input[id^='z-'], main select[id^='z-']").forEach((e) => { if (e.id === "z-pass") { if (e.value) RWIZ.pass = e.value; } else RWIZ.vals[e.id] = e.value; });
    }
    draw();
    return wrap;
  }

  const pages = { dashboard, devices, firewall, router, dns, ports, log, settings, login, setup };
  function pageForPath(p) {
    if (p === "/") return "dashboard";
    if (p.startsWith("/devices")) return "devices";
    if (p.startsWith("/firewall")) return "firewall";
    if (p.startsWith("/router")) return "router";
    if (p.startsWith("/dns")) return "dns";
    if (p.startsWith("/ports")) return "ports";
    if (p.startsWith("/log")) return "log";
    if (p === "/updates" || p.startsWith("/settings")) return "settings";
    if (p === "/login") return "login";
    if (p === "/setup") return "setup";
    return null;
  }
  function ensureLandLoaded(cb) {
    if (typeof LAND !== "undefined") { cb(); return; }
    let sc = document.querySelector('script[data-land="1"]');
    if (!sc) {
      sc = document.createElement("script");
      sc.src = "./s/land.js";
      sc.dataset.land = "1";
      sc.onload = () => cb();
      document.head.append(sc);
    } else {
      sc.addEventListener("load", cb, { once: true });
    }
  }
  function runCurrentPage() {
    clearInterval(timer);
    timer = null;
    closeCal();
    closeDrawer();
    navPath = getNavPath();
    document.body.dataset.page = PAGE;
    if (PAGE === "login" || PAGE === "setup") { pages[PAGE](); return; }
    if (PATH === "/" && !pageOk("dashboard")) {
      navigate(firstPage(), false);
      return;
    }
    const sub = SUBS[PAGE] && SUBS[PAGE].some(([u]) => u === navPath);
    if (pageOk(PAGE) && (!sub || subOk(navPath))) {
      if (PAGE === "dashboard") ensureLandLoaded(() => pages.dashboard());
      else pages[PAGE]();
      return;
    }
    shell("Not Available");
    if (LAST_STATUS) statusBox(LAST_STATUS);
    render(header("Not Available", LAST_STATUS || { now: Date.now() / 1000 }), h("div.body.one", panel("Not Available", null, h("p", "This user can't open this page. An admin can change what this user may do in Settings, Users."))));
  }
  function navigate(url, push) {
    try {
      const u = new URL(url, location.origin);
      if (u.origin !== location.origin) { location.href = url; return; }
      const nextP = u.pathname.replace(/\/+$/, "") || "/";
      const nextPage = pageForPath(nextP);
      if (!nextPage) return; if (nextPage === "login" || nextPage === "setup") { if (window.__demoPush) window.__demoPush(u.pathname + u.search + u.hash, push !== false); PATH = nextP; PAGE = nextPage; runCurrentPage(); return; }
      if (window.__demoPush) window.__demoPush(u.pathname + u.search + u.hash, push !== false); else if (push !== false) history.pushState({}, "", u.pathname + u.search + u.hash);
      PATH = nextP;
      PAGE = nextPage;
      runCurrentPage();
    } catch (e) {
      return;
    }
  }
  window.__fgNavigate = navigate;
  window.addEventListener("hashchange", () => {
    const nextP = (window.__demoPath ? window.__demoPath() : "/");
    const nextPage = pageForPath(nextP) || "dashboard";
    PATH = nextP; PAGE = nextPage; runCurrentPage();
  });
  window.addEventListener("popstate", () => {
    const nextP = (window.__demoPath ? window.__demoPath() : location.pathname.replace(/\/+$/, "")) || "/";
    const nextPage = pageForPath(nextP);
    if (!nextPage) return; PATH = nextP; PAGE = nextPage; runCurrentPage(); return;
    PATH = nextP;
    PAGE = nextPage;
    runCurrentPage();
  });
  document.addEventListener("click", (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a || a.target === "_blank" || a.hasAttribute("download")) return;
    const href = a.getAttribute("href") || "";
    if (!href.startsWith("/") || href.startsWith("//") || href.startsWith("./s/") || href.startsWith("/api/")) return;
    const p = href.split("?")[0].split("#")[0].replace(/\/+$/, "") || "/";
    if (!pageForPath(p)) return;
    e.preventDefault();
    navigate(href, true);
  });

  if (PAGE === "login" || PAGE === "setup") pages[PAGE]();
  else {
    api("/api/bootstrap").catch(() => null).then((boot) => {
      if (boot && boot.status) return boot.status;
      return api("/api/status");
    }).then((st) => {
      LAST_STATUS = st;
      ME = { admin: !!st.admin, perms: st.perms || [] };
      DNS_MOD = dnsOn(st);
      ROUTER_MOD = routerOn(st);
      runCurrentPage();
    }).catch(() => runCurrentPage());
  }
})();
