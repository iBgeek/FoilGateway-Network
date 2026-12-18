"use strict";
(function () {
  const PAGE = document.body.dataset.page;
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
      if (r.status === 401 && data.redirect && location.pathname !== "/login") {
        let dest = data.redirect;
        if (dest === "/login" || dest.startsWith("/login?")) {
          const here = sameSitePath(location.pathname + location.search);
          if (here && here !== "/login") dest = "/login?next=" + encodeURIComponent(here);
        }
        if (location.pathname + location.search !== dest) location.href = dest;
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
