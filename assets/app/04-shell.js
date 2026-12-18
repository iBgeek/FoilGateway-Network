  let ROUTER_MOD = false;
  const SUB_PERM = {
    "/devices/troubleshoot": "alerts", "/firewall/audit": "alerts",
    "/settings": "speed_view", "/settings/updates": "updates_view", "/settings/help": "any", "/settings/about": "any",
    "/firewall/coach": "admin", "/settings/modules": "admin",
  };
  const subOk = (u) => ME.admin || (SUB_PERM[u] ? SUB_PERM[u] === "any" || can(SUB_PERM[u]) : !u.startsWith("/settings"));
  const pageOk = (k) => (k === "dns" && !DNS_MOD) || (k === "router" && !ROUTER_MOD) ? false : ME.admin || (k === "settings" ? SUBS.settings.some(([u]) => subOk(u)) : can(PAGE_PERM[k]));
  const firstPage = () => {
    const main = [["dashboard", "/"], ["devices", "/devices"], ["firewall", "/firewall"], ["ports", "/ports"], ["log", "/log"]].find(([k]) => pageOk(k));
    return main ? main[1] : (SUBS.settings.find(([u]) => subOk(u)) || ["/settings/help"])[0];
  };
  const navPath = PATH === "/settings/api" ? "/settings/users" : PATH === "/settings/account" ? "/settings/users" : PATH;
  function sideNav() {
    const nav = [["dashboard", "/", "Dashboard"], ["devices", "/devices", "Devices"], ["firewall", "/firewall", "Firewall"], ["router", "/router", "Router"], ["dns", "/dns", "DNS"], ["ports", "/ports", "Ports"], ["log", "/log", "Capture Log"], ["settings", "/settings", "Settings"]];
    const first = (k, href) => k === "settings" && !ME.admin ? ((SUBS.settings.find(([u]) => subOk(u)) || [href])[0]) : href;
    return h("aside" + (SUBS[PAGE] ? ".subs" : ""),
      h("div.brand", h("img", { src: "/s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition"))),
      nav.filter(([k]) => pageOk(k)).map(([k, href, label]) => [h("a.nav" + (k === PAGE ? ".on" : ""), { href: first(k, href), id: "nav-" + k }, icon(k), label),
        k === PAGE && SUBS[k] ? h("div.subnav", SUBS[k].filter(([u]) => subOk(u)).map(([u, t]) => h("a" + (u === navPath ? ".on" : ""), { href: u }, !ME.admin && u === "/settings" ? "Speed Test" : t))) : null]),
      h("div.status", { id: "sysbox" }),
      h("div.ver", h("span", { id: "ver" })));
  }
  let side = null, mainEl = null;
  function shell(title) {
    side = sideNav();
    mainEl = h("main");
    $("#app").replaceChildren(h("div.shell", side, mainEl));
    document.title = title + " - FoilGateway";
  }
  function statusBox(st) {
    if (st && typeof st.admin === "boolean") {
      const was = JSON.stringify(ME);
      ME = { admin: st.admin, perms: st.perms || [] };
      if (was !== JSON.stringify(ME) && side) { const s2 = sideNav(); side.replaceWith(s2); side = s2; }
    }
    if (st && dnsOn(st) !== DNS_MOD) { DNS_MOD = dnsOn(st); if (side) { const s2 = sideNav(); side.replaceWith(s2); side = s2; } }
    if (st && routerOn(st) !== ROUTER_MOD) { ROUTER_MOD = routerOn(st); if (side) { const s2 = sideNav(); side.replaceWith(s2); side = s2; } }
    applyTimePrefs(st);
    window.__fgWhiteExpiry = !!(st && st.white_expiry);
    OFFSET = st.offset || 0;
    $("#ver").textContent = "Version " + st.version;
    const nd = $("#nav-devices");
    if (nd) {
      nd.querySelector(".count")?.remove();
      if (st.new_devices) nd.append(h("span.count", String(st.new_devices)));
    }
    const lk = (p, name) => p ? h("span." + (p.link ? "ok" : "bad"), name + " " + p.name + (p.link ? " link" : " no cable")) : h("span.bad", name + " " + "missing");
    $("#sysbox").replaceChildren(
      h("h2", "System status"),
      h("div.dot." + (st.in_path ? "ok" : "warn"), st.in_path ? "In the traffic path" : "Not in path yet"),
      h("div", "Mode ", h("b", MODE[st.mode] || st.mode)),
      ...(ROUTER_MOD ? routerStatusLines(st) : [h("div", lk(st.wan, "WAN")), h("div", lk(st.lan, "LAN"))]),
      h("div", "Safety ", st.safety ? h("span.ok", "on") : h("span.bad", "off")),
      DNS_MOD ? h("div", "DNS ", ((s) => s === "running" ? h("span.ok", "running") : s === "paused" ? h("span.warn", "paused") : s === "error" ? h("span.bad", "error") : s === "conflict" ? h("span.bad", "conflict") : h("span.mute", s === "starting" ? "starting" : "checking"))(st.modules.dns.state)) :"",
      h("div.why", dualUp(st) + (st.temp != null ? " · " + st.temp.toFixed(0) + "°C" : "")));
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
    return h("div.head", h("h1", title), h("span.when", when(st.now)), h("span.offline", { id: "offline", hidden: true }, "Can't reach the gateway"),
      h("div.tools", tools), h("div.who", h("span", { title: "Signed in" }, st.user || ""), h("button.quiet", { id: "my-password", title: "Change your password", onclick: () => passwordBox() }, "Password"), h("button.quiet", { id: "signout", onclick: async () => { try { await api("/api/logout", {}); } catch (e) {   } location.href = "/login"; } }, "Sign out")));
  }
  const untilText = (t) => t > 4e18 ? "until turned off" : "until " + when(t);
  function auditNote(st) {
    const devs = st.auditing || [];
    if (st.mode !== "audit" && !devs.length) return null;
    const what = st.mode === "audit" ? "Audit is on for the whole network. Nothing is blocked; what would be is written down."
      : "Audit is on for " + (devs.length === 1 ? devs[0].label + " " + untilText(devs[0].until) : devs.length + " devices") + ". What would be blocked for " + (devs.length === 1 ? "it" : "them") + " is written down and let through.";
    return h("p.notice.audit", what, " ", can(["alerts", "firewall_view"]) ? h("a", { href: "/firewall/audit" }, "See what would be blocked") : null,
      st.mode === "audit" && can("admin") ? [" · ", h("a", { href: "/firewall#mode" }, "Change protection mode")] : null);
  }
  function updateNote(st) {
    if (!st || !st.update_available || PATH === "/settings/updates") return null;
    return h("p.notice", { id: "update-notice" }, h("b", "FoilGateway " + st.update_available + " is available. "),
      h("a", { perm: "updates_view", href: "/settings/updates" }, "Open Updates"));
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
      h("span.hint", "The gateway tries again every 30 seconds. If it started after an update, Roll Back To Previous Version on Settings · Updates puts the earlier version back. Help · If Something Breaks has more."),
      h("div.row", { style: "margin-top:8px" }, retry, hd.open_anyway ? null : open, h("a.btn.small.quiet", { href: "/settings/updates" }, "Open Updates"), h("a.btn.small.quiet", { href: "/settings/help" }, "Help")), msg);
  }
  function pendingNote(st) {
    const a = [holdNote(st), auditNote(st), updateNote(st)];
    if (!st.pending) return a;
    return [...a, h("p.notice", "A change is waiting to be kept (" + st.pending.what + "). It goes back in " + st.pending.left + " s unless this browser confirms it.", " ",
      h("button.small", { perm: "admin", onclick: async () => {
        try { const d = await api("/api/confirm", {}); if (d && !d.kept && d.port) { location.href = location.protocol + "//" + location.hostname + ":" + d.port + "/settings?confirm=1"; return; } }
        catch (e) { showBox(h("h3", "Couldn't keep it"), h("p", e.message + " If it isn't kept, the change goes back when the countdown ends."), h("div.acts", h("button", { onclick: hideBox }, "OK"))); }
        refresh();
      } }, "Keep it"))];
  }
  function pathNote(st) {
    return st.in_path ? null : h("p.notice", h("b", "Not in the traffic path yet. "), st.path_note.replace(/^Not in the traffic path yet: /, "").replace(/^./, (c) => c.toUpperCase()));
  }
  function adminNudge(st) {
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
      if (focusId) { const b = document.getElementById(focusId); if (b) { b.focus(); if (sel && b.setSelectionRange) try { b.setSelectionRange(sel[0], sel[1]); } catch (e) {   } } }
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
    refresh = async () => {
      try { await fn(); if ($("#offline")) $("#offline").hidden = true; }
      catch (e) { if ($("#offline")) $("#offline").hidden = false; }
    };
    refresh();
    clearInterval(timer);
    if (ms) timer = setInterval(() => { if (!document.hidden && overlay.hidden && !document.querySelector(".cal") && !document.activeElement?.matches("input:not([type=search]),textarea,select")) refresh(); }, ms);
  }
  const panel = (title, extra, ...kids) => h("section.panel", h("div.panel-head", h("h2", title), extra), kids);
  const grow = (el) => { el.classList.add("grow"); return el; };
  const table = (heads, rows, empty) => rows.length ? h("table", h("thead", h("tr", heads.map((x) => h("th" + (x.endsWith("#") ? ".num" : ""), x.replace(/#$/, ""))))), h("tbody", rows)) : h("p.empty", empty);
  const ymd = (d) => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
  function closeCal() { document.querySelectorAll(".cal").forEach((c) => c.remove()); }
  document.addEventListener("mousedown", (e) => { if (!e.target.closest(".datewrap")) closeCal(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeCal(); });
