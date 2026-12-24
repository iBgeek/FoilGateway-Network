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
    if (typeof window.__fgNavigate === "function") window.__fgNavigate(location.pathname + location.search + location.hash, false);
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
      h("div.brand", h("img", { src: "/s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition"))),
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
      const r = await fetch("/s/help/bundle.json", { cache: "no-store" });
      if (r.ok) { HELP_CACHE = await r.json(); return HELP_CACHE; }
    } catch (e) {}
    return null;
  }

  async function openHelpDrawer(topic) {
    const box = h("div", h("p.hint", "Loading offline help…"));
    openDrawer("Quick Help", [
      h("div.row", { style: "justify-content:space-between;flex-wrap:wrap;gap:8px" },
        h("a.btn.small.quiet", { href: "/settings/help", onclick: () => closeDrawer() }, "Full Help"),
        h("a.btn.small.quiet", { href: "/s/manual.html", target: "_blank", rel: "noopener" }, "Standalone Manual")),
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
      else location.href = it.href;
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
              if (d && !d.kept && d.port) { location.href = location.protocol + "//" + location.hostname + ":" + d.port + "/settings?confirm=1"; return; }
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
        h("a.v3-brand-link", { href: "/" }, h("img", { src: "/s/icon.svg", alt: "" }), h("span", "FoilGateway"))),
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
      h("div.tools", tools, v2Tools), h("div.who", h("span", { title: "Signed in" }, st.user || ""), h("button.quiet", { id: "my-password", title: "Change your password", onclick: () => passwordBox() }, "Password"), h("button.quiet", { id: "signout", onclick: async () => { try { await api("/api/logout", {}); } catch (e) {} location.href = "/login"; } }, "Sign out")));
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
        try { const d = await api("/api/confirm", {}); if (d && !d.kept && d.port) { location.href = location.protocol + "//" + location.hostname + ":" + d.port + "/settings?confirm=1"; return; } }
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
