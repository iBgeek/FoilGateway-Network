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
    const done = () => { if (new URLSearchParams(location.search).has("alert")) history.replaceState(null, "", "/"); };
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
  let selected = (() => { try { return decodeURIComponent(location.hash.slice(1)); } catch (e) { return ""; } })();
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
    if (!connPick.remote || location.hash.slice(1) !== v.mac) return null;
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
