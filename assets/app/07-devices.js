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
              return h("tr.click" + (x.mac === selected ? ".sel" : ""), { "data-key": x.mac, onclick: () => { selected = x.mac; history.replaceState(null, "", "/devices#" + x.mac); connPick.remote = ""; refresh(); } },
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
    const remember = () => history.replaceState(null, "", "/devices/troubleshoot?" + new URLSearchParams(Object.assign(mac ? { mac } : {}, outcome === "all" ? {} : { outcome })));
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



