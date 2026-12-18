  function ports() {
    const perDevice = PATH === "/ports/devices";
    let hot0 = qp0.has("port");
    shell(perDevice ? "Ports per device" : "Ports");
    let q = new URLSearchParams(location.search).get("q") || "", limit = 100, total = 0, adding = false, show = "", sort = "own", openMac = "";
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
      buttons.push(setPol("trusted", "Set " + name + " to Trusted?", name + " skips the Black list, threat lists and countries until you change it on the Devices page.", false, "Trusted"));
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
      buttons.push(h("button.danger", { perm: "block_list", onclick: () => confirmRun("Block " + authIp + "?", "Connections from " + authIp + " are stopped until you take it off the Black list.", "Block", true, () => change("/api/list", { list: "black", add: authIp })) }, "Block " + authIp));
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

