  function firewall() {
    const view = { "/firewall/audit": "audit", "/firewall/geo": "geo", "/firewall/white": "white", "/firewall/black": "black", "/firewall/rules": "rules", "/firewall/presets": "presets", "/firewall/coach": "coach", "/firewall/mode": "mode", "/firewall/hardening": "hardening", "/firewall/other": "other", "/firewall/telemetry": "telemetry" }[PATH] || "main";
    const TITLE = { audit: "Audit", main: "Firewall", mode: "Protection Mode", hardening: "Hardening", telemetry: "Telemetry Blocking", other: "Other Traffic", geo: "Geo-Blocking", white: "Whitelist", black: "Blacklist", rules: "Rules as loaded", presets: "Protection Levels", coach: "Best Practices" };
    shell(TITLE[view]);
    const urlP = new URLSearchParams(location.search);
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
