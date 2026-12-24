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
          : pick === "trusted" ? "Trusted skips the Black list, threat lists and countries."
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
      if (up && (down || Date.now() - t0 > 15000)) { line.textContent = "Back. Reloading…"; location.reload(); return; }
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
    showBox(h("h3", "The change was undone"), h("p", "This browser couldn't reach the gateway with the new rules, so the old ones are back."), h("div.acts", h("button", { onclick: () => location.reload() }, "OK")));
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
      if (res.redirect) { location.href = res.redirect; return res; }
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
  let PATH = location.pathname.replace(/\/+$/, "") || "/";
  const icon = (k) => { const s = document.createElementNS("http://www.w3.org/2000/svg", "svg"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", "ico"); s.innerHTML = '<path d="' + ICONS[k] + '" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>'; return s; };
  const PAGE_PERM = { dashboard: "status", devices: "devices", firewall: "firewall_view", router: "firewall_view", dns: "firewall_view", ports: "firewall_view", log: "log" };
  let DNS_MOD = false;
