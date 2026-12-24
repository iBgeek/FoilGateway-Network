  function router() {
    const sub = ROUTER_SUBS.find(([u]) => u === PATH) || ROUTER_SUBS[0];
    shell("Router · " + sub[1]);
    ({ "/router": overview, "/router/wan": wan, "/router/dhcp": dhcp, "/router/vlans": vlans, "/router/forwards": forwards, "/router/vpn": vpn, "/router/qos": qos, "/router/dualwan": dualwan })[sub[0]]();

    function page(d, notice, ...body) {
      statusBox(d.status);
      if (!routerOn(d.status)) { location.replace("/settings/modules"); return; }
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
      let d = null, mode = null, v6mode = null, policy = null, draft = {};
      const keep = () => document.querySelectorAll("main input[id^='w-'], main select[id^='w-']").forEach((e) => { if (e.type !== "password") draft[e.id] = e.value; });
      loading(h("div.body.two", h("div.col", loadingPanel("WAN"), loadingPanel("WAN IPv6")), h("div.col", loadingPanel("Multi-WAN"))));
      const val = (id) => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
      const field = (id, label, value, attrs) => h("div", h("label", { for: id }, label), h("input", Object.assign({ id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }, attrs || {})));
      every(0, async () => {
        d = await api("/api/router/wan");
        mode = mode || d.mode || "dhcp"; v6mode = v6mode || (d.ipv6 || {}).mode || "pd"; policy = policy || (d.multi || {}).policy || "failover";
        draw();
      });
      function draw() {
        const f = d.fixed || {}, P = d.pppoe || {}, I = d.ipv6 || {}, M = d.multi || {};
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
        const others = (d.ports || []).filter((p) => p.name !== d.port);
        const w2 = others.find((p) => p.name === M.wan2_port);
        const saveM = (on) => change("/api/router/wan", { section: "multi", on, wan2_port: val("w-w2") || M.wan2_port || "", targets: val("w-tg") ? val("w-tg").split(/[\s,]+/).filter(Boolean) : (M.targets || []), policy });
        const multiBody = (getLayout() === "v3" && !M.on) ? null : [h("div.grid2", { style: "margin-top:6px" },
              h("div", h("label", { for: "w-w2" }, "WAN 2 port"), others.length ? h("select", { id: "w-w2" }, others.map((p) => h("option", { value: p.name, selected: p.name === (draft["w-w2"] || M.wan2_port) }, p.name + (p.link ? "" : " (no cable)")))) : h("p.hint", { style: "margin:0" }, "No other port is free.")),
              field("w-tg", "Health check targets", (M.targets || []).join(", "), { placeholder: "For example 9.9.9.9, 1.1.1.1" })),
             h("div", { style: "margin-top:6px" }, segPick([["failover", "Failover"], ["balance", "Load Balance"]], policy, (v) => { keep(); policy = v; draw(); })),
             h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => saveM(!!M.on) }, "Save"))];
        const multi = panel("Multi-WAN", null,
          qs(swBtn(!!M.on, () => saveM(!M.on)), "WAN Failover", policy === "balance" ? "Traffic is shared between WAN and WAN 2. When one stops answering, the other carries everything." : "When WAN stops answering, traffic moves to WAN 2 and moves back by itself.", multiBody),
          M.on && w2 && !w2.link ? h("div.notice", { style: "margin-top:6px" }, h("b", w2.name + " has no cable. "), "Failover can't take over until a second modem is plugged into " + w2.name + ".") : null);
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
        showBox(h("h3", target === "auto" ? "Go Back To Automatic Failover?" : "Switch The Active WAN?"),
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
