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

