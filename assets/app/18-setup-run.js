    function draw() {
      if (!I || !W) return;
      const list = steps();
      const name = done ? "Apply" : W.applied ? "Apply" : list.includes(W.step) ? W.step : list[0];
      const at = list.indexOf(name);
      const next = list[at + 1], prev = list[at - 1];
      const fields = () => {
        if (name === "Admin") {
          const user = $("#su").value.trim();
          if (!W.has_password || F.password) {
            if (F.password.length < 10) return "The password needs at least 10 characters.";
            if (F.password !== F.password2) return "The two passwords aren't the same.";
          }
          return { user, password: F.password };
        }
        if (name === "Ports" && (!W.wan || !W.lan.length)) return "Pick one WAN port and at least one LAN port.";
        if (name === "Settings port") return { admin_port: Number($("#sp").value) };
        if (name === "Safety") {
          if (W.safety && !$("#sh").value.trim()) return "Add at least one computer, or turn safety off.";
          return { safety_hosts: $("#sh").value };
        }
        return {};
      };
      const onNext = async () => {
        const f = fields();
        if (typeof f === "string") { err = f; draw(); return; }
        if (name === "Review") { apply(); return; }
        await go(next, f);
        if (!err) { F.password = ""; F.password2 = ""; }
      };
      const nav = name === "Apply" ? null : h("div.nav-btns", prev ? h("button.quiet", { onclick: () => go(prev) }, "Back") : h("span"),
        h("button", { onclick: onNext }, name === "Review" ? "Apply" : name === "Welcome" ? "Start" : "Next"));
      root.replaceChildren(h("div.wizard",
        h("div.brand", h("img", { src: "/s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition · " + (W.first ? "first setup" : "setup")))),
        h("div.steps", list.map((x, k) => h("span" + (k === at ? ".on" : k < at ? ".done" : ""), x))),
        h("section.panel", stepBody(name), h("div.err", err), nav),
        done ? null : h("p.foot", "During setup the gateway answers on every port, also at https://" + I.name + ":" + I.port + " where your computer supports .local names. If your network has no router handing out addresses, connect to https://" + I.fallback_addr + ":" + I.port + ".")));
    }

    async function blink(port) {
      try { await api("/api/setup/blink", { port }); } catch (e) {   }
      tick();
    }

    async function apply() {
      err = "";
      try {
        await api("/api/setup", {});
        await tick();
      } catch (e) { if (e.message !== "redirect") { err = e.message; draw(); } }
    }

    async function confirm() {
      if (confirming) return;
      confirming = true;
      try {
        asked = true;
        const r = await timed("/api/setup/confirm", { method: "POST", headers: { "X-FG": "1" }, credentials: "same-origin" }, 30000);
        const d = await r.json().catch(() => ({}));
        if (r.ok && d.kept) { done = Object.assign({ here: d.here, kept_setup_addr: d.kept_setup_addr, ip_mode: d.ip_mode }, kept || W); draw(); }
        else if (r.ok && !d.applied && d.wizard) { W = d.wizard; draw(); }
      } catch (e) {   }
      confirming = false;
    }

    function others() {
      const port = I ? I.port : location.port;
      const list = [location.origin, "https://" + (I ? I.name : "foilgateway.local") + ":" + port, "https://" + (I ? I.fallback_addr : "192.168.30.1") + ":" + port,
        "https://" + (I ? I.last_try : "169.254.42.1") + ":" + port];
      return list.filter((x, k) => list.indexOf(x) === k).map((o, k, all) => ({ o, quiet: k === all.length - 1 && o.includes("169.254.") }));
    }
    async function reachable(origin) {
      try {
        const same = origin === location.origin;
        const r = await timed(origin + "/api/ping", { mode: same ? "same-origin" : "no-cors" }, 2500);
        return same ? r.ok : true;
      } catch (e) { return false; }
    }
    async function reconnect() {
      const tries = others().map((t) => Object.assign(t, { state: "trying" }));
      const draw2 = () => root.replaceChildren(h("div.wizard",
        h("div.brand", h("img", { src: "/s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition · setup"))),
        h("section.panel.lost",
          h("h2", "Lost the gateway, looking for it"),
          h("p", "That's expected after a cable moves or the gateway restarts. Setup is saved on the gateway; you'll be back on the same step (" + (W ? W.step : "") + ")."),
          h("ul.tries", tries.filter((t) => !t.quiet).map((t) => h("li", h("span.dot." + (t.state === "found" ? "ok" : "warn"), ""), h("a", { href: t.o + "/setup" }, t.o), h("span.mute", " " + (t.state === "found" ? "found" : "not answering yet"))))),
          W && W.applied ? h("p", "While the bridge comes up the gateway's address can change. It's usually back within a minute.") : null,
          h("p.hint", "If a link doesn't open by itself, click it. The browser may warn about the certificate once for a new address."))));
      draw2();
      for (;;) {
        for (const t of tries) {
          if (await reachable(t.o)) {
            t.state = "found"; draw2();
            if (t.o === location.origin) { lost = 0; seen = ""; await tick(); return; }
            location.href = t.o + "/setup"; return;
          }
        }
        await sleep(1500);
      }
    }

    async function tick() {
      let d;
      try { d = await info(); } catch (e) { d = undefined; }
      if (d === null || done) return;
      if (d === undefined) {
        if (++lost >= 2 && !done) await reconnect();
        return;
      }
      lost = 0;
      const firstLoad = !I;
      I = d; W = d.wizard;
      if (firstLoad && W.step === "Ports" && !W.wan && !W.lan.length) prefill();
      const key = JSON.stringify([I.ports, I.here, W.step, W.applied && W.applied.left, W.note]);
      const typing = ["Admin", "Settings port", "Safety"].includes(W.step) && !W.applied;
      if (key !== seen && (!typing || firstLoad)) { seen = key; draw(); }
      if (W.applied && !kept) kept = { wan: W.wan, lan: W.lan, first: W.first, placement: W.placement, admin_port: W.admin_port };
      if (W.applied) confirm();
    }
    function prefill() {
      const sel = { wan: I.wan_guess || "", lan: [] };
      const here = I.here && I.here !== sel.wan ? I.here : (I.ports.find((p) => p.name !== sel.wan) || {}).name;
      if (here) sel.lan.push(here);
      save(sel);
    }
    const _go = go;
    go = async (step, fields) => { await _go(step, fields); if (step === "Ports" && !W.wan && !W.lan.length) prefill(); };

    (async function loop() {
      for (;;) { if (!done) await tick(); await sleep(1500); }
    })();
  }

  const routerOn = (st) => !!(st && st.modules && st.modules.router && st.modules.router.on);
  const ROUTER_SUBS = [["/router", "Overview"], ["/router/wan", "WAN"], ["/router/dualwan", "Dual-WAN"], ["/router/dhcp", "DHCP"], ["/router/vlans", "VLANs"], ["/router/forwards", "Port Forwards"], ["/router/vpn", "VPN"], ["/router/qos", "QoS"]];
  const mbps = (bps) => { const n = Number(bps) || 0; return n >= 1e9 ? (n / 1e9).toFixed(n < 1e10 ? 1 : 0) + " Gb/s" : n >= 1e6 ? Math.round(n / 1e6) + " Mb/s" : n >= 1e3 ? Math.round(n / 1e3) + " kb/s" : n > 0 ? Math.round(n) + " b/s" : "0 Mb/s"; };
  const atTime = (t) => when(t).replace(/^Today /, "");
  const linkSpeed = (m) => m >= 1000 ? (m / 1000) + " Gb/s" : m + " Mb/s";
  const v6 = (a) => String(a || "").split(":").flatMap((g, i) => i ? [":", h("wbr"), g] : [g]);
  const xlink = (href, t) => h("a.xlink", { href }, t + " ›");
  const ip4n = (v) => { const p = String(v || "").trim().split("."); return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && +x <= 255) ? p.reduce((a, x) => a * 256 + +x, 0) : null; };
  const n2ip = (n) => [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255].join(".");
  function dnsIpProblem(v, lan, plen, start, end, reserved) {
    v = String(v || "").trim(); if (!v) return null;
    const n = ip4n(v), l = ip4n(lan); if (n == null) return v + " isn't an IPv4 address, like 10.10.10.3.";
    if (l == null || !plen) return null;
    const mask = plen ? (0xffffffff << (32 - plen)) >>> 0 : 0, net = (l & mask) >>> 0, bc = (net | ~mask) >>> 0;
    const span = n2ip(net + 1) + " to " + n2ip(bc - 1);
    if (((n & mask) >>> 0) !== net) return v + " isn't on the LAN network " + n2ip(net) + "/" + plen + ". Use an address from " + span + ".";
    if (n === net || n === bc) return v + " is the network's own " + (n === net ? "start" : "end") + " address, not one a device can use. Use an address from " + span + ".";
    const s = ip4n(start), e = ip4n(end);
    if (s != null && e != null && n >= s && n <= e) return v + " is inside the DHCP range (" + start + " to " + end + "), so DHCP could give it to a device. Pick an address outside the range.";
    const r = (reserved || []).find((x) => x.ip === v);
    if (r) return v + " is reserved for " + (r.name || "a device") + ". Pick a free address.";
    return null;
  }
  let dnsLive = null;
  ["input", "change"].forEach((t) => document.addEventListener(t, (e) => { const id = e.target && e.target.id;
    if (dnsLive && id && id.startsWith(dnsLive.pre) && /(dns_ip|lan_ip|prefix_len|start|end)$/.test(id)) dnsLive.fn(); }));
  function dnsIpField(id, v, lan, plen, err, dnsOn) {
    if (!dnsOn) return h("div.fld", { style: "margin-top:4px" }, h("label", { for: id }, "DNS address"),
      h("input", { id, value: "", placeholder: "Not in use", disabled: true, style: "max-width:260px" }),
      h("p.hint", { style: "margin:4px 0 0" }, "Used only while the DNS module is on. Until then, DHCP hands out your provider's DNS servers or the custom ones you choose. ", xlink("/settings/modules", "Modules")));
    return h("div.fld", { style: "margin-top:4px" }, h("label", { for: id }, "DNS address"),
      h("input" + (err ? ".bad" : ""), { id, value: v, placeholder: lan || "", style: "max-width:260px" }),
      err ? h("p.err", { style: "margin:4px 0 0" }, err)
        : h("p.hint", { style: "margin:4px 0 0" }, "Leave this as the default" + (lan ? " (" + lan + ", the router's own address)" : "") + " for most networks. If you want devices to use a different address for DNS, enter it here and this gateway also takes that address and answers DNS on it. Example: router 192.168.1.1, DNS 192.168.1.2. This does not point devices to an outside DNS server. It must be on the same subnet and outside the DHCP range."));
  }

  const kv = (pairs) => h("div.kv", pairs.filter(Boolean).map(([k, v]) => [h("span", k), h("span", v)]));
  const spinner = () => h("span.spin");
  const loadingPanel = (t) => panel(t, null, h("p.empty", spinner(), "Loading"));
  function routerStatusLines(st) {
    const r = st.router || {}, w = r.wan || {}, ms = st.modules.router.state;
    const wanLine = { up: () => h("span.ok", "WAN " + w.port + " up"), down: () => h("span.bad", "WAN " + w.port + " no IP"), connecting: () => h("span.warn", "WAN " + w.port + " connecting"), failover: () => h("span.warn", "WAN failover to " + w.active_port) }[w.state];
    const lan = r.lan || [];
    const lanUp = lan.filter((p) => p.link).map((p) => p.name), lanDown = lan.filter((p) => !p.link).map((p) => p.name);
    return [
      h("div", "Router ", ms === "switching" ? h("span.warn", "switching over") : h("span.ok", "on")),
      h("div", wanLine ? wanLine() : h("span.mute", "WAN checking")),
      h("div", lan.length ? [lanUp.length ? h("span.ok", "LAN " + lanUp.join(", ") + " link") : null, lanUp.length && lanDown.length ? " " : null, lanDown.length ? h("span.bad", "LAN " + lanDown.join(", ") + " no cable") : null] : h("span.bad", "LAN missing")),
    ];
  }

