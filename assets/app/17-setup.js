  function setup() {
    document.title = "Setup - FoilGateway";
    const STEPS = ["Welcome", "Admin", "Mode", "Ports", "Settings port", "Safety", "Review", "Apply"];
    const F = { password: "", password2: "" };
    let I = null, W = null, err = "", lost = 0, seen = "", confirming = false, done = null, asked = false, kept = null;
    const root = h("div.solo");
    $("#app").replaceChildren(root);
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const listing = (l) => l.length > 1 ? l.slice(0, -1).join(", ") + " or " + l[l.length - 1] : l[0] || "";
    const steps = () => (done ? done.first : W.first) ? STEPS : STEPS.filter((x) => x !== "Admin");

    async function timed(url, opt, ms) {
      const c = new AbortController();
      const t = setTimeout(() => c.abort(), ms);
      try { return await fetch(url, Object.assign({ cache: "no-store", signal: c.signal }, opt)); } finally { clearTimeout(t); }
    }
    async function info() {
      const r = await timed("/api/setup/info", { credentials: "same-origin" }, 3000);
      const d = await r.json().catch(() => ({}));
      if (r.status === 401 && d.redirect) {
        if (done || confirming) return null;
        if (asked && W && W.applied && d.redirect !== "/setup") { done = Object.assign({ here: I && I.here, kept_setup_addr: false, ip_mode: "" }, kept || W); draw(); return null; }
        location.href = d.redirect; return null;
      }
      if (!r.ok) throw new Error(d.error || "The gateway answered " + r.status + ".");
      return d;
    }
    async function save(fields) {
      err = "";
      try { W = await api("/api/setup/state", fields); } catch (e) { if (e.message !== "redirect") err = e.message; }
      draw();
    }
    let go = (step, fields) => save(Object.assign({ step }, fields || {}));

    function moveNote(when) {
      if (!I.here || !W.lan.length || W.lan.includes(I.here) || W.wan === I.here || I.here === "br-fgw") return null;
      return h("p.notice", "This computer is on " + I.here + ", which you haven't picked. ", when, h("b", "move this computer's cable to " + listing(W.lan)),
        ". The page finds the gateway again by itself. It can take your computer up to a minute to get an address there.");
    }

    function stepBody(name) {
      if (name === "Welcome") {
        return [h("h2", "Set up FoilGateway"), h("p", "FoilGateway sits in the cable path and filters what crosses it. Next you choose whether it sits between the internet and your switch, or between your existing router and your switch."),
          h("p", "Until setup is done, every port answers, so it doesn't matter where the cable is right now. You pick which port does what in a moment."),
          h("p", "Nothing on the network changes until the last step, and that step undoes itself unless this browser can still reach the gateway afterwards."),
          h("p.mute", "Connected from " + I.client_ip + (I.here ? " on " + I.here : "") + ". Gateway " + (I.hostname || "") + ".")];
      }
      if (name === "Admin") {
        const u = h("input", { value: W.user || "admin", autocomplete: "username", id: "su", style: "width:100%" });
        const p1 = h("input", { type: "password", value: F.password, oninput: (e) => F.password = e.target.value, autocomplete: "new-password", style: "width:100%" });
        const p2 = h("input", { type: "password", value: F.password2, oninput: (e) => F.password2 = e.target.value, autocomplete: "new-password", style: "width:100%" });
        return [h("h2", "Admin account"), h("p", "This is who signs in to these pages. You can add more admins later."), h("label", "Name"), u, h("label", "Password (at least 10 characters)"), p1, W.has_password ? h("p.hint", "Already set. Leave both boxes empty to keep it.") : null, h("label", "Same password again"), p2];
      }
      if (name === "Mode") {
        const pick = (id) => () => save({ placement: id });
        const card = (id, label, plain, when, pros, cons, see, no, caution) => {
          const on = (W.placement || "router_switch") === id;
          return h("div.portrow" + (on ? ".here" : ""), { onclick: pick(id), role: "button", tabindex: 0 },
            h("b", label),
            h("div",
              h("div", plain),
              h("div.mute", when),
              h("div", { style: "margin-top:6px" }, h("b", "Pros"), h("ul.compact", pros.map((x) => h("li", x)))),
              cons.length ? h("div", h("b", "Cons"), h("ul.compact", cons.map((x) => h("li", x)))) : null,
              caution ? h("p.hint", h("b", "Caution: "), caution) : null,
              h("p.hint", "Can see: " + see),
              h("p.hint", "Cannot see: " + no)),
            h("div.acts", on ? h("span.pill.handled", "Selected") : h("button.quiet", { onclick: (e) => { e.stopPropagation(); pick(id)(); } }, "Select")));
        };
        return [h("h2", "Where Does FoilGateway Sit?"),
          h("p", "Both options place FoilGateway as a bridge (a transparent connection that filters traffic without changing IP addresses). Connect WAN (the cable going out to your internet/router) and LAN (the cable going to your switch, Wi-Fi, or devices). Everything behind the LAN port is protected."),
          h("div.ports",
            card("internet_switch", "Between Internet and Switch",
              "Modem / fiber box (ONT) → FoilGateway → switch (and Wi-Fi access points).",
              "Plugged straight into your modem / fiber box, with your switch or Wi-Fi behind FoilGateway. Turn on the Router module after setup so FoilGateway handles internet sharing (NAT) and automatic device IP addresses (DHCP).",
              ["WAN faces your modem / fiber box", "LAN faces your switch and Wi-Fi", "Devices behind the LAN port are protected"],
              [],
              "Traffic between devices behind FoilGateway and the rest of the network. Not traffic between two devices on the same switch or Wi-Fi.",
              "Anything upstream of the WAN port.",
              "Place the cables correctly; a WAN/LAN swap means no path through."),
            card("router_switch", "Between Router and Switch",
              "Modem / fiber box (ONT) → existing router → FoilGateway → switch / Wi-Fi.",
              "Plugged between your existing router and your switch or devices (an invisible inline bridge). Your current router keeps handing out IP addresses (DHCP), and FoilGateway filters traffic without changing any device settings.",
              ["WAN faces your existing router", "LAN faces your switch and Wi-Fi", "Devices behind the LAN port are protected", "Simple setup if a router is not needed."],
              ["Anything upstream of the WAN port (including the router and its upstream) is not filtered", "If your router is your Wi-Fi provider, then Wi-Fi devices are not filtered."],
              "Traffic between devices behind FoilGateway and the rest of the network. Not traffic between two devices on the same switch or Wi-Fi.",
              "Anything upstream of the WAN port (including the router and its own upstream).")),
          h("p.mute", "You can change cables later; re-run Setup if ports move.")];
      }
      if (name === "Ports") {
        const guess = I.wan_guess ? h("p.hint", I.wan_guess + " got its address from another router, so it's picked as WAN. Change it if that's wrong.") : null;
        return [h("h2", "Which port is which"),
          W.placement === "internet_switch"
            ? h("p", "Select ", h("b", "WAN"), " (the cable going out to your internet/router) for your modem / fiber box (ONT), and ", h("b", "LAN"), " (the cable going to your switch, Wi-Fi, or devices). You can pick more than one LAN port. Use Blink to see which socket is which.")
            : h("p", "Select ", h("b", "WAN"), " (the cable going out to your internet/router) for your existing router, and ", h("b", "LAN"), " (the cable going to your switch, Wi-Fi, or devices). You can pick more than one LAN port. Use Blink to see which socket is which."),
          h("p.hint", W.placement === "internet_switch" ? "Your WAN port faces the internet, so settings and SSH (secure remote command-line access) answer only from your own devices." : "Your devices keep the addresses your router gives them. Settings and SSH (secure remote command-line access) answer from both sides."),
          h("div", { id: "portlist" }, portPicker(I.ports, W.lan, W.wan, (n, r) => { const sel = { lan: W.lan.slice(), wan: W.wan }; pickRole(sel, n, r); save(sel); }, blink)),
          guess,
          W.wan && !(I.ports.find((p) => p.name === W.wan) || {}).link ? h("p.hint", "No cable in " + W.wan + " yet. That's fine; plug it in whenever you like.") : null,
          moveNote("After you press Apply, ")];
      }
      if (name === "Settings port") {
        return [h("h2", "Settings port"), h("p", "These pages answer over HTTPS on this port. 8443 is fine unless something else uses it."),
          h("input", { type: "number", min: 1, max: 65535, value: W.admin_port, id: "sp" }),
          h("p.hint", "The certificate is made on the gateway itself, so the browser warns about it once for each address. That's expected.")];
      }
      if (name === "Safety") {
        return [h("h2", "Management safety"), h("p", "The computers listed here can always open these pages and SSH, whatever rules you set later. They do not get extra internet access. Their rules come first and can't be overridden from these pages."),
          h("p.notice", "Add at least the computer you’re using now. It can always get back in, whatever you change later. Safety computers can open the settings pages and connect over SSH. Both require signing in."),
          h("label.check", h("input", { type: "checkbox", checked: W.safety, onchange: (e) => save({ safety: e.target.checked, safety_hosts: $("#sh").value }) }), "Keep Management Safety On (Recommended)"),
          h("label", "Always-Allowed Computers"), h("input", { value: W.safety_hosts || (I.client_ip.includes(".") ? I.client_ip : ""), id: "sh", style: "width:100%" }),
          h("p.hint", "Filled in with this computer (" + I.client_ip + "). Add more separated by commas."),
          h("label", "New devices get"), h("div.seg", ["normal", "lan_only"].map((p) => h("button" + ((W.new_devices || "normal") === p ? ".on." + p : ""), { onclick: () => save({ new_devices: p, safety_hosts: $("#sh").value }) }, POLICY[p])))];
      }
      if (name === "Review") {
        return [h("h2", "Check before applying"),
          W.note ? h("p.notice", W.note) : null,
          h("dl.review",
            W.first ? [h("dt", "Admin"), h("dd", W.user)] : null,
            h("dt", "WAN"), h("dd", W.wan), h("dt", "LAN"), h("dd", W.lan.join(", ")),
            h("dt", "Placement"), h("dd", (W.placement === "internet_switch") ? "Between Internet and Switch" : "Between Router and Switch"),
            h("dt", "Mode"), h("dd", "Bridge"),
            h("dt", "Settings page"), h("dd", "https://" + I.name + ":" + W.admin_port + ", or the address your router gives the gateway, port " + W.admin_port),
            h("dt", "Safety"), h("dd", W.safety ? "on, always allowed: " + W.safety_hosts : "off"),
            h("dt", "New devices"), h("dd", POLICY[W.new_devices || "normal"])),
          h("p", "Applying loads the rules and joins the ports into one bridge. The network drops for a few seconds while that happens. Then this page has to reach the gateway again; if it can't within a few minutes, the bridge comes apart and the ports go back the way they were."),
          moveNote("When you press Apply, "),
          W.safety ? null : h("p.notice", "Safety is off. A bad rule could lock you out.")];
      }
      if (done) {
        W = done;
        return [h("h2", "Done"), h("p.notice.ok", W.placement === "internet_switch" ? "The bridge stays. " + done.wan + " goes to your modem or fiber box, " + done.lan.join(", ") + " to your switch or devices." : "The bridge stays. " + done.wan + " goes to your existing router, " + done.lan.join(", ") + " to your devices."),
          done.ip_mode === "fixed"
            ? h("p", "Find the gateway at https://" + I.name + ":" + W.admin_port + " or at the fixed address you gave it." + (W.placement === "internet_switch" ? " This page and SSH answer only from your own devices." : " SSH works from both sides."))
            : h("p", "From now on, open FoilGateway at ", h("b", "https://" + I.name + ":" + W.admin_port + "/"), ". In a few seconds the gateway may move to the address your router keeps for it, and this page would stop answering. If that name doesn't open on this computer, use the address your router lists for FoilGateway." + (W.placement === "internet_switch" ? " This page and SSH answer only from your own devices." : " SSH works from both sides.")),
          h("p", "Remote Desktop from outside (port 3389) stays blocked by default. Devices on your home network can still use it; FortNox (the strictest protection level) blocks that too. Open it for one device on Ports only if you need it."),
          h("p", "You start in Audit (logs what would be blocked without blocking it). When you leave Audit, FoilGateway applies the Normal protection level. ", h("a", { href: "/firewall/coach" }, "Best Practices"), " can walk you through the rest."),
          done.ip_mode === "fixed" ? h("p", h("a.btn", { href: W.first ? "/login" : "/" }, W.first ? "Sign in" : "Open the dashboard"))
            : h("p", h("a.btn", { href: "https://" + I.name + ":" + W.admin_port + (W.first ? "/login" : "/") }, (W.first ? "Sign In at " : "Open the Dashboard at ") + I.name))];
      }
      const a = W.applied || {};
      return [h("h2", "Waiting for this page to check in"), h("p", { id: "applying" }, "The bridge is up. It's kept once this page reaches the gateway through it. If that doesn't happen in ", h("b", { id: "left" }, String(a.left || 0)), " seconds, it comes apart again."),
        moveNote("Now ")];
    }

