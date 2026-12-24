  function apiRefPage() {
    every(0, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/reference")]);
      statusBox(st);
      const label = {};
      d.perms.forEach((p) => { label[p.id] = p.label; });
      const needs = (n) => n === "any" ? h("span.mute", "Anyone signed in") : h("code", n);
      render(
        header("Settings · API Reference", st),
        h("div.body.two",
          h("div.col", { "data-k": "ref-l" },
            grow(panel("Calls", null,
              table(["Method", "Path", "Needs", "What it does"], d.routes.map((r) => h("tr", h("td", r.method), h("td.nowrap", h("code", r.path)), h("td.nowrap", needs(r.needs)), h("td", r.what))), "No calls."),
              h("p.hint", "Admins can make every call, including ones not listed here. Anything not listed is for admins only. A call the key's user isn't allowed to make gets 403.")))),
          h("div.col", { "data-k": "ref-r" },
            panel("Using a Key", null,
              h("p", "Send the key in the Authorization header as ", h("b", "Bearer fgk_…"), ". Make a key in Settings, Users. The user must have Use the API with a key turned on."),
              h("p.hint", "Wrong keys count toward the same lockout as wrong passwords. Answers are JSON. Calls that change something take a JSON body.")),
            panel("Permissions", null,
              table(["Name", "Group", "Lets the user"], d.perms.map((p) => h("tr", h("td.nowrap", h("code", p.id)), h("td", p.group), h("td", p.label))), "")),
            grow(panel("Notifications", null,
              h("p", "Each message is a POST with a JSON body: gateway, version, event, title, text, device and at (Unix time)."),
              h("p", "Headers: ", h("code", "X-FoilGateway-Event"), ", ", h("code", "X-FoilGateway-Timestamp"), " and ", h("code", "X-FoilGateway-Signature"), "."),
              h("p.hint", "The signature is sha256= followed by the HMAC-SHA256, in hex, of the timestamp, a dot, and the raw body, keyed with the destination's signing secret. An https:// destination with a certificate fingerprint is sent only to the certificate whose SHA-256 matches it. Events: " + Object.keys(EVENT_TEXT).join(", ") + ", and test from Send Test. For new_device, look and blocked, the first message for a device goes at once; later ones within 5 minutes come as one message whose text starts with the count."))))));
    });
  }
  function speedOnlyPage() {
    every(0, async () => {
      const st = await api("/api/status");
      statusBox(st);
      render(header("Settings · Speed Test", st), h("div.body.two", h("div.col", { "data-k": "speed-l" }, speedTestPanel()), h("div.col", { "data-k": "speed-r" })));
    });
  }

  function settings() {
    shell("Settings");
    if (PATH === "/settings/help") return helpPage();
    if (PATH === "/settings/about") return aboutPage();
    if (PATH === "/settings/updates" || PATH === "/updates") return updatesPage();
    if (PATH === "/settings/users" || PATH === "/settings/account") return usersPage();
    if (PATH === "/settings/notify") return notifyPage();
    if (PATH === "/settings/storage" && ME.admin) return storagePage();
    if (PATH === "/settings/api") return apiRefPage();
    if (!ME.admin) return speedOnlyPage();
    if (new URLSearchParams(location.search).has("confirm")) api("/api/confirm", {}).catch(() => {});
    let picked = null, unlocked = false, addr = null, sshErr = "";
    every(0, async () => {
      const d = await api("/api/settings");
      const cd = PATH === "/settings/certs" ? await api("/api/certs") : null;
      bridgeIps = d.bridge_ips || [];
      statusBox(d.status);
      const c = d.cfg || {};
      picked = picked || { lan: (c.lan || []).slice(), wan: c.wan, wan2: c.wan2 || "" };
      addr = addr || Object.assign({ mode: c.ip_mode || "dhcp" }, c.fixed || { ip: "", mask: "255.255.255.0", gateway: "", dns: "" });
      const errBox = h("div.err", { "data-ref": "" });
      const run = (body) => change("/api/settings", body).catch((e) => { errBox.textContent = e.message; });
      const saveDays = (confirm) => change("/api/settings", { action: "log_days", days: Number(keep.value), confirm }, (res) => {
        if (!res.confirm_delete) return refresh();
        showBox(h("h3", "Delete old log lines?"),
          h("p", "This permanently deletes " + res.confirm_delete + (res.confirm_delete === 1 ? " line" : " lines") + " older than " + res.days + (res.days === 1 ? " day" : " days") + ". It can't be undone."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button.danger", { onclick: () => { hideBox(); saveDays(true); } }, "Delete")));
      }).catch((e) => { errBox.textContent = e.message; });
      const hosts = h("input", { value: (c.safety_hosts || []).join(", "), style: "min-width:0;flex:1 1 220px" });
      const safeOn = h("input", { type: "checkbox", checked: c.safety });
      const sure = h("input", { type: "checkbox" });
      const port = h("input", { type: "number", min: 1, max: 65535, value: c.admin_port, style: "width:110px" });
      const tz = h("select", { "aria-label": "Time zone" }, d.timezones.map((z) => h("option", { value: z, selected: z === d.timezone }, z)));
      const file = h("input", { type: "file", accept: ".json,application/json" });
      const savePorts = () => {
        const moved = picked.wan !== c.wan;
        const go = () => run(Object.assign({ action: "ports", lan: picked.lan, wan: picked.wan, wan_unlocked: moved }, ROUTER_MOD ? { wan2: picked.wan2 || "" } : {}));
        if (moved) ask("Move WAN to " + picked.wan + "?", "The gateway’s link to your router moves from " + c.wan + " to " + picked.wan + ". " + undoHint(c.rollback_secs) + " Moving this can cut every device off.", "Move WAN", go);
        else go();
      };
      const wanLock = unlocked
        ? h("button.quiet", { onclick: () => { unlocked = false; picked.wan = c.wan; refresh(); } }, "Lock WAN Again")
        : h("button.quiet", { onclick: () => ask("Unlock the Port to Your Router (WAN)?", "Moving this can cut every device off. " + undoHint(c.rollback_secs), "Unlock", () => { unlocked = true; refresh(); }) }, "Unlock WAN");
      const dnsMod = !!(d.modules && d.modules.dns && d.modules.dns.on);
      const fld = (k, label, ph) => {
        const locked = k === "dns" && dnsMod;
        return h("div", h("label", label + (locked ? " (DNS module)" : "")), h("input", { id: "addr-" + k, value: locked ? "" : addr[k], placeholder: locked ? "Uses the DNS module" : ph, title: locked ? "The DNS module is on, so the gateway uses it. Its upstream servers are on the DNS → Upstreams page." : "", disabled: addr.mode !== "fixed" || locked, oninput: (e) => { addr[k] = e.target.value; } }));
      };
      const ipv4 = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(v || "").trim()) && String(v).trim().split(".").every((n) => +n <= 255);
      const addrProblems = () => {
        if (addr.mode !== "fixed") return [];
        const p = [];
        if (!ipv4(addr.ip)) p.push("Address: type the gateway's new address, like 10.10.10.5.");
        if (!ipv4(addr.mask)) p.push("Mask: type the network mask, like 255.255.255.0.");
        if (!ipv4(addr.gateway)) p.push("Gateway: type your router's address, like 10.10.10.1. A fixed address needs one to reach the internet.");
        else if (ipv4(addr.ip) && addr.gateway.trim() === addr.ip.trim()) p.push("Gateway: it can't be the gateway's own address.");
        if (!dnsMod && !String(addr.dns || "").trim()) p.push("DNS servers: type at least one, like 10.10.10.1, 9.9.9.9 (or turn on the DNS module).");
        return p;
      };
      const saveAddr = async () => {
        errBox.textContent = "";
        const probs = addrProblems();
        if (probs.length) {
          showBox(h("h3", "Finish the fixed address first"), h("p", "Nothing was changed. Fill in:"), h("ul", probs.map((x) => h("li", x))), h("div.acts", h("button", { onclick: hideBox }, "OK")));
          return;
        }
        const body = { action: "address", ip_mode: addr.mode, ip: addr.ip.trim(), mask: addr.mask.trim(), gateway: addr.mode === "fixed" ? addr.gateway.trim() : addr.gateway, dns: dnsMod ? "" : addr.dns };
        let res;
        try { res = await api("/api/settings", body); } catch (e) { errBox.textContent = e.message; return; }
        if (res.pending && addr.mode === "fixed" && location.hostname !== addr.ip.trim()) {
          const base = location.protocol + "//" + addr.ip.trim() + (location.port ? ":" + location.port : "");
          const dest = base + "/settings?confirm=1";
          let left = 6;
          const cnt = h("b", String(left));
          showBox(h("h3", "Moving to the new address"), h("p", "The gateway is switching to " + addr.ip.trim() + ". This page opens there in ", cnt, " s. Sign in there within " + res.secs + " seconds to keep the change. " + undoHint(res.secs)),
            h("p.hint", "The gateway makes its certificate for the new address by itself. If the browser warns for a moment, reload once it has."),
            h("div.acts", h("a.btn", { href: dest }, "Open " + base + " now")));
          const t = setInterval(() => { left -= 1; cnt.textContent = String(Math.max(left, 0)); if (left <= 0) { clearInterval(t); location.href = dest; } }, 1000);
          return;
        }
        await confirmChange(res);
        refresh();
      };
      const keep = h("input", { type: "number", min: 1, max: 3650, value: d.log_days, style: "width:90px" });
      let lfv = "", ltv = "";
      const lf = datePicker("dl-from", "", (v) => { lfv = v; }), lt = datePicker("dl-to", "", (v) => { ltv = v; });
      const rerun = () => {
        const yes = h("input", { placeholder: "YES", autocomplete: "off" });
        const go = h("button.danger", { disabled: true, onclick: () => { hideBox(); run({ action: "rerun_setup", confirm: yes.value }); } }, "Run Setup");
        yes.addEventListener("input", () => { go.disabled = yes.value.trim() !== "YES"; });
        showBox(h("h3", "Run Setup Again?"),
          h("p", "Devices keep working until the last step, and that step undoes itself within the rollback timer (usually 3 minutes) if this browser loses the gateway. Admins stay as they are."),
          h("label", "Type YES to go on"), yes, helpLink(),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
        yes.focus();
      };
