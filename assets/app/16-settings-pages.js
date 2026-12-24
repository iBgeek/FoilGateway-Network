      const P = {
        modules: () => modulesPanels(d.modules, refresh),
        speed: () => speedTestPanel(),
        ports: () => panel("Ports", wanLock, h("p.hint", gloss("WAN"), " is the cable to your router; ", gloss("LAN"), " goes to your switch or devices. You can have more than one LAN port. The WAN port is locked until you unlock it. ", gloss("SSH"), (c.ssh_from_wan ? " answers from both sides" : " answers only from the LAN") + (c.admin_from === "lan" ? "; this page only from the LAN." : "; this page from both sides.")),
              ROUTER_MOD ? h("p.hint", { style: "margin-top:0" }, "With Router on, the same port picker gets one more role: WAN 2 for failover. ", xlink("/router/wan", "Failover settings on Router, WAN")) : null,
              portPicker(d.ports, picked.lan, picked.wan, (n, r) => { pickRole(picked, n, r); refresh(); }, null, !unlocked, ROUTER_MOD ? picked.wan2 : undefined),
              h("div.row", { style: "margin-top:10px" }, h("button", { onclick: savePorts }, "Save Ports"))),
        address: () => (ROUTER_MOD || c.address_used === false)
          ? (getLayout() === "v3" ? null : panel("Gateway Address", null,
              h("div.notice.calm", h("b", "Off while Router is on. "), "The gateway now uses its router LAN IP" + (c.router_lan_ip ? " (" + c.router_lan_ip + ")" : "") + (c.router_dns_ip && c.router_dns_ip !== c.router_lan_ip ? " and its DNS address (" + c.router_dns_ip + ")" : "") + ". These settings are used again if Router is turned off. ", xlink("/router/dhcp", "Router LAN settings")),
              h("div.locked", { "aria-disabled": "true" },
                h("label.check", h("input", { type: "radio", name: "ipm", disabled: true }), "From the router (DHCP)"),
                h("label.check", h("input", { type: "radio", name: "ipm", disabled: true }), "Fixed address"),
                h("div.fixed", ["Address", "Mask", "Gateway", "DNS servers"].map((t) => h("div", h("label", t), h("input", { value: "", disabled: true })))),
                h("div.row", { style: "margin-top:10px" }, h("button", { disabled: true }, "Save address")))))
          : panel("Gateway Address", null, h("p.hint", "The gateway's own address on your network. Now: " + ((d.bridge_ips || []).join(", ") || "none") + ". A fixed address needs a gateway. Saving one moves this page to the new address, where you sign in to keep it; if nobody does, the old address comes back when the countdown ends."),
              h("label.check", h("input", { type: "radio", name: "ipm", checked: addr.mode === "dhcp", onchange: () => { addr.mode = "dhcp"; refresh(); } }), "From the router (DHCP)"),
              h("label.check", h("input", { type: "radio", name: "ipm", checked: addr.mode === "fixed", onchange: () => { addr.mode = "fixed"; refresh(); } }), "Fixed address"),
              (getLayout() === "v3" && addr.mode !== "fixed") ? null : h("div.fixed", fld("ip", "Address", "10.10.10.5"), fld("mask", "Mask", "255.255.255.0"), fld("gateway", "Gateway", "10.10.10.1"), (getLayout() === "v3" && dnsMod) ? null : fld("dns", "DNS servers", "10.10.10.1, 9.9.9.9")),
              h("div.row", { style: "margin-top:10px" }, h("button", { onclick: saveAddr }, "Save address"))),
        safety: () => panel("Management Safety", null, h("p.hint", "Add at least the computer you’re using now. It can always open this page and SSH, whatever else you change later — but it does not get a free pass to the internet. Ports: " + (c.safety_ports || []).join(", ") + "."),
              h("label.check", safeOn, "Safety on"), h("label", "Always-allowed computers (IPv4 or IPv6 addresses, comma separated)"), h("div.row", hosts),
              h("label.check", sure, "I understand turning safety off can lock everyone out"),
              h("div.row", { style: "margin-top:8px" }, h("button", { onclick: () => run({ action: "safety", safety: safeOn.checked, safety_hosts: hosts.value, confirm_off: sure.checked }) }, "Save safety"))),
        who: () => panel("Who Can Open This Page", null, (ROUTER_MOD || c.placement === "internet_switch")
              ? h("p.hint", "Your WAN port faces the internet. With Only Devices Behind the Gateway, this page answers only your own devices. The safety computers always get in.")
              : h("p.hint", "Anyone on the home network or the router side is the default. Only devices behind the gateway is safer: a stranger on your home network (router side) can't reach the sign-in page. The safety computers always get in."),
              (ROUTER_MOD || c.placement === "internet_switch") && c.admin_from !== "lan" ? h("p.notice", "Anyone on the internet can reach this sign-in page. Pick Only Devices Behind the Gateway unless you really need it from outside.") : null,
              h("label.check", h("input", { type: "radio", name: "af", value: "both", checked: c.admin_from !== "lan" }), (ROUTER_MOD || c.placement === "internet_switch") ? "Anyone on the Internet Side or Behind the Gateway" : "Anyone on the Home Network or the Router Side"),
              h("label.check", h("input", { type: "radio", name: "af", value: "lan", checked: c.admin_from === "lan" }), "Only Devices Behind the Gateway (Safer)"),
              h("div.row", { style: "margin-top:8px" }, h("button", { onclick: () => {
                const pick = (document.querySelector('input[name="af"]:checked') || {}).value || "both";
                if (pick === (c.admin_from === "lan" ? "lan" : "both")) return;
                if (pick === "lan") ask("Only devices behind the gateway?", "Devices on the home network or router side can no longer open this page. If this browser is on that side it loses the page too, and the change undoes itself when the countdown ends. " + undoHint(c.rollback_secs), "Change", () => run({ action: "admin_from", admin_from: "lan" }), true);
                else run({ action: "admin_from", admin_from: "both" });
              } }, "Save"))),
        ssh: () => {
          const wi = ROUTER_MOD || c.placement === "internet_switch", on = !!c.ssh_from_wan;
          const side = wi ? "The Internet Side" : "The Home Network (Router Side)";
          return panel("SSH", null,
            h("div.stat-grid", h("div.stat-row", h("span", "SSH From Your LAN"), h("span.ok", "On"))),
            h("p.hint", "Devices behind the gateway and the safety computers can always use SSH. Signing in is still required."),
            qs(swBtn(on, () => { sshErr = ""; change("/api/settings", { action: "ssh_from_wan", ssh_from_wan: !on }).catch((e) => { sshErr = e.message; refresh(); }); }), "SSH From " + side,
              wi ? "Off is safer. Turn it on only if you need to reach FoilGateway over SSH from outside your home."
                : "Your WAN port goes to your home router, so this side is your home network, not the internet. Off means only devices behind the gateway can use SSH."),
            on && wi ? h("p.notice.bad", h("b", "SSH is open to the internet. "), "Anyone on the internet can try to sign in on TCP 22. Turn this off unless you really need it from outside. ", can("firewall_view") ? xlink("/firewall", "See it on Firewall") : null) : null,
            sshErr ? h("p.notice.bad", h("b", "Couldn't change SSH. "), sshErr, " Nothing changed, so SSH from " + side.toLowerCase() + " is still " + (on ? "On" : "Off") + ".") : null,
            h("p.hint", "A change goes in with the usual countdown. If this browser doesn't keep it, it goes back."));
        },
        adminport: () => panel("Settings Port", null, h("p.hint", "The HTTPS port for this page. It’s kept open for the safety computers. After a change, open the new address within the countdown — " + undoHint(c.rollback_secs)), h("div.row", port, h("button", { onclick: () => run({ action: "admin_port", admin_port: Number(port.value) }) }, "Change Port"))),
        geo: () => h("div", { id: "geo" }, geoPanel(d.geo)),
        tz: () => panel("Time and Formats", null,
              h("p.hint", "Used for times on these pages and for when “today” starts."),
              h("label", "Time Zone"), h("div.row", tz, h("button", { onclick: () => run({ action: "timezone", timezone: tz.value }) }, "Save")),
              h("label", "Clock"), h("div.seg",
                h("button" + (d.hour12 !== false ? ".on" : ""), { onclick: () => run({ action: "time_prefs", hour12: true }) }, "12-Hour"),
                h("button" + (d.hour12 === false ? ".on" : ""), { onclick: () => run({ action: "time_prefs", hour12: false }) }, "24-Hour")),
              h("label", "Date Format"), h("div.seg",
                [["ymd", "2026-11-04"], ["mdy", "11/04/2026"], ["dmy", "04/11/2026"]].map(([k, lab]) =>
                  h("button" + ((d.date_fmt || "ymd") === k ? ".on" : ""), { onclick: () => run({ action: "time_prefs", date_fmt: k }) }, lab))),
              h("p.hint", dualUp(d.status))),
        log: () => panel("Capture Log", h("a.btn.quiet", { href: "/log" }, "View"),
              h("p.hint", d.log_count + " lines kept" + (d.log_oldest ? ", the oldest from " + when(d.log_oldest) : "") + "."),
              h("label", "Keep lines for (days)"), h("div.row", keep, h("button", { onclick: () => saveDays(false) }, "Save")),
              h("label", "Download"), h("div.row", h("a.btn.quiet", { href: "/api/log.txt" }, "Everything"), "or from", lf, "to", lt,
                h("button.quiet", { onclick: () => { location.href = "/api/log.txt?" + new URLSearchParams({ from: lfv, to: ltv }); } }, "Download range"))),
        backup: () => {
          const bPass = h("input", { type: "password", id: "backup-pass", placeholder: "Optional passphrase (8+ chars)", autocomplete: "new-password", style: "width:360px;max-width:100%;flex:none" });
          const dlEnc = async () => {
            errBox.textContent = "";
            const pw = bPass.value;
            if (!pw) { location.href = "/api/backup"; return; }
            if (pw.length < 8) { errBox.textContent = "Use a backup passphrase of at least 8 characters, or leave it blank for an unencrypted backup."; return; }
            try {
              const r = await fetch("/api/backup", { method: "POST", credentials: "same-origin", cache: "no-store", headers: { "X-FG": "1", "Content-Type": "application/json" }, body: JSON.stringify({ passphrase: pw }) });
              if (!r.ok) { const ej = await r.json().catch(() => ({})); errBox.textContent = ej.error || "Could not create encrypted backup."; return; }
              const blob = await r.blob();
              const a = document.createElement("a");
              a.href = URL.createObjectURL(blob);
              a.download = "foilgateway-settings.enc.json";
              a.click();
              setTimeout(() => URL.revokeObjectURL(a.href), 5000);
              bPass.value = "";
              announce("Encrypted backup downloaded.");
            } catch (e) { errBox.textContent = e.message || "Could not download backup."; }
          };
          return panel("Backup and Restore", null, h("p.hint", "Ports, safety, firewall settings, lists and devices in one file. Admins and passwords aren’t in it. Add a passphrase to encrypt the backup with AES-256-GCM."),
              h("div.row", { style: "flex-wrap:wrap;margin-bottom:8px" }, bPass, h("button.quiet", { type: "button", onclick: dlEnc }, "Download Backup")),
              h("div.row", file, h("button", { onclick: async () => {
                const f = file.files[0]; if (!f) return;
                let j; try { j = JSON.parse(await f.text()); } catch (e) { errBox.textContent = "That file isn’t a backup."; return; }
                const stamp = f.name || "the chosen file";
                const rPass = j && j.encrypted ? h("input", { type: "password", placeholder: "Backup passphrase", autocomplete: "off" }) : null;
                const go = h("button.danger", { onclick: () => {
                  const payload = j && j.encrypted ? Object.assign({}, j, { passphrase: rPass ? rPass.value : "" }) : j;
                  hideBox();
                  change("/api/restore", payload).catch((e) => { errBox.textContent = e.message; });
                } }, "Restore");
                showBox(
                  h("h3", "Replace Your Settings?"),
                  h("p", "Settings go back to ", h("b", stamp), ". Anything changed since then is lost."),
                  h("ul.warn",
                    h("li", "Ports, safety, firewall, lists and device policies are replaced."),
                    h("li", "Admin accounts and passwords stay as they are.")),
                  rPass ? [h("label", "Encrypted backup passphrase"), rPass] : null,
                  h("p.hint", "Download today’s settings first if you want a copy before they are replaced."),
                  helpLink(),
                  h("div.acts",
                    h("button.quiet", { onclick: hideBox }, "Cancel"),
                    h("a.btn.quiet", { href: "/api/backup" }, "Download Current First"),
                    go));
              } }, "Restore")));
        },
        star: () => githubStarNote(),
        certs: () => {
          const day = (t) => t ? new Date(t * 1000).toLocaleDateString() : "no end date";
          const info = (title, c, rows) => c ? h("div.sect", h("h4", title),
            h("div.kv", h("span.mute", "Runs out"), h("span", day(c.not_after)),
              h("span.mute", "SHA-256"), h("code.fp", c.sha256),
              c.names && c.names.length ? [h("span.mute", "Names"), h("span", c.names.join(", "))] : null, rows)) : h("p.empty", title + ": none yet.");
          const renew = () => ask("Make a new certificate?", "The gateway issues a new certificate for this page from its own certificate authority, for " + cd.names.join(", ") + ". Computers that installed the gateway's certificate trust it straight away; others show a browser warning until they install it.", "Make a new certificate", async () => {
            try { await api("/api/certs", { action: "new" }); } catch (e) { errBox.textContent = e.message; return; }
            showBox(h("h3", "New certificate in use"), h("p", "New connections to this page use it now. Reload the page if your browser asks."), h("div.acts", h("button", { onclick: () => { hideBox(); refresh(); } }, "OK")));
          });
          return [
            panel("This Gateway's Certificate Authority", null,
              h("p.hint", "The gateway makes its own certificates. Its private key stays on the gateway and is never downloaded."),
              info("Certificate authority", cd.ca, cd.ca_thumbprint ? [h("span.mute", "Windows thumbprint"), h("code.fp", cd.ca_thumbprint)] : null),
              h("div.row", { style: "margin-top:10px" },
                h("a.btn", { href: "/api/certs/foilgateway-ca.crt" }, "Download certificate (.crt)"),
                h("a.btn.quiet", { href: "/api/certs/foilgateway-ca.cer" }, "Download certificate (.cer)"))),
            panel("This page's certificate", null,
              info("Page certificate", cd.server),
              h("div.row", { style: "margin-top:10px" }, h("button.quiet", { onclick: renew }, "Make a new certificate"))),
          ];
        },
        certs_side: () => {
          const day = (t) => t ? new Date(t * 1000).toLocaleDateString() : "no end date";
          return panel("About Certificates", null,
            cd.ca_replaced && cd.served_by_old_ca ? h("p.notice", h("b", "Replaced " + day(cd.ca_replaced) + ". "), "The old certificate authority could vouch for any website, so it was replaced by this limited one. Install the new one on your computers, remove the old one (Windows: certmgr, Trusted Root Certification Authorities; Mac: Keychain Access), then press Make a New Certificate.") : null,
            h("p.hint", "Install the certificate authority on a computer once, and that computer trusts this page without a warning, at the gateway's local names and private addresses."),
            h("p.notice", h("b", "Only install it on your own computers. "), "It is limited to local names (like foilgateway.local) and private addresses, so it can't vouch for banks, mail or any other website, even if someone copied the gateway's files. You can also skip it and accept the browser's warning for this page."),
            h("div.sect.howto", h("h4", "Install It on Windows"),
              h("ol.howto-steps",
                h("li", "Open the downloaded ", h("b", "foilgateway-ca.crt"), "."),
                h("li", "Choose ", h("b", "Install Certificate…"), "."),
                h("li", "Store Location: ", h("b", "Current User"), ", then ", h("b", "Next"), "."),
                h("li", "Choose ", h("b", "Place all certificates in the following store"), ", then ", h("b", "Browse…"), "."),
                h("li", "Pick ", h("b", "Trusted Root Certification Authorities"), ", ", h("b", "OK"), ", ", h("b", "Next"), ", ", h("b", "Finish"), "."),
                h("li", "Windows warns that you are about to install a certificate. Check that the Thumbprint it shows matches the Windows thumbprint on the left, then choose ", h("b", "Yes"), "."),
                h("li", "Close every browser window and open this page again.")),
              h("h4", "Mac"),
              h("p.hint", "Open the .crt (it goes into Keychain Access), double-click FoilGateway local CA, open Trust and set When using this certificate to Always Trust."),
              h("h4", "Phones and tablets"),
              h("p.hint", "iPhone/iPad: open the .crt, install the profile in Settings, then turn it on under General > About > Certificate Trust Settings. Android: Settings > Security > Encryption & credentials > Install a certificate > CA certificate, and pick the .crt.")));
        },
        view: () => h("div",
          panel("Interface Layout", h("span.pill.ok", getLayout() === "v3" ? "New v3" : "Classic v2"),
            h("p.hint", "Switch anytime between the new FoilGateway v3 layout and the classic v2 layout. Saved in this browser immediately."),
            h("div.v3-layout-pick",
              h("button.v3-layout-opt" + (getLayout() === "v3" ? ".on" : ""), { id: "layout-opt-v3", type: "button", onclick: () => setLayout("v3") },
                h("b", "New v3 Layout"),
                h("span", "Streamlined dark-mode shell, slim top status strip, Ctrl+K Quick Find, grouped sub-tabs, and phone slide-out menu.")),
              h("button.v3-layout-opt" + (getLayout() === "v2" ? ".on" : ""), { id: "layout-opt-v2", type: "button", onclick: () => setLayout("v2") },
                h("b", "Classic v2 Layout"),
                h("span", "Original FoilGateway v2 sidebar navigation and classic page banners.")))),
          h("div", { style: "height:14px" }),
          panel("Dashboard Cards", null, h("p.hint", "Pick which cards show along the top of the dashboard. This is saved on the gateway, so it's the same in every browser. Turning a card off also stops any measuring only that card needs."),
              table(["Card", ""], CARDS.map((c) => {
                const on = cardOn(d.status, c);
                return h("tr", { "data-key": c.id }, h("td", c.label), h("td.num", h("div.seg.onoff", h("button" + (on ? ".on" : ""), { type: "button", "aria-pressed": String(on), onclick: () => on || run({ action: "card", id: c.id, on: true }) }, "On"), h("button" + (on ? "" : ".on"), { type: "button", "aria-pressed": String(!on), onclick: () => !on || run({ action: "card", id: c.id, on: false }) }, "Off"))));
              }), ""))),
        setup: () => panel("Setup", null,
              h("p.hint", "Go through ports, the settings port and safety again. Admin accounts aren't changed."), h("button.quiet", { onclick: rerun }, "Run Setup Again"),
              h("div.ver", { id: "versions" }, h("div.ok", h("span.vl", "Active version:"), " " + d.release.current),
                d.release.previous ? h("div.warn", h("span.vl", "Roll back version:"), " " + d.release.previous) : h("div.hint", "Nothing to roll back to yet. The current version is kept at the next update.")),
              h("p.hint", "Restart is only needed after an update, or if support asks. Roll back if this version misbehaves."),
              h("div.row.same", h("button.danger", { id: "restart", onclick: restartAsk }, "Restart"),
                (getLayout() === "v3" && !d.release.previous) ? null : h("button.danger", { id: "rollback", disabled: !d.release.previous, title: d.release.previous ? "" : "No earlier version kept", onclick: () => rollbackAsk(d.release) }, "Roll back"))),
      };
      const TOPICS = {
        "/settings": [["ports", "address", "speed"], ["who", "ssh", "adminport", "safety"]],
        "/settings/certs": [["certs"], ["certs_side"]],
        "/settings/general": [["tz"], ["geo"]],
        "/settings/log": [["log"], []],
        "/settings/setup": [["setup"], ["backup", "star"]],
        "/settings/view": [["view"], []],
        "/settings/modules": [["modules"], []],
      };
      const [left, right] = TOPICS[PATH] || TOPICS["/settings"];
      const title = (SUBS.settings.find(([u]) => u === PATH) || SUBS.settings[0])[1];
      const tips = {
        "/settings/log": panel("About Capture Log", null, h("p.hint", "Download or trim kept lines here. Open the full log from Capture Log in the sidebar.")),
        "/settings/view": panel("About View", null, h("p.hint", "Cards you turn off stop measuring work the dashboard no longer shows. Saved on the gateway for every browser.")),
        "/settings/modules": panel("About Modules", null, h("p.hint", "While a module is on, its settings live only in its own pages. Turning it off puts them back where they were, with the same values."), h("p.hint", "Turning a module off never changes your firewall settings."), h("p.hint", h("b", "Now: "), modulesNow(d.modules))),
      };
      const rightKids = right.length ? right.map((k) => P[k]()) : (tips[PATH] ? [tips[PATH]] : []);
      render(
        header("Settings · " + title, d.status), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), errBox,
        h("div.body.two",
          h("div.col", { "data-k": "set-l" }, left.map((k) => P[k]())),
          h("div.col", { "data-k": "set-r" }, rightKids)));
      if (location.hash === "#geo" && $("#geo")) $("#geo").scrollIntoView();
      clearTimeout(geoSoon);
      if (d.geo.on && (d.geo.phase === 1 || d.geo.phase === 2)) geoSoon = setTimeout(refresh, 1500);
    });
  }

  function login() {
    document.title = "Sign in - FoilGateway";
    const u = h("input", { id: "login-name", autocomplete: "username", placeholder: "Name" }), p = h("input", { id: "login-pass", type: "password", autocomplete: "current-password", placeholder: "Password" });
    const err = h("div.err", { "data-ref": "" });
    const next = sameSitePath(new URLSearchParams(location.search).get("next") || "") || "/";
    const go = async (e) => { e.preventDefault(); err.textContent = ""; try { await api("/api/login", { user: u.value, password: p.value }); location.href = next; } catch (x) { err.textContent = x.message; } };
    const upd = h("div");
    $("#app").replaceChildren(h("div.solo", h("form.login", { onsubmit: go },
      h("div.brand", h("img", { src: "/s/icon.svg", alt: "" }), h("div", h("b", "FoilGateway"), h("small", "Network edition"))),
      h("section.panel", h("h2", "Sign in"), upd, h("label", { for: "login-name" }, "Name"), u, h("label", { for: "login-pass" }, "Password"), p, err, h("div", { style: "margin-top:12px" }, h("button", { type: "submit" }, "Sign in"))))));
    fetch("/api/update-pending", { cache: "no-store" }).then((r) => r.ok ? r.json() : null).then((d) => {
      if (d && d.pending) upd.replaceChildren(h("p.notice", h("b", "FoilGateway was just updated. Sign in within " + Math.max(1, Math.ceil((d.left || 0) / 60)) + " minutes to keep the new version, or the previous version comes back.")));
    }).catch(() => {});
    u.focus();
  }

