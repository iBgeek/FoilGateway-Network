  function modulesPanels(m, refreshFn) {
    const dm = (m && m.dns) || { on: false, state: "off" };
    const rm = (m && m.router) || { on: false, state: "off" };
    let confirmOpen = false, rConfirm = false;
    const wrap = h("div");
    const draw = () => {
      requestAnimationFrame(() => { const b = wrap.closest(".body.two"); if (b) b.classList.toggle("rwiz", !!RWIZ); });
      if (RWIZ) { swap(wrap, [routerWizard()]); return; }
      const btn = dm.state === "starting" ? h("button.switch.busy", { disabled: true }, "Starting")
        : swBtn(dm.on, () => { if (dm.on) { confirmOpen = true; draw(); } else change("/api/modules", { module: "dns", on: true }, refreshFn); });
      const note = confirmOpen ? h("div.notice", h("b", "Turn off DNS? "), "The DNS service stops and devices go back to your router's DNS within a minute. Your lists, records and settings are kept for when you turn it on again.",
        h("div.row", { style: "margin-top:8px" }, h("button.small.danger", { perm: "admin", onclick: () => change("/api/modules", { module: "dns", on: false }, refreshFn) }, "Turn Off DNS"), h("button.small.quiet", { onclick: () => { confirmOpen = false; draw(); } }, "Keep On")))
        : dm.state === "conflict" ? h("div.notice.bad", h("b", "DNS didn't turn on. "), "Another DNS server is already answering on the gateway (" + dm.why + "), and FoilGateway won't run two. Stop that program and try again, or keep this module off and keep using it.",
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => change("/api/modules", { module: "dns", on: true }, refreshFn) }, "Try Again"))) : null;
      const rBtn = rm.state === "switching" ? h("button.switch.busy", { disabled: true }, "Switching")
        : swBtn(rm.on, () => { if (rm.on) { rConfirm = true; draw(); } else { RWIZ = { step: 0 }; draw(); } });
      const rb = rm.rolled_back;
      const rNote = rConfirm ? h("div.notice", h("b", "Turn off Router? "), "FoilGateway goes back to sitting between your router and your switch. Plug your old router back in between the modem and FoilGateway's WAN port first, or nothing on your network reaches the internet. Your Router settings are kept for when you turn it on again.",
          h("div.row", { style: "margin-top:8px" }, h("button.small.danger", { perm: "admin", onclick: () => change("/api/modules", { module: "router", on: false }, refreshFn) }, "Turn Off Router"), h("button.small.quiet", { onclick: () => { rConfirm = false; draw(); } }, "Keep On")))
        : rb ? h("div.notice.bad", h("b", "Router setup was undone at " + atTime(rb.at) + ". "), "This browser couldn't reach the gateway at " + rb.addr + " before the timer ended, so FoilGateway went back to bridge mode. Nothing else changed." + (rb.reason ? " Reason seen: " + rb.reason + "." : ""),
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => { RWIZ = { step: 0 }; draw(); } }, "Try Again"))) : null;
      wrap.replaceChildren(panel("Modules", null, h("p.hint", { style: "margin:0 0 8px" }, "Turn on what you want FoilGateway to do beyond the firewall. Each module can be off if you use your own."),
        qs(rBtn, "Router", "Makes FoilGateway your router: WAN, DHCP, NAT, port forwards, VLANs, VPN and QoS. Off: FoilGateway sits between your router and your switch, exactly as it does today, and the Router pages are hidden."), rNote,
        qs(btn, "DNS", "Answers name lookups for your network, blocks ads, trackers and bad domains with lists you pick, and keeps a searchable query log. Off: devices use the DNS server your router hands out, and the DNS pages are hidden."), note));
    };

    function routerWizard() {
      const STEPS = ["Check", "WAN", "DHCP", "Review", "Switch Over"];
      const steps = h("div.steps", STEPS.map((t, i) => h("span" + (i === RWIZ.step ? ".on" : i < RWIZ.step ? ".done" : ""), t)));
      const nav = (back, next) => h("div.nav-btns", back, next);
      const cancel = h("button.quiet", { onclick: () => { RWIZ = null; draw(); } }, "Cancel");
      const backBtn = h("button.quiet", { onclick: () => { keepWiz(); RWIZ.step--; draw(); } }, "Back");
      const nextBtn = (ok) => h("button", { disabled: ok === false, onclick: () => { keepWiz(); RWIZ.step++; draw(); } }, "Next");
      const val = (id) => RWIZ.vals[id] != null ? RWIZ.vals[id] : "";
      const field = (id, label, attrs) => h("div", h("label", { for: id }, label), h("input", Object.assign({ id, value: val(id) }, attrs || {})));
      let body, buttons;
      if (!RWIZ.check) {
        api("/api/router/check").then((c) => { RWIZ.check = c; const P = c.plan || {}; RWIZ.vals = Object.assign({ mode: "dhcp", v6: "pd", "z-lan_ip": P.lan_ip, "z-prefix_len": P.prefix_len, "z-start": P.start, "z-end": P.end, "z-lease_secs": P.lease_secs, "z-dns_ip": P.dns_ip || P.lan_ip }, RWIZ.vals || {}); draw(); })
          .catch((e) => { RWIZ.check = { error: e.message }; draw(); });
        return panel("Turn On Router", null, steps, h("p.empty", spinner(), "Checking your ports and network"), nav(cancel, nextBtn(false)));
      }
      const c = RWIZ.check;
      if (c.error) return panel("Turn On Router", null, steps, h("div.notice.bad", h("b", "The check didn't finish. "), c.error), nav(cancel, h("button", { onclick: () => { RWIZ.check = null; draw(); } }, "Check Again")));
      const DNSTXT = DNS_MOD ? "FoilGateway DNS (" + (RWIZ.vals["z-lan_ip"] || "") + ")" : null;
      if (RWIZ.step === 0) {
        const row = (k, v) => h("tr", h("td", { "data-l": "Check" }, h("div", k)), h("td", { "data-l": "Result" }, h("div", v)));
        body = [h("p.hint", "Before anything changes, FoilGateway checks the ports and your network. Nothing is changed until the last step."),
          h("table.rtab", h("thead", h("tr", h("th", "Check"), h("th", "Result"))), h("tbody",
            row("WAN port", c.wan_port ? (c.wan_link ? h("span.ok", c.wan_port + " picked, modem cable in.") : [h("span.ok", c.wan_port + " picked. No cable yet."), " Plug your modem into " + c.wan_port + " before the last step."]) : [h("span.bad", "No WAN port set. "), xlink("/settings", "Pick one on Settings, Network & Access, Ports")]),
            row("LAN ports", (c.lan_ports || []).length ? [h("span.ok", c.lan_ports.join(", ")), " (your switch is on these now)"] : h("span.bad", "No LAN port set.")),
            row("Your current router", c.current_router && c.current_router.found ? [h("span.warn", "Found at " + c.current_router.addr + "."), " It will stop being needed. Leave it plugged in until the switch-over is kept."] : h("span.ok", "None found.")),
            row("Address clash", c.clash && c.clash.found ? [h("span.bad", "The new LAN subnet is already used"), " (" + c.clash.where + "). Pick another on the DHCP step."] : [h("span.ok", "None."), " The new LAN subnet " + (RWIZ.vals["z-lan_ip"] || "") + "/" + (RWIZ.vals["z-prefix_len"] || "") + " isn't used anywhere you can reach."]),
            row("Management safety", c.safety_count ? [h("span.ok", c.safety_count + (c.safety_count === 1 ? " computer" : " computers")), " can always get back in. ", xlink("/settings", "Management safety")] : [h("span.warn", "No computer is set to always get back in. "), xlink("/settings", "Management safety")]))) ];
        buttons = nav(cancel, nextBtn(!!c.wan_port && (c.lan_ports || []).length > 0));
      } else if (RWIZ.step === 1) {
        const m = RWIZ.vals.mode;
        body = [h("label", "WAN connection type"), segPick([["dhcp", "DHCP"], ["fixed", "Static IP"], ["pppoe", "PPPoE"]], m, (v) => { keepWiz(); RWIZ.vals.mode = v; draw(); }),
          m === "fixed" ? h("div.grid2", { style: "margin-top:8px" }, field("z-ip", "Address"), field("z-mask", "Subnet mask"), field("z-gw", "Gateway"))
          : m === "pppoe" ? [
              c.pppd_installed === false ? h("div.notice.warn", { style: "margin-top:8px" }, h("b", "PPPoE isn't ready on this gateway. "), "Install the ppp package (pppd) on this device to use PPPoE.") : null,
              h("div.grid2", { style: "margin-top:8px" }, field("z-user", "Username", { autocomplete: "off" }), field("z-pass", "Password", { type: "password", autocomplete: "new-password" }))] : null,
          h("p.hint", "Most cable and fiber modems use DHCP. PPPoE is for DSL and some fiber. Your provider tells you which."),
          h("label", "IPv6"), segPick([["pd", "DHCPv6-PD"], ["static", "Static"], ["off", "Off"]], RWIZ.vals.v6, (v) => { keepWiz(); RWIZ.vals.v6 = v; draw(); }),
          RWIZ.vals.v6 === "static" ? h("div.grid2", { style: "margin-top:8px" }, field("z-v6a", "IPv6 address"), field("z-v6g", "IPv6 gateway")) : null];
        buttons = nav(backBtn, nextBtn());
      } else if (RWIZ.step === 2) {
        const wWhy = DNS_MOD ? dnsIpProblem(val("z-dns_ip"), val("z-lan_ip"), Number(val("z-prefix_len")), val("z-start"), val("z-end"), c.reserved) : null;
        dnsLive = DNS_MOD ? { pre: "z-", fn: () => { keepWiz(); draw(); } } : null;
        const prefixes = [[22, "/22 (255.255.252.0)"], [23, "/23 (255.255.254.0)"], [24, "/24 (255.255.255.0)"], [25, "/25 (255.255.255.128)"], [26, "/26 (255.255.255.192)"]];
        const LEASE = [[3600, "1 hour"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"], [604800, "1 week"]];
        body = [h("p.hint", { style: "margin-top:0" }, "The addresses FoilGateway hands out on the LAN. These are filled in from the check; change them only if you need to."),
          h("div.grid2", field("z-lan_ip", "LAN IP"),
            h("div", h("label", { for: "z-prefix_len" }, "Subnet"), h("select", { id: "z-prefix_len" }, prefixes.map(([n, t]) => h("option", { value: n, selected: Number(val("z-prefix_len")) === n }, t)))),
            field("z-start", "DHCP range start"), field("z-end", "DHCP range end"),
            h("div", h("label", { for: "z-lease_secs" }, "Lease time"), h("select", { id: "z-lease_secs" }, LEASE.map(([n, t]) => h("option", { value: n, selected: Number(val("z-lease_secs")) === n }, t))))),
          dnsIpField("z-dns_ip", val("z-dns_ip"), val("z-lan_ip"), Number(val("z-prefix_len")), wWhy, DNS_MOD),
          DNS_MOD ? null : h("p.hint", { style: "margin:6px 0 0" }, "DNS servers now: your provider's (from the WAN port). You can change this on Router, DHCP later.")];
        buttons = nav(backBtn, h("button", { id: "z-next", disabled: !!wWhy, onclick: () => { keepWiz(); const V = RWIZ.vals;
          RWIZ.dnsErr = DNS_MOD ? dnsIpProblem(V["z-dns_ip"], V["z-lan_ip"], Number(V["z-prefix_len"]), V["z-start"], V["z-end"], c.reserved) : null;
          if (!RWIZ.dnsErr) RWIZ.step++; draw(); } }, "Next"));
      } else {
        const V = RWIZ.vals, MODES = { dhcp: "DHCP", fixed: "Static IP", pppoe: "PPPoE" }, V6 = { pd: "IPv6 DHCPv6-PD", static: "IPv6 Static", off: "IPv6 off" };
        const leaseTxt = { 3600: "1 hour", 14400: "4 hours", 43200: "12 hours", 86400: "1 day", 604800: "1 week" }[V["z-lease_secs"]] || "";
        body = [h("dl.review",
            h("dt", "WAN"), h("dd", c.wan_port + ", " + MODES[V.mode] + ", " + V6[V.v6]),
            h("dt", "LAN ports"), h("dd", (c.lan_ports || []).join(", ")),
            h("dt", "LAN IP"), h("dd", V["z-lan_ip"] + "/" + V["z-prefix_len"]),
            h("dt", "DHCP range"), h("dd", V["z-start"] + " to " + V["z-end"] + (leaseTxt ? ", lease " + leaseTxt : "")),
            h("dt", "DNS address"), h("dd", DNS_MOD ? (V["z-dns_ip"] || V["z-lan_ip"]) + ((V["z-dns_ip"] || V["z-lan_ip"]) === V["z-lan_ip"] ? " (the router itself)" : "") + ". DHCP gives every device this address."
              : ["Not in use while the DNS module is off. DHCP gives devices your provider's DNS servers. ", h("span.mute", "Change on Router, DHCP after the switch-over.")]),
            h("dt", "Gateway address after"), h("dd", "https://" + V["z-lan_ip"] + (location.port ? ":" + location.port : ""))),
          h("div.notice", h("b", "Devices drop off for up to a minute "), "while they get new DHCP leases. If this browser can't reach the gateway at the new address within 3 minutes, everything goes back to how it is now by itself.")];
        const go = () => {
          const plan = { wan: { mode: V.mode, ip: V["z-ip"], mask: V["z-mask"], gateway: V["z-gw"], user: V["z-user"], ipv6: V.v6, v6_addr: V["z-v6a"], v6_gateway: V["z-v6g"] },
            lan: { lan_ip: V["z-lan_ip"], prefix_len: Number(V["z-prefix_len"]), start: V["z-start"], end: V["z-end"], lease_secs: Number(V["z-lease_secs"]), dns_ip: V["z-dns_ip"] === V["z-lan_ip"] ? "" : (V["z-dns_ip"] || "") } };
          const pw = RWIZ.pass; if (V.mode === "pppoe" && pw) plan.wan.password = pw;
          change("/api/modules", { module: "router", on: true, plan }, refreshFn);
        };
        buttons = nav(backBtn, h("button.danger", { perm: "admin", onclick: go }, "Switch Over Now"));
      }
      return panel("Turn On Router", null, steps, body, buttons);
    }
    function keepWiz() {
      document.querySelectorAll("main input[id^='z-'], main select[id^='z-']").forEach((e) => { if (e.id === "z-pass") { if (e.value) RWIZ.pass = e.value; } else RWIZ.vals[e.id] = e.value; });
    }
    draw();
    return wrap;
  }

  const pages = { dashboard, devices, firewall, router, dns, ports, log, settings, login, setup };
  function pageForPath(p) {
    if (p === "/") return "dashboard";
    if (p.startsWith("/devices")) return "devices";
    if (p.startsWith("/firewall")) return "firewall";
    if (p.startsWith("/router")) return "router";
    if (p.startsWith("/dns")) return "dns";
    if (p.startsWith("/ports")) return "ports";
    if (p.startsWith("/log")) return "log";
    if (p === "/updates" || p.startsWith("/settings")) return "settings";
    if (p === "/login") return "login";
    if (p === "/setup") return "setup";
    return null;
  }
  function ensureLandLoaded(cb) {
    if (typeof LAND !== "undefined") { cb(); return; }
    let sc = document.querySelector('script[data-land="1"]');
    if (!sc) {
      sc = document.createElement("script");
      sc.src = "/s/land.js";
      sc.dataset.land = "1";
      sc.onload = () => cb();
      document.head.append(sc);
    } else {
      sc.addEventListener("load", cb, { once: true });
    }
  }
  function runCurrentPage() {
    clearInterval(timer);
    timer = null;
    closeCal();
    closeDrawer();
    navPath = getNavPath();
    document.body.dataset.page = PAGE;
    if (PAGE === "login" || PAGE === "setup") { pages[PAGE](); return; }
    if (PATH === "/" && !pageOk("dashboard")) {
      navigate(firstPage(), false);
      return;
    }
    const sub = SUBS[PAGE] && SUBS[PAGE].some(([u]) => u === navPath);
    if (pageOk(PAGE) && (!sub || subOk(navPath))) {
      if (PAGE === "dashboard") ensureLandLoaded(() => pages.dashboard());
      else pages[PAGE]();
      return;
    }
    shell("Not Available");
    if (LAST_STATUS) statusBox(LAST_STATUS);
    render(header("Not Available", LAST_STATUS || { now: Date.now() / 1000 }), h("div.body.one", panel("Not Available", null, h("p", "This user can't open this page. An admin can change what this user may do in Settings, Users."))));
  }
  function navigate(url, push) {
    try {
      const u = new URL(url, location.origin);
      if (u.origin !== location.origin) { location.href = url; return; }
      const nextP = u.pathname.replace(/\/+$/, "") || "/";
      const nextPage = pageForPath(nextP);
      if (!nextPage || nextPage === "login" || nextPage === "setup") { location.href = u.pathname + u.search + u.hash; return; }
      if (push !== false) history.pushState({}, "", u.pathname + u.search + u.hash);
      PATH = nextP;
      PAGE = nextPage;
      runCurrentPage();
    } catch (e) {
      location.href = url;
    }
  }
  window.__fgNavigate = navigate;
  window.addEventListener("popstate", () => {
    const nextP = location.pathname.replace(/\/+$/, "") || "/";
    const nextPage = pageForPath(nextP);
    if (!nextPage || nextPage === "login" || nextPage === "setup") { location.reload(); return; }
    PATH = nextP;
    PAGE = nextPage;
    runCurrentPage();
  });
  document.addEventListener("click", (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a || a.target === "_blank" || a.hasAttribute("download")) return;
    const href = a.getAttribute("href") || "";
    if (!href.startsWith("/") || href.startsWith("//") || href.startsWith("/s/") || href.startsWith("/api/") || href === "/login" || href === "/setup") return;
    const p = href.split("?")[0].split("#")[0].replace(/\/+$/, "") || "/";
    if (!pageForPath(p)) return;
    e.preventDefault();
    navigate(href, true);
  });

  if (PAGE === "login" || PAGE === "setup") pages[PAGE]();
  else {
    api("/api/bootstrap").catch(() => null).then((boot) => {
      if (boot && boot.status) return boot.status;
      return api("/api/status");
    }).then((st) => {
      LAST_STATUS = st;
      ME = { admin: !!st.admin, perms: st.perms || [] };
      DNS_MOD = dnsOn(st);
      ROUTER_MOD = routerOn(st);
      runCurrentPage();
    }).catch(() => runCurrentPage());
  }
})();
