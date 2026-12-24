  const dnsOn = (st) => !!(st && st.modules && st.modules.dns && st.modules.dns.on);
  const DNS_SUBS = [["/dns", "Overview"], ["/dns/log", "Query Log"], ["/dns/lists", "Blocklists"], ["/dns/upstreams", "Upstreams"], ["/dns/records", "Local Records"], ["/dns/settings", "DNS Settings"]];
  const num = (n) => n == null ? "—" : Number(n).toLocaleString();
  const dnsBar = (n, mx, blk) => h("td", { style: "width:90px" }, h("div.bar" + (blk ? ".blk" : ""), h("span", { style: "width:" + (mx ? Math.round(100 * n / mx) : 0) + "%" })));
  const topTable = (rows, cols, cells, blk, emptyText) => {
    if (!rows || !rows.length) return h("p.empty", emptyText);
    const mx = Math.max(...rows.map((r) => r.n));
    return h("table", h("thead", h("tr", cols.map((c) => h("th", c)), h("th.num", "Queries"), h("th"))),
      h("tbody", rows.map((r) => h("tr", cells(r).map((c) => h("td", c)), h("td.num", num(r.n)), dnsBar(r.n, mx, blk)))));
  };
  const dnsCard = (t, big, cls, sub) => h("div.card", h("h2", t), h("div.big" + (cls ? "." + cls : ""), big), h("div.sub", sub));
  const swBtn = (on, onclick, perm) => h("button.switch" + (on ? ".sw-on" : ".quiet"), { perm: perm || "admin", "aria-pressed": on ? "true" : "false", onclick }, on ? "On" : "Off");
  const qs = (left, title, text, extra) => h("div.qs", h("div", left), h("div", h("b", title), h("p", text), extra || null));
  const stackPick = (opts, cur, pick) => h("div.stack", opts.map(([v, l]) => v === cur ? h("button.isOn", { disabled: true, "aria-pressed": "true" }, l) : h("button.quiet", { perm: "admin", onclick: () => pick(v) }, l)));
  const segPick = (opts, cur, pick) => h("div.seg.choice", opts.map(([v, l]) => h("button" + (v === cur ? ".on" : ""), { onclick: () => pick(v) }, l)));
  const DNS_POST = { pause: "pause", resume: "pause", flush: "flush", list_add: "lists", list_update: "lists", list_update_all: "lists", list_toggle: "lists", list_remove: "lists", starter_set: "lists", record_add: "records", record_remove: "records", forward_add: "records", forward_remove: "records" };
  const dnsAct = (body, after) => {
    const b = Object.assign({}, body);
    if (b.action === "list_update" || b.action === "list_update_all") b.action = "update";
    change("/api/dns/" + (DNS_POST[body.action] || "settings"), b, after);
  };
  const SVC = { running: ["Running", "ok"], paused: ["Paused", "warn"], starting: ["Starting", ""], error: ["Error", "bad"], conflict: ["Conflict", "bad"], off: ["Off", "mute"] };
  const viaText = (via) => via === "caught" ? "CAUGHT ON PORT 53" : via === "both" ? "HANDED OUT AND CAUGHT" : "HANDED OUT BY DHCP";

  function dns() {
    const sub = (DNS_SUBS.find(([u]) => u === PATH) || DNS_SUBS[0]);
    shell("DNS · " + sub[1]);
    const view = { "/dns": overview, "/dns/log": queryLog, "/dns/lists": lists, "/dns/upstreams": upstreams, "/dns/records": records, "/dns/settings": dnsSettings }[sub[0]];
    view();

    function page(d, tools, notice, body) {
      statusBox(d.status);
      if (!dnsOn(d.status)) { location.replace("/settings/modules"); return; }
      render(header("DNS · " + sub[1], d.status, tools), pendingNote(d.status), pathNote(d.status), adminNudge(d.status), notice, body);
    }

    function overview() {
      let range = "24h";
      const RANGES = [["1h", "1 Hour"], ["24h", "24 Hours"], ["7d", "7 Days"], ["30d", "30 Days"]];
      const RLABEL = { "1h": "LAST HOUR", "24h": "LAST 24 HOURS", "7d": "LAST 7 DAYS", "30d": "LAST 30 DAYS" };
      every(5000, async () => {
        const d = await api("/api/dns?range=" + range);
        const s = d.service || {}, t = d.totals, L = d.lists || {};
        const running = s.state === "running" || s.state === "paused";
        const rangeSeg = segPick(RANGES, range, (v) => { range = v; refresh(); });
        let notice = null;
        if (s.state === "paused") notice = h("div.notice", h("b", s.paused_minutes == null ? "Blocking is paused until you resume it. " : "Blocking is paused for " + s.paused_minutes + " more minute" + (s.paused_minutes === 1 ? "" : "s") + ". "), "Every name is being answered, including ads and trackers. ",
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "resume" }) }, "Resume Now")));
        else if (s.state === "conflict") notice = h("div.notice.bad", h("b", "DNS can't start. "), "Another DNS server is already answering on the gateway (" + s.why + "), and FoilGateway won't run a second one. Stop that program, or turn this module off and keep using it. Devices are using your router's DNS until then. ",
          h("div.row", { style: "margin-top:8px" }, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "retry" }) }, "Try Again"), h("button.small.quiet", { perm: "admin", onclick: () => change("/api/modules", { module: "dns", on: false }, () => location.replace("/settings/modules")) }, "Turn Off DNS Module")));
        else if (s.state === "error") notice = h("div.notice.bad", h("b", s.title || "DNS has a problem. "), s.why + " ",
          s.fix_href ? h("div.row", { style: "margin-top:8px" }, h("a.btn.small", { href: s.fix_href }, s.fix_label)) : null);
        const svc = SVC[s.state] || [s.state || "Unknown", ""];
        const svcSub = s.state === "paused" ? (s.resumes_at == null ? "UNTIL YOU RESUME" : "RESUMES " + when(s.resumes_at).toUpperCase()) : s.state === "conflict" ? "ANOTHER DNS SERVER" : s.state === "error" ? (s.short || "").toUpperCase() : viaText(s.via);
        const noRun = s.state === "conflict" || (s.state === "error" && !t);
        const stopped = "NOT RUNNING";
        const cards = h("div.cards",
          dnsCard("DNS Service", svc[0], svc[1], svcSub),
          dnsCard("Queries", noRun ? "—" : num(t.queries), "", noRun ? stopped : RLABEL[range]),
          dnsCard("Blocked", noRun ? "—" : num(t.blocked), "", noRun ? stopped : RLABEL[range]),
          dnsCard("Blocked Share", noRun ? "—" : t.queries ? (100 * t.blocked / t.queries).toFixed(1) + "%" : "n/a", "", noRun ? stopped : t.queries ? "OF ALL QUERIES" : "NO QUERIES YET"),
          dnsCard("Answered From Cache", noRun ? "—" : !d.cache_on ? "n/a" : t.queries ? Math.round(t.cached_pct) + "%" : "n/a", "", noRun ? stopped : !d.cache_on ? "CACHE OFF" : t.queries ? "AVG REPLY " + t.avg_ms + " MS" : "NO QUERIES YET"),
          L.fetched ? dnsCard("Domains On Lists", num(L.domains), "", L.on + " LIST" + (L.on === 1 ? "" : "S") + " ON") : dnsCard("Domains On Lists", "Not fetched", "warn", "FIRST UPDATE RUNNING"));
        let body;
        if (noRun) {
          const msg = "No queries while DNS isn't running.";
          body = h("div.body.two", { style: "margin-top:14px" }, h("div.col", panel("Queries Over Time", rangeSeg, h("p.empty", msg))), h("div.col", panel("Top Blocked Domains", null, h("p.empty", msg))));
        } else {
          const ch = d.chart || [];
          const mx = Math.max(1, ...ch.map((b) => b.allowed + b.blocked));
          const chart = t.queries ? [h("div.chart", ch.map((b) => h("div", h("span.a", { style: "height:" + Math.round(114 * b.allowed / mx) + "px" }), h("span.b", { style: "height:" + Math.round(114 * b.blocked / mx) + "px" })))),
            h("div.legend", h("span", h("i", { style: "background:#1d6f98" }), "Allowed"), h("span", h("i", { style: "background:#b8463e" }), "Blocked"), h("span", d.bar_label))]
            : h("p.empty", "No queries yet. Lookups show here as soon as a device asks for a name.");
          body = h("div.body.two", { style: "margin-top:14px" },
            h("div.col", panel("Queries Over Time", rangeSeg, chart), panel("Top Domains", null, topTable(d.top_domains, ["Domain"], (r) => [r.name], false, "Nothing yet."))),
            h("div.col", panel("Top Blocked Domains", null, topTable(d.top_blocked, ["Domain"], (r) => [r.name], true, "Nothing blocked yet.")),
              panel("Top Clients", null, topTable(d.top_clients, ["Device", "Address"], (r) => [r.label, r.ip], false, "No devices have asked yet."))));
        }
        const tools = s.state === "running" ? h("button.quiet", { perm: "admin", onclick: pauseAsk }, "Pause Blocking") : null;
        page(d, tools, notice, [cards, body]);
      });
      function pauseAsk() {
        const go = (secs) => { hideBox(); dnsAct({ action: "pause", secs }); };
        showBox(h("h3", "Pause Blocking?"), h("p", "Every name is answered, including ads and trackers, until the time runs out or you resume."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button", { onclick: () => go(900) }, "15 Min"), h("button", { onclick: () => go(3600) }, "1 Hour"), h("button", { onclick: () => go(0) }, "Until I Resume")));
      }
    }

    function queryLog() {
      let q = "", device = "", result = "", live = true, t = null;
      every(2000, async () => {
        if (!live && $("#dnslog")) return;
        const d = await api("/api/dns/log?" + new URLSearchParams({ q, device, result, limit: 500 }));
        const search = h("input", { id: "dns-qlog-search", type: "search", placeholder: "Search domain or device", style: "flex:1 1 240px", value: q, oninput: (e) => { q = e.target.value; clearTimeout(t); t = setTimeout(refresh, 250); } });
        const devSel = h("select", { id: "dns-qlog-dev", "aria-label": "Device", onchange: (e) => { device = e.target.value; refresh(); } }, h("option", { value: "", selected: device === "" }, "All devices"), (d.devices || []).map((x) => h("option", { value: x.id, selected: x.id === device }, x.label)));
        const filt = h("div.row", { style: "margin-bottom:8px" }, search, devSel,
          segPick([["", "All"], ["allowed", "Allowed"], ["blocked", "Blocked"], ["cached", "Cached"]], result, (v) => { result = v; refresh(); }),
          h("div.seg.choice.onoff", h("button" + (live ? ".on" : ""), { onclick: () => { live = true; refresh(); } }, "Live"), h("button" + (live ? "" : ".on"), { onclick: () => { live = false; refresh(); } }, "Paused")));
        const rows = (d.rows || []).map((r) => h("tr", h("td.nowrap", when(r.t)), h("td", r.device), h("td", r.domain.split(".").flatMap((p, i, a) => i < a.length - 1 ? [p + ".", h("wbr")] : [p])), h("td", r.type), h("td", h("span.pill." + r.result, r.result)), h("td.mute", r.why), h("td.num", r.ms + " ms"),
          h("td.acts", r.result === "blocked"
            ? h("button.small.quiet", { perm: "admin", onclick: () => change("/api/list", { list: "white", add: r.domain }) }, "Allow")
            : h("button.small.quiet", { perm: "admin", onclick: () => change("/api/list", { list: "black", add: r.domain }) }, "Block"))));
        const tbl = rows.length ? h("div.scroll", { id: "dnslog", style: "max-height:none" }, h("table", h("thead", h("tr", ["Time", "Device", "Domain", "Type", "Result", "Why"].map((x) => h("th", x)), h("th.num", "Reply"), h("th"))), h("tbody", rows)),
          h("p.foot", "Kept " + d.keep_days + " day" + (d.keep_days === 1 ? "" : "s") + " (change in DNS Settings). Allow adds the exact domain to the Firewall Whitelist, Block adds it to the Blacklist."))
          : h("p.empty", (q || device || result) ? "No queries match. Clear the search or pick All to see everything." : "No queries yet.");
        page(d, null, null, h("div.body.one", panel("Query Log", h("span.mute", "Showing newest " + num(Math.min(100, d.total)) + " · " + num(d.total_today) + " today"), filt, tbl)));
      });
    }

    function lists() {
      let urlVal = "", nmVal = "";
      const add = () => [h("label", "Add a list"), h("div.row",
        h("input", { id: "dns-list-url", placeholder: "https://… list address (hosts file, domain list or Adblock format)", style: "flex:1 1 320px", value: urlVal, oninput: (e) => { urlVal = e.target.value; } }),
        h("input", { id: "dns-list-name", placeholder: "Name (optional)", style: "flex:0 1 200px", value: nmVal, oninput: (e) => { nmVal = e.target.value; } }),
        h("button", { perm: "admin", onclick: () => dnsAct({ action: "list_add", url: urlVal, name: nmVal }, () => { urlVal = ""; nmVal = ""; refresh(); }) }, "Add List"))];
      every(4000, async () => {
        const d = await api("/api/dns/lists");
        const L = d.lists || [];
        const busy = L.filter((x) => x.updating).length;
        const wb = (u) => { const out = []; u.split("/").forEach((p, i, a) => { out.push(p + (i < a.length - 1 ? "/" : "")); if (i < a.length - 1) out.push(h("wbr")); }); return out; };
        const rows = L.map((x) => {
          let upd = when(x.fetched_at), note = null;
          if (x.updating) upd = [h("span.spin"), "Updating, " + x.progress + "%"];
          else if (x.error) { upd = h("span.bad", "Failed " + when(x.failed_at)); note = h("div.bad", { style: "margin-top:3px" }, x.error + (x.last_good_at ? " Still using the copy from " + when(x.last_good_at) + "." : "")); }
          else if (!x.fetched_at) { upd = h("span.warn", "Never"); note = h("div.warn", { style: "margin-top:3px" }, "Not downloaded yet. Press Update to fetch it."); }
          return h("tr" + (x.on ? "" : ".off"), h("td.listcell", h("b", x.name), h("div.mute", wb(x.url)), note),
            h("td.num", x.domains == null ? "Not fetched" : num(x.domains)), h("td", upd),
            h("td.acts", h("button.quiet" + (x.updating ? ".busy" : ""), { perm: "admin", disabled: x.updating, onclick: () => dnsAct({ action: "list_update", id: x.id }) }, "Update"),
              x.on ? h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "list_toggle", id: x.id, on: false }) }, "Turn off") : h("button", { perm: "admin", onclick: () => dnsAct({ action: "list_toggle", id: x.id, on: true }) }, "Turn on"),
              h("button.danger", { perm: "admin", onclick: () => ask("Remove Blocklist?", "Remove " + (x.name || x.url) + " from DNS blocklists?", "Remove", () => dnsAct({ action: "list_remove", id: x.id }), true) }, "Remove")));
        });
        const main = L.length ? [h("table", h("thead", h("tr", h("th", "List"), h("th.num", "Domains"), h("th", "Updated"), h("th"))), h("tbody", rows)), add()]
          : [h("p.empty", "No lists yet, so nothing is blocked by list. Add one below, or use a starter set."), h("div.row", h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "starter_set" }) }, "Add Starter Set (StevenBlack, OISD Small)")), add()];
        const allBtn = L.length ? h("button.quiet" + (busy ? ".busy" : ""), { perm: "admin", disabled: !!busy, onclick: () => dnsAct({ action: "list_update_all" }) }, busy ? "Updating " + d.updating_index + " of " + busy : "Update All Now") : null;
        const side = panel("About Blocklists", null, h("p.hint", "Lists update by themselves every day at " + d.update_time + ". A list that fails keeps using its last good copy."),
          d.unique_domains != null ? h("p.hint", "Domains on more than one list count once: " + num(d.unique_domains) + " in use now.") : null,
          h("p.hint", "Each device can use its own lists, on its card in Devices."), h("p.hint", "Threat lists and telemetry stay in Firewall, Hardening, so they aren't offered here."));
        page(d, null, null, h("div.body.dash.dnswide", h("div.col.dnslists", panel("Blocklists", allBtn, main)), h("div.col", side)));
      });
    }

    function upstreams() {
      let provVal = "", cipVal = "", ctlsVal = "", proto = "dot";
      every(5000, async () => {
        const d = await api("/api/dns/settings");
        const PROTO = { plain: "Plain", dot: "DNS over TLS", doh: "DNS over HTTPS" };
        const prov = h("select", { id: "dns-up-prov", onchange: (e) => { provVal = e.target.value; refresh(); } },
          h("option", { value: "", selected: provVal === "" }, "Pick a provider…"),
          (d.providers || []).map((p) => h("option", { value: p.id, selected: p.id === provVal }, p.name)),
          h("option", { value: "custom", selected: provVal === "custom" }, "Other server, by IP address"));
        const cip = h("input", { id: "dns-up-ip", placeholder: "IP address, like 192.168.1.53", style: "flex:1 1 170px", value: cipVal, oninput: (e) => { cipVal = e.target.value; } });
        const ctls = h("input", { id: "dns-up-tls", placeholder: "Name on its certificate, like dns.example.com", style: "flex:1 1 220px", value: ctlsVal, oninput: (e) => { ctlsVal = e.target.value; } });
        const st = (u) => !u.on ? h("span.mute", "Off") : u.state === "ok" ? h("span.ok", "Answering · " + u.ms + " ms") : u.state === "down" ? h("span.bad", "Down since " + when(u.since)) : h("span.mute", "Not checked yet");
        const wb = (a) => { const out = []; a.split("/").forEach((p, i, arr) => { out.push(p + (i < arr.length - 1 ? "/" : "")); if (i < arr.length - 1) out.push(h("wbr")); }); return out; };
        const U = d.upstreams || [];
        const tbl = U.length ? h("table", h("thead", h("tr", ["Upstream", "Address", "Protocol", "Status"].map((x) => h("th", x)), h("th"))), h("tbody", U.map((u) => h("tr" + (u.on ? "" : ".off"),
          h("td.nowrap", h("b", u.name)), h("td", { style: "overflow-wrap:normal" }, wb(u.address)), h("td.nowrap", PROTO[u.proto]), h("td", st(u)),
          h("td.acts", h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "upstream_toggle", id: u.id, on: !u.on }) }, u.on ? "Turn off" : "Turn on"), h("button.danger", { perm: "admin", onclick: () => ask("Remove Upstream?", "Remove " + (u.name || u.addr) + " from DNS upstreams?", "Remove", () => dnsAct({ action: "upstream_remove", id: u.id }), true) }, "Remove"))))))
          : h("p.empty", "No upstreams. Add one so FoilGateway can look up names.");
        const pseg = h("div.seg.choice", [["plain", "Plain"], ["dot", "DNS over TLS"], ["doh", "DNS over HTTPS"]].map(([v, l]) => h("button" + (v === proto ? ".on" : ""), { onclick: () => { proto = v; refresh(); } }, l)));
        const custom = provVal === "custom";
        const addRow = [h("label", "Add an upstream"), h("div.row", prov, pseg, h("button", { perm: "admin", onclick: () => dnsAct(custom ? { action: "upstream_add", provider: "custom", proto, ip: cipVal, tls_name: ctlsVal } : { action: "upstream_add", provider: provVal, proto }, () => { if (custom) { cipVal = ""; ctlsVal = ""; } refresh(); }) }, "Add")),
          custom ? h("div.row", { style: "margin-top:6px" }, cip, proto === "plain" ? null : ctls) : null,
          custom ? h("p.hint", proto === "plain" ? "Any DNS server you can reach, like your ISP's or one on your own network. Plain lookups aren't encrypted." : "The server's address and the name on its TLS certificate, so FoilGateway can check it's really that server.") : null];
        const sec = [qs(swBtn(d.dnssec, () => dnsAct({ action: "set", dnssec: !d.dnssec })), "DNSSEC", "Checks that answers really come from the domain owner. Names that fail the check aren't answered."),
          qs(swBtn(d.encrypted_only, () => dnsAct({ action: "set", encrypted_only: !d.encrypted_only })), "Encrypted Only", "Never send a lookup unencrypted. While On, Plain upstreams are skipped."),
          qs(stackPick([["spread", "Share the Load"], ["fastest", "Fastest"], ["order", "In Order"]], d.order, (v) => dnsAct({ action: "set", order: v })), "Which Upstream Answers", "Share the Load takes turns among the working upstreams so none gets overwhelmed. Fastest asks the quickest one. In Order always tries the first one first. With two or more, a second is asked too if the first is slow.")];
        page(d, null, null, h("div.body.two", h("div.col", panel("Upstreams", null, tbl, addRow)), h("div.col", panel("Lookup Security", null, sec))));
      });
    }

    function records() {
      let rtype = "A", editing = null, rnVal = "", raVal = "", fmVal = "", ftVal = "";
      every(0, async () => {
        const d = await api("/api/dns/records");
        const R = d.records || [], F = d.forwards || [];
        const rn = h("input", { id: "dns-rec-name", placeholder: "name.home", style: "flex:1 1 160px", value: rnVal, oninput: (e) => { rnVal = e.target.value; } });
        const ra = h("input", { id: "dns-rec-ans", placeholder: "Address or name", style: "flex:1 1 160px", value: raVal, oninput: (e) => { raVal = e.target.value; } });
        const fm = h("input", { id: "dns-fwd-match", placeholder: "domain or range", style: "flex:1 1 160px", value: fmVal, oninput: (e) => { fmVal = e.target.value; } });
        const ft = h("input", { id: "dns-fwd-to", placeholder: "server address", style: "flex:1 1 140px", value: ftVal, oninput: (e) => { ftVal = e.target.value; } });
        const radd = [h("label", "Add a record"), h("div.row", rn, h("div.seg.choice", ["A", "AAAA", "CNAME"].map((v) => h("button" + (v === rtype ? ".on" : ""), { onclick: () => { rtype = v; refresh(); } }, v))), ra,
          h("button", { perm: "admin", onclick: () => dnsAct(Object.assign({ action: "record_add", name: rnVal, type: rtype, answer: raVal }, editing ? { replace: editing } : {}), () => { rnVal = ""; raVal = ""; editing = null; refresh(); }) }, editing ? "Save" : "Add"))];
        const fadd = [h("label", "Add a forward"), h("div.row", fm, ft, h("button", { perm: "admin", onclick: () => dnsAct({ action: "forward_add", match: fmVal, to: ftVal }, () => { fmVal = ""; ftVal = ""; refresh(); }) }, "Add"))];
        const rt = R.length ? h("table", h("thead", h("tr", h("th", "Name"), h("th", "Type"), h("th", "Answer"), h("th"))), h("tbody", R.map((r) => h("tr", h("td", r.name), h("td", r.type), h("td", r.answer),
          h("td.acts", h("button.quiet", { perm: "admin", onclick: () => { rnVal = r.name; raVal = r.answer; rtype = r.type; editing = r.id; refresh(); } }, "Edit"), h("button.danger", { perm: "admin", onclick: () => ask("Remove Local Record?", "Remove " + r.name + " (" + r.type + " → " + r.answer + ")?", "Remove", () => dnsAct({ action: "record_remove", id: r.id }), true) }, "Remove"))))))
          : h("p.empty", "No local records. Add one to give a device on your network a name, like nas.home.");
        const fintro = h("p.hint", { style: "margin:0 0 6px" }, "Send lookups for one domain or address range to a server you choose, for example a work network or your router's own names.");
        const ftb = F.length ? [fintro, h("table", h("thead", h("tr", h("th", "Domain or Range"), h("th", "Send To"), h("th"))), h("tbody", F.map((f) => h("tr", h("td", f.match), h("td", f.to), h("td.acts", h("button.danger", { perm: "admin", onclick: () => ask("Remove Forward?", "Stop forwarding " + f.match + " to " + f.to + "?", "Remove", () => dnsAct({ action: "forward_remove", id: f.id }), true) }, "Remove"))))))]
          : h("p.empty", "No forwards. Every lookup goes to your upstreams.");
        page(d, null, null, h("div.body.two", h("div.col", panel("Local Records", null, rt, radd)), h("div.col", panel("Conditional Forwarding", null, ftb, fadd))));
      });
    }

    function dnsSettings() {
      let csizeDraft = null, rlimDraft = null, rokDraft = null;
      every(5000, async () => {
        const d = await api("/api/dns/settings");
        const csizeVal = csizeDraft != null ? csizeDraft : String(d.cache_size == null ? "" : d.cache_size);
        const rlimVal = rlimDraft != null ? rlimDraft : String(d.rate_limit == null ? "" : d.rate_limit);
        const rokVal = rokDraft != null ? rokDraft : (d.rebind_ok || []).join("\n");
        const csize = h("input", { id: "dns-set-csize", style: "width:110px", value: csizeVal, oninput: (e) => { csizeDraft = e.target.value; } });
        const rlim = h("input", { id: "dns-set-rlim", style: "width:110px", value: rlimVal, oninput: (e) => { rlimDraft = e.target.value; } });
        const rok = h("textarea", { id: "dns-set-rok", rows: 4, spellcheck: "false", autocomplete: "off", readonly: !can("admin"), maxlength: 20000, style: "width:100%;margin-top:6px", placeholder: "One per line, like nas.example.com", value: rokVal, oninput: (e) => { rokDraft = e.target.value; } });
        const via = d.router_on
          ? qs(stackPick([["handed", "Handed Out"], ["caught", "Caught"], ["both", "Both"]], d.via, (v) => dnsAct({ action: "set", via: v })), "How Devices Use FoilGateway DNS", "Handed Out tells devices about it when they get an address. Caught also answers lookups devices send to any other DNS server, so hard-coded DNS can't skip your blocks.")
          : qs(h("button.switch.sw-on", { disabled: true }, "Caught"), "How Devices Use FoilGateway DNS", "Every lookup a device sends on port 53 is answered by FoilGateway, even on devices with a fixed DNS setting. Your router's settings aren't changed. Handing out the DNS address with each device's address becomes a choice when the Router module is on.");
        const v3 = getLayout() === "v3";
        const left = [via,
          qs(swBtn(d.cache_on, () => dnsAct({ action: "set", cache_on: !d.cache_on })), "Cache", "Remembers answers so repeat lookups are instant.", (v3 && !d.cache_on) ? null : h("div.row", { style: "margin-top:6px" }, csize, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "set", cache_size: Number(csizeVal) }, () => { csizeDraft = null; refresh(); }) }, "Save"))),
          qs(swBtn(d.rate_on, () => dnsAct({ action: "set", rate_on: !d.rate_on })), "Rate Limit", "A device asking more than " + num(d.rate_limit) + " times a minute is slowed down and flagged in Alerts.", (v3 && !d.rate_on) ? null : h("div.row", { style: "margin-top:6px" }, rlim, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "set", rate_limit: Number(rlimVal) }, () => { rlimDraft = null; refresh(); }) }, "Save"))),
          qs(stackPick([[1, "1 Day"], [7, "7 Days"], [30, "30 Days"]], d.keep_days, (v) => dnsAct({ action: "set", keep_days: v })), "Keep Query Log", "Older queries are deleted. Stats use the same history."),
          qs(swBtn(d.block_dot, () => dnsAct({ action: "set", block_dot: !d.block_dot })), "Block Encrypted DNS (Port 853)", "Keeps name-based blocks from being skipped by DNS over TLS."),
          qs(swBtn(d.rebind_protect, () => dnsAct({ action: "set", rebind_protect: !d.rebind_protect })), "DNS Rebinding Protection", "Removes private and local addresses (like 192.168.x.x, 10.x.x.x or 127.0.0.1) from answers for public names, so a website can't use DNS to reach devices on your network. Leave it on unless a service you trust needs it.",
            (v3 && !d.rebind_protect) ? null : h("div", { style: "margin-top:6px" }, h("p.hint", "Allowed domains (up to " + num(d.rebind_max || 64) + "): a name here and every name under it may answer with a private address. Use only domains you own or trust, like nas.example.com. Domains you forward to your own DNS server are already allowed."),
              rok, h("div.row", { style: "margin-top:6px" }, h("button.small", { perm: "admin", onclick: () => dnsAct({ action: "set", rebind_ok: rokVal.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean) }, () => { rokDraft = null; refresh(); }) }, "Save Allowed Domains"))))];
        const s = d.service || {}, svc = SVC[s.state] || [s.state || "Unknown", ""];
        const kv = (pairs) => h("div.kv.dns", pairs.flatMap(([k, v]) => [h("span", k), v]));
        const right = [
          (v3 && !d.cache_on) ? null : panel("Cache Now", null, d.cache_on ? kv([["Names cached", h("span", num(d.cache_count) + " of " + num(d.cache_size))], ["Answered from cache", h("span", d.cache_hit_pct == null ? "n/a" : Math.round(d.cache_hit_pct) + "% today")]]) : h("p.empty", "Cache is off."),
            h("div.row", { style: "margin-top:10px" }, h("button.quiet", { perm: "admin", disabled: !d.cache_on, onclick: () => dnsAct({ action: "flush" }) }, "Flush Cache")), h("p.hint", "Flushing makes every next lookup go to the upstreams once.")),
          panel("Service", null, kv([["Status", h("span" + (svc[1] ? "." + svc[1] : ""), svc[0])], ["Listening on", h("span", s.listen || "—")], ["Up", h("span", s.up_secs != null ? dur(s.up_secs) : "—")]]),
            h("div.row", { style: "margin-top:10px" }, h("button.quiet", { perm: "admin", onclick: () => dnsAct({ action: "restart" }) }, "Restart DNS"))),
          panel("Encrypted DNS", null, h("p.hint", "Some apps and browsers look up names over encrypted DNS on port 443 (DNS over HTTPS), which FoilGateway can't read or answer. To close the gap, turn it off on the device:"),
            h("ul.hint", h("li", d.block_dot ? "Encrypted DNS on port 853 is already blocked." : "Turn on Block Encrypted DNS to stop it on port 853."),
              h("li", "Chrome: Settings, Privacy and security, Security, Use secure DNS, Off."), h("li", "Edge: Settings, Privacy, search, and services, Security, Use secure DNS, Off."),
              h("li", "Firefox: Settings, Privacy & Security, DNS over HTTPS, Off."), h("li", "Android: Settings, Network & internet, Private DNS, Off or Automatic."),
              h("li", "iPhone and Mac: remove any DNS profile you didn't add yourself (Settings, General, VPN & Device Management).")))];
        page(d, null, null, h("div.body.two", h("div.col", panel("DNS Settings", null, left)), h("div.col", right)));
      });
    }
  }
  function modulesNow(m) {
    const d = !!(m && m.dns && m.dns.on), r = !!(m && m.router && m.router.on);
    return r && d ? "Router and DNS are both on. The router hands out FoilGateway's own address as every device's DNS server."
      : r ? "Router is on, DNS is off. Devices get the DNS servers set on Router, DHCP."
      : d ? "DNS is on, Router is off. Your router still hands out addresses, and FoilGateway answers the lookups it sees."
      : "Neither module is on. FoilGateway is a firewall between your router and your switch.";
  }
  let RWIZ = null;
