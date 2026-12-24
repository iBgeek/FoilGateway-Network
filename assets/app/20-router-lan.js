    function dhcp() {
      let d = null, err = null, dnsSrc = null, draft = {};
      const keep = () => document.querySelectorAll("main input[id^='d-'], main select[id^='d-']").forEach((e) => { draft[e.id] = e.value; });
      loading(h("div.body.two", h("div.col", loadingPanel("DHCP Server")), h("div.col", loadingPanel("DHCP Leases"))));
      const val = (id) => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
      const field = (id, label, value) => h("div", h("label", { for: id }, label), h("input" + (err && err.field === id.slice(2) ? ".bad" : ""), { id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }));
      const LEASE = [[3600, "1 hour"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"], [604800, "1 week"]];
      every(10000, async () => {
        d = await api("/api/router/dhcp");
        if (!dnsSrc) dnsSrc = (d.dns || {}).source === "custom" ? "custom" : "isp";
        draw();
      });
      async function save() {
        const b = { lan_ip: val("d-lan_ip"), prefix_len: Number(val("d-prefix_len")), start: val("d-start"), end: val("d-end"), lease_secs: Number(val("d-lease_secs")) };
        if (DNS_MOD) { b.dns_ip = val("d-dns_ip") === d.lan_ip ? "" : val("d-dns_ip");
          if (dnsIpProblem(val("d-dns_ip"), b.lan_ip, b.prefix_len, b.start, b.end, (d.leases || []).filter((l) => l.reserved))) return; }
        if (!DNS_MOD) { b.dns_source = dnsSrc; if (dnsSrc === "custom") b.dns_servers = val("d-dns").split(/[\s,]+/).filter(Boolean); }
        err = null; keep();
        try { await change("/api/router/dhcp", b, () => { draft = {}; refresh(); }); }
        catch (e) { err = { msg: e.message, field: e.field || (e.data && e.data.field) }; hideBox(); draw(); }
      }
      function draw() {
        const D = d.dns || {};
        const cur = (id, v) => draft[id] != null ? draft[id] : v;
        const why = DNS_MOD ? dnsIpProblem(cur("d-dns_ip", d.dns_ip || d.lan_ip), cur("d-lan_ip", d.lan_ip), Number(cur("d-prefix_len", d.prefix_len)), cur("d-start", d.start), cur("d-end", d.end), (d.leases || []).filter((l) => l.reserved)) : null;
        dnsLive = DNS_MOD ? { pre: "d-", fn: () => { keep(); draw(); } } : null;
        const dnsIp = dnsIpField("d-dns_ip", cur("d-dns_ip", d.dns_ip || d.lan_ip || ""), d.lan_ip, d.prefix_len, why || (err && err.field === "dns_ip" ? err.msg : null), DNS_MOD);
        const dnsRow = DNS_MOD ? dnsIp
          : D.source === "module"
          ? [h("label", "DNS servers (DHCP option 6)"), h("p.hint", { style: "margin:0" }, "FoilGateway DNS" + ((D.servers || []).length ? " (" + D.servers.join(", ") + ")" : "") + ", set by the DNS module. ", xlink("/dns/settings", "DNS Settings"))]
          : [h("label", "DNS servers (DHCP option 6)"), segPick([["isp", "From ISP"], ["custom", "Custom"]], dnsSrc, (v) => { keep(); dnsSrc = v; draw(); }),
             dnsSrc === "custom" ? h("input" + (err && err.field === "dns" ? ".bad" : ""), { id: "d-dns", value: draft["d-dns"] != null ? draft["d-dns"] : D.source === "custom" ? (D.servers || []).join(", ") : "", placeholder: "For example 9.9.9.9, 149.112.112.112", style: "margin-top:6px" })
               : h("p.hint", { style: "margin:6px 0 0" }, (D.isp_servers || []).length ? "Your ISP's servers now: " + D.isp_servers.join(", ") + "." : "Your ISP hasn't given any DNS servers yet."), dnsIp];
        const prefixes = [[22, "/22 (255.255.252.0)"], [23, "/23 (255.255.254.0)"], [24, "/24 (255.255.255.0)"], [25, "/25 (255.255.255.128)"], [26, "/26 (255.255.255.192)"]];
        const left = panel("DHCP Server", null,
          h("label", "LAN ports"), h("p.hint", { style: "margin:0" }, ((d.lan_ports || []).join(", ") || "None") + ". ", xlink("/settings", "Change on Settings, Network & Access, Ports")),
          h("div.grid2",
            field("d-lan_ip", "LAN IP", d.lan_ip),
            h("div", h("label", { for: "d-prefix_len" }, "Subnet"), h("select" + (err && err.field === "prefix_len" ? ".bad" : ""), { id: "d-prefix_len" }, prefixes.map(([n, t]) => h("option", { value: n, selected: Number(draft["d-prefix_len"] || d.prefix_len) === n }, t)))),
            field("d-start", "DHCP range start", d.start), field("d-end", "DHCP range end", d.end),
            h("div", h("label", { for: "d-lease_secs" }, "Lease time"), h("select", { id: "d-lease_secs" }, LEASE.map(([n, t]) => h("option", { value: n, selected: Number(draft["d-lease_secs"] || d.lease_secs) === n }, t))))),
          dnsRow,
          h("div.row", { style: "margin-top:10px" }, h("button", { id: "d-save", perm: "admin", disabled: !!why, onclick: save }, "Save")));
        const L = d.leases || [];
        const rows = L.map((l) => h("tr",
          h("td", { "data-l": "Device" }, h("div", l.name || h("span.mute", "No name given"), h("br"), h("span.mute", l.private_mac ? "Private MAC address" : l.mac))),
          h("td", { "data-l": "Address" }, h("div", l.ip, l.reserved ? [" ", h("span.pill.off", "Reserved")] : null, l.ipv6 ? [h("br"), h("span.mute", v6(l.ipv6))] : null)),
          h("td", { "data-l": "Lease Ends" }, h("div", l.expires == null ? "Never" : h("span.nowrap", dur(Math.max(0, l.expires - Math.floor(Date.now() / 1000))))))));
        const right = panel("DHCP Leases", L.length ? h("span.mute", num(d.used) + " of " + num(d.size) + " used") : null,
          L.length ? h("table.rtab", h("thead", h("tr", h("th", "Device"), h("th", "Address"), h("th", "Lease Ends"))), h("tbody", rows)) : h("p.empty", "No DHCP leases yet. Devices show here as soon as they ask."),
          h("p.hint", "To add a DHCP reservation, open the device on Devices. ", xlink("/devices", "Open Devices")));
        page(d, err && err.field !== "dns_ip" ? h("div.notice.bad", h("b", "Not saved. "), err.msg) : null, h("div.body.two", h("div.col", left), h("div.col", right)))
      }
    }
    const keepIn = (draft, pre) => document.querySelectorAll("main input[id^='" + pre + "'], main select[id^='" + pre + "']").forEach((e) => { draft[e.id] = e.type === "checkbox" ? e.checked : e.value; });
    const inp = (draft, err, id, label, value, attrs) => h("div", label ? h("label", { for: id }, label) : null,
      h("input" + (err && err.field && id.endsWith("-" + err.field) ? ".bad" : ""), Object.assign({ id, value: draft[id] != null ? draft[id] : value == null ? "" : String(value) }, attrs || {})));
    const sel = (draft, id, label, opts, cur, cls) => h("div.fld" + (cls ? "." + cls : ""), label ? h("label", { for: id }, label) : null,
      h("select", { id }, opts.map(([v, t]) => h("option", { value: v, selected: String(draft[id] != null ? draft[id] : cur) === String(v) }, t))));
    const vOf = (id) => { const e = document.getElementById(id); return e ? (e.type === "checkbox" ? e.checked : e.value.trim()) : ""; };
    const failNote = (err) => err ? h("div.notice.bad", h("b", "Not saved. "), err.msg) : null;
    const tryChange = async (path, body, st, after) => {
      st.err = null;
      try { await change(path, body, () => { st.draft = {}; st.edit = null; if (after) after(); refresh(); }); }
      catch (e) { st.err = { msg: e.message, field: e.field || (e.data && e.data.field) }; hideBox(); st.draw(); }
    };
    const removeBtn = (st, key, label, run) => st.sure === key
      ? h("button.danger.small", { perm: "admin", onclick: run }, "Remove " + label + "?")
      : h("button.danger.small", { perm: "admin", onclick: () => { st.sure = key; st.draw(); } }, "Remove");
    const acts = (...b) => h("span.acts", b);

    function vlans() {
      const st = { d: null, draft: {}, err: null, edit: null, rules: null, sure: null, pick: null };
      loading(h("div.body.two", h("div.col", loadingPanel("VLANs"), loadingPanel("Inter-VLAN Rules")), h("div.col", loadingPanel("DNS Filtering By VLAN"))));
      every(10000, async () => {
        st.d = await api("/api/router/vlans");
        st.draw();
      });
      const RULE = { allowed: ["Allowed", "ok"], blocked: ["Blocked", "bad"] };
      const post = (b) => tryChange("/api/router/vlans", b, st);
      st.draw = () => {
        const d = st.d, V = d.vlans || [];
        const form = (v) => {
          const p = "v-";
          return h("div", { style: "margin-top:10px" },
            h("label", v.id ? "Edit VLAN " + v.name : "Add a VLAN"),
            h("div.grid2", inp(st.draft, st.err, p + "name", "Name", v.name, { placeholder: "For example IoT" }),
              v.untagged ? h("div", h("label", "Tag"), h("p.hint", { style: "margin:6px 0 0" }, "Untagged (VLAN 1). This is your main LAN."))
                : inp(st.draft, st.err, p + "tag", "Tag (2 to 4094)", v.tag, { inputmode: "numeric" }),
              inp(st.draft, st.err, p + "subnet", "Subnet", v.subnet, { placeholder: "For example 192.168.20.0/24" }), h("div"),
              inp(st.draft, st.err, p + "dhcp_start", "DHCP range start", v.dhcp_start), inp(st.draft, st.err, p + "dhcp_end", "DHCP range end", v.dhcp_end)),
            h("div.row", { style: "margin-top:10px" },
              h("button", { perm: "admin", onclick: () => { keepIn(st.draft, p); post({ action: v.id ? "edit" : "add", id: v.id, name: vOf(p + "name"), tag: v.untagged ? 1 : Number(vOf(p + "tag")), subnet: vOf(p + "subnet"), dhcp_start: vOf(p + "dhcp_start"), dhcp_end: vOf(p + "dhcp_end") }); } }, v.id ? "Save" : "Add VLAN"),
              h("button.quiet", { onclick: () => { st.edit = null; st.err = null; st.draft = {}; st.draw(); } }, "Cancel"),
              v.id && !v.untagged ? removeBtn(st, "v" + v.id, v.name, () => post({ action: "remove", id: v.id })) : null),
            v.id && !v.untagged && v.devices ? h("p.hint", "Removing it moves its " + v.devices + (v.devices === 1 ? " device" : " devices") + " back to " + ((V.find((x) => x.untagged) || {}).name || "the untagged VLAN") + ".") : null);
        };
        const tagPill = (v) => h("span.pill.off", v.untagged ? "VLAN 1 · untagged" : "VLAN " + v.tag);
        const editing = st.edit === "new" ? {} : V.find((v) => v.id === st.edit);
        let left;
        if (!V.length) {
          left = panel("VLANs", null, h("p.empty", "No VLANs. Everything is on one LAN. Add a VLAN to keep IoT devices or guests away from your computers."),
            editing ? form(editing) : h("div.row", h("button", { perm: "admin", onclick: () => { st.edit = "new"; st.draw(); } }, "Add VLAN")));
          return page(d, failNote(st.err), h("div.body.two", h("div.col", left),
            h("div.col", panel("About VLANs", null, h("p.hint", "Each VLAN is its own subnet with its own DHCP range. Your switch must support 802.1Q tagging to carry more than one VLAN on a cable.")))));
        }
        const t = h("table.rtab", h("thead", h("tr", ["VLAN", "Tag", "Subnet", "Devices", ""].map((c) => h("th", c)))),
          h("tbody", V.map((v) => h("tr", h("td", { "data-l": "VLAN" }, v.name), h("td", { "data-l": "Tag" }, tagPill(v)), h("td", { "data-l": "Subnet" }, v.subnet),
            h("td", { "data-l": "Devices" }, String(v.devices || 0)),
            h("td", { "data-l": "" }, acts(h("button.quiet.small", { perm: "admin", onclick: () => { st.edit = v.id; st.err = null; st.draft = {}; st.draw(); } }, "Edit")))))));
        left = panel("VLANs", null, t, editing ? form(editing) : h("div.row", { style: "margin-top:8px" }, h("button", { perm: "admin", onclick: () => { st.edit = "new"; st.draw(); } }, "Add VLAN")));
        const R = st.rules || d.rules || {};
        const nameOf = (id) => id === "wan" ? "WAN" : ((V.find((v) => v.id === id) || {}).name || String(id));
        const cell = (from, to) => {
          if (from === to) return "—";
          const r = (R[from] || {})[to] === "allowed" ? "allowed" : "blocked";
          if (!st.rules) return h("span." + RULE[r][1], RULE[r][0]);
          return h("div.seg.choice.rule", { role: "group", "aria-label": "From " + nameOf(from) + " to " + nameOf(to) },
            Object.entries(RULE).map(([k, [l]]) => h("button" + (k === r ? ".on." + k : ""), { "aria-pressed": String(k === r),
              onclick: () => { if (k !== r) { st.rules[from] = Object.assign({}, st.rules[from], { [to]: k }); st.draw(); } } }, l)));
        };
        const rules = h("table.rtab" + (st.rules ? ".cards" : ""), h("thead", h("tr", h("th", "From"), V.map((v) => h("th", "To " + v.name)), h("th", "To WAN"))),
          h("tbody", V.map((f) => h("tr", h("td", { "data-l": "From" }, f.name), V.map((v) => h("td", { "data-l": "To " + v.name }, cell(f.id, v.id))), h("td", { "data-l": "To WAN" }, cell(f.id, "wan"))))));
        const ruleBtns = st.rules
          ? h("div.row", { style: "margin-top:8px" }, h("button", { perm: "admin", onclick: () => tryChange("/api/router/vlans", { action: "rules", rules: st.rules }, st, () => { st.rules = null; }) }, "Save Rules"), h("button.quiet", { onclick: () => { st.rules = null; st.draw(); } }, "Cancel"))
          : h("div.row", { style: "margin-top:8px" }, h("button.quiet", { perm: "admin", onclick: () => { st.rules = JSON.parse(JSON.stringify(d.rules || {})); st.draw(); } }, "Edit Rules"));
        const reach = panel("Inter-VLAN Rules", null, rules, ruleBtns,
          h("p.hint", "Allowed lets devices on the From VLAN start connections to the other side. Replies to allowed traffic always get through, so a VLAN that's Allowed into another can still use devices there even when the way back is Blocked."),
          h("p.hint", "A new VLAN starts Blocked to your other VLANs, Allowed from your main LAN, and Allowed to WAN. Device rules on Firewall and Ports still apply inside every VLAN."));
        const ON = d.dns_on_lists || [], C = d.dns_choice || {};
        const choiceOf = (v) => C[v.id] && C[v.id].mode === "only" ? C[v.id] : { mode: "all", lists: [] };
        const listsCell = (v) => {
          if (!ON.length) return h("span.mute", "None. No blocklists are on.");
          const c = choiceOf(v);
          if (c.mode === "all") return h("div", h("span.mute", "Every list that's on"), h("br"), ON.join(", "));
          const live = (c.lists || []).filter((n) => ON.includes(n)), off = (c.lists || []).filter((n) => !ON.includes(n));
          return h("div", live.length ? live.join(", ") : h("span.mute", "None"),
            off.length ? h("div.warn", off.join(", ") + (off.length === 1 ? " is" : " are") + " off on Blocklists, so " + (off.length === 1 ? "it isn't" : "they aren't") + " blocking anything.") : null);
        };
        const picker = (v) => {
          const c = st.pick;
          return h("div.pick",
            h("label", "DNS blocklists for " + v.name),
            h("div.seg.choice.modepick", [["all", "Every list that's on"], ["only", "Only these lists"]].map(([k, l]) =>
              h("button" + (c.mode === k ? ".on" : ""), { "aria-pressed": String(c.mode === k), onclick: () => { c.mode = k; st.draw(); } }, l))),
            c.mode === "only" ? ON.map((n) => h("label.check", h("input", { type: "checkbox", checked: c.lists.includes(n),
              onchange: (e) => { c.lists = e.target.checked ? c.lists.concat(n) : c.lists.filter((x) => x !== n); } }), n)) : null,
            h("p.hint", c.mode === "only" ? "Only lists that are on in DNS, Blocklists show here. A list you add there later reaches this VLAN only if you tick it here."
              : "This VLAN follows DNS, Blocklists: every list you turn on there blocks here too."),
            h("div.row",
              h("button", { perm: "admin", onclick: () => tryChange("/api/router/vlans", { action: "dns_lists", id: v.id, mode: c.mode, lists: c.mode === "only" ? c.lists : [] }, st, () => { st.pick = null; }) }, "Save"),
              h("button.quiet", { onclick: () => { st.pick = null; st.draw(); } }, "Cancel")));
        };
        const picking = st.pick && V.find((v) => v.id === st.pick.id);
        const dnsp = DNS_MOD
          ? panel("DNS Filtering By VLAN", null, h("table.rtab", h("thead", h("tr", h("th", "VLAN"), h("th", "DNS Blocklists"), h("th", ""))),
              h("tbody", V.map((v) => h("tr", h("td", { "data-l": "VLAN" }, v.name), h("td", { "data-l": "DNS Blocklists" }, listsCell(v)),
                h("td", { "data-l": "" }, ON.length ? acts(h("button.quiet.small", { perm: "admin", onclick: () => { const c = choiceOf(v); st.pick = { id: v.id, mode: c.mode, lists: c.mode === "only" ? (c.lists || []).filter((n) => ON.includes(n)) : ON.slice() }; st.draw(); } }, "Choose")) : null))))),
              picking ? picker(picking) : null,
              ON.length ? xlink("/dns/lists", "Turn lists on or off on DNS, Blocklists") : h("p.hint", "Turn on lists on ", xlink("/dns/lists", "DNS, Blocklists")))
          : panel("DNS Filtering By VLAN", null, h("p.hint", { style: "margin:0" }, "Every VLAN uses the DNS servers set on ", xlink("/router/dhcp", "DHCP"), " The DNS module is off, so there's no ", h("span.nowrap", "per-VLAN"), " blocking. Turn it on in ", xlink("/settings/modules", "Settings, Modules")));
        const move = panel("Move a Device", null,
          d.mac_vlan_supported === false
            ? h("div.notice", h("b", "Per-MAC VLAN assignment isn't supported by this kernel. "),
                "Tagged 802.1Q VLANs through a managed switch or access point still work normally.",
                (d.mac_vlan_missing && d.mac_vlan_missing.length) ? h("p.hint", { style: "margin:6px 0 0" }, "Missing: " + d.mac_vlan_missing.join(", ") + ".") : null)
            : h("p.hint", { style: "margin:0" }, "Pick a device's VLAN on its card on Devices. ", xlink("/devices", "Open Devices")));
        page(d, failNote(st.err), h("div.body.two", h("div.col", left, reach), h("div.col", dnsp, move)));
      };
    }

