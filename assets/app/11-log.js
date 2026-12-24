  function alertPopup(r, closed) {
    const port = rowPort(r);
    const close = () => { hideBox(); closed(); };
    const facts = [
      ["What happened", r.text || blockWhat(r, r.kind === "audit")],
      ["Device", (r.label || r.device || "-") + (r.label && r.device && r.label !== r.device ? " (" + r.device + ")" : "")],
      r.remote ? ["Remote address", r.remote + (r.domain && r.domain !== r.remote ? " (" + r.domain + ")" : "")] : null,
      port ? ["Port", port.proto + " " + port.port] : null,
      ["Kind", r.kind],
      ["First seen", when(r.first)],
      ["Last seen", when(r.last)],
      ["Times", String(r.count || 1)],
      r.handled ? ["Status", "Handled"] : null,
    ].filter(Boolean);
    const acts = actPanel(r);
    showBox(
      h("h3", (r.kind === "alert" ? "Alert" : r.kind === "device" ? "Device" : "Blocked") + ": " + rowName(r)),
      h("dl.review", facts.flatMap(([k, v]) => [h("dt", k), h("dd", v)])),
      acts || h("p.mute", "There is nothing to change for this one."),
      h("div.acts", h("button.quiet", { onclick: close }, "Close")));
    const box = overlay.firstChild;
    if (box) {
      box.classList.add("big");
      box.addEventListener("click", (e) => { const b = e.target.closest(".actbox button, .actbox a"); if (b) close(); }, true);
    }
  }
  function log() {
    shell("Capture Log");
    const qp = new URLSearchParams(location.search);
    let kind = qp.get("kind") || "", today = qp.has("today"), q = qp.get("q") || "", sort = qp.get("sort") || "new", from = qp.get("from") || "", to = qp.get("to") || "", limit = 200, total = 0;
    let focus = Number(qp.get("focus")) || 0, focused = false;
    const keepUrl = () => {
      const u = new URLSearchParams();
      if (kind) u.set("kind", kind);
      if (today) u.set("today", "1");
      if (q) u.set("q", q);
      if (sort !== "new") u.set("sort", sort);
      if (from) u.set("from", from);
      if (to) u.set("to", to);
      if (focus) u.set("focus", focus);
      const s = u.toString();
      if (s !== location.search.slice(1)) history.replaceState(null, "", "/log" + (s ? "?" + s : ""));
    };
    const more = () => { if (limit < total) { limit += 200; refresh(); } };
    every(5000, async () => {
      keepUrl();
      const args = { kind: kind === "look" ? "look" : kind, q, sort, from, to, limit };
      if (today) args.today = 1;
      if (focus) args.focus = focus;
      const d = await api("/api/log?" + new URLSearchParams(args));
      statusBox(d.status);
      total = d.total;
      const chip = (k, label) => h("button.chip" + (kind === k ? ".on" : ""), { onclick: () => { kind = k; limit = 200; refresh(); } }, label);
      const date = (id, v, setv) => datePicker(id, v, (x) => { setv(x); limit = 200; refresh(); });
      const dlq = new URLSearchParams({ kind, from, to });
      if (q) dlq.set("q", q);
      if (today) dlq.set("today", "1");
      const dl = "/api/log.txt?" + dlq;
      const dlSize = d.download_bytes ? " (" + bytes(d.download_bytes) + ")" : "";
      render(
        header("Capture Log", d.status), pendingNote(d.status),
        h("div.body.one", grow(panel("Events",
          h("div.tools-row", searchBox("log-q", q, (v) => { q = v; limit = 200; refresh(); }), "From", date("log-from", from, (v) => { from = v; }), "to", date("log-to", to, (v) => { to = v; }),
            h("select", { "aria-label": "Sort events", onchange: (e) => { sort = e.target.value; refresh(); } }, [["new", "Newest First"], ["old", "Oldest First"], ["count", "Most Often"]].map(([k, t]) => h("option", { value: k, selected: k === sort }, t))),
            h("label.check", h("input", { type: "checkbox", checked: today, onchange: (e) => { today = e.target.checked; refresh(); } }), "Today Only"),
            h("a.btn.quiet", { id: "log-dl", href: dl }, (from || to || kind || q || today ? "Download These" : "Download All") + dlSize)),
          h("div.legend.key",
            h("span", h("b", "block"), " · stopped"),
            h("span", h("b", "audit"), " · would be stopped"),
            h("span", h("b", "alert"), " · worth a look"),
            h("span", h("b", "device"), " · new or changed")),
          h("div.chips", chip("look", "Needs a Look"), chip("", "All"), chip("block", "Blocked"), chip("device", "Devices"), chip("alert", "Alerts"), chip("audit", "Audit"), chip("dhcp", "DHCP"), chip("setting", "Settings"), chip("download", "Downloads")),
          scroller("log", more, table(["Last", "First", "Kind", "Device", "What", "Count#", ""], d.rows.flatMap((r) => {
            const openRow = () => {
              const port = rowPort(r);
              const facts = [
                ["Category", r.kind || "event"],
                ["Device", (r.label || r.device || "-") + (r.label && r.device && r.label !== r.device ? " (" + r.device + ")" : "")],
                r.remote ? ["Remote Address", r.remote + (r.domain && r.domain !== r.remote ? " (" + r.domain + ")" : "")] : null,
                port ? ["Port / Protocol", port.proto + " " + port.port] : null,
                ["First Seen", when(r.first)],
                ["Last Seen", when(r.last)],
                ["Count", String(r.count || 1)],
                r.handled ? ["Status", "Handled"] : null,
              ].filter(Boolean);
              const acts = actPanel(r);
              openDrawer("Log Entry Details", [
                h("div.panel", { style: "padding:12px" },
                  h("b", { style: "display:block;margin-bottom:6px;color:var(--strong)" }, rowName(r)),
                  h("div", blockWhat(r, r.kind === "audit"))),
                h("dl.review", facts.flatMap(([k, v]) => [h("dt", k), h("dd", v)])),
                acts || null,
                h("div.row", { style: "flex-wrap:wrap" },
                  r.device ? h("a.btn.small.quiet", { href: "/devices#" + r.device, onclick: () => closeDrawer() }, "Open Device") : null,
                  r.remote ? h("button.small.quiet", { type: "button", onclick: () => { closeDrawer(); q = r.remote; limit = 200; refresh(); } }, "Filter by " + r.remote) : null)
              ]);
            };
            return [h("tr.v3-clickable" + (r.id === focus ? ".sel" : ""), {
              "data-key": String(r.id),
              tabindex: "0",
              onclick: openRow,
              onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openRow(); } }
            }, h("td", when(r.last)), h("td.mute", when(r.first)), h("td", r.kind), h("td", r.label || r.device || "-"), h("td", blockWhat(r, r.kind === "audit")), h("td.num", r.count), h("td", r.handled ? h("span.pill.handled", "handled") : ""))];
          }), "All good, nothing to do.")),
          shownOf(d.rows.length, d.total, "lines. The same thing on the same day is one line with a count")))));
      if (focus && !focused) {
        focused = true;
        mainEl.querySelector("tr.sel")?.scrollIntoView({ block: "center" });
        const r = d.rows.find((x) => x.id === focus);
        if (r) alertPopup(r, () => { focus = 0; keepUrl(); });
      }
    });
  }

  function portPicker(ports, lan, wan, onpick, blink, lockWan, wan2) {
    const role = (n) => n === wan ? "wan" : wan2 !== undefined && n === wan2 ? "wan2" : lan.includes(n) ? "lan" : "off";
    const ROLES = wan2 !== undefined ? [["wan", "WAN"], ["wan2", "WAN 2"], ["lan", "LAN"], ["off", "Not used"]] : [["wan", "WAN"], ["lan", "LAN"], ["off", "Not used"]];
    return h("div.ports", ports.map((p) => h("div.portrow" + (p.here ? ".here" : ""),
      h("div", h("b", p.name), h("div." + (p.link ? "ok" : "mute"), p.link ? "● cable in" : "○ no cable")),
      h("div.mute",
        p.here ? h("span.pill.here", "You are here") : null, p.here ? " " : null,
        [p.link && p.speed ? p.speed + " now" : null, p.max_speed ? "up to " + p.max_speed : null, p.bus || null].filter(Boolean).join(" · ") || null, h("br"),
        p.ips.length ? p.ips.join(", ") : p.master ? "in bridge " + p.master + (bridgeIps && bridgeIps.length ? " (" + bridgeIps.join(", ") + ")" : "") : "no address", " · ", p.mac || "",
        blink && p.no_blink ? h("div.hint", p.no_blink) : null),
      h("div.acts",
        h("div.seg", ROLES.map(([k, t]) => h("button" + (role(p.name) === k ? ".on" : ""), { disabled: lockWan && (k === "wan" || p.name === wan) && role(p.name) !== k, onclick: () => onpick(p.name, k) }, t))),
        blink ? h("button.small.quiet", { disabled: !!p.no_blink || p.blinking, title: p.no_blink || "Flash this port's lights for 5 seconds", onclick: () => blink(p.name) }, p.blinking ? "Blinking…" : "Blink") : null))));
  }
  function pickRole(sel, name, role) {
    sel.lan = sel.lan.filter((x) => x !== name);
    if (sel.wan === name) sel.wan = "";
    if (sel.wan2 === name) sel.wan2 = "";
    if (role === "wan") sel.wan = name;
    if (role === "wan2") sel.wan2 = name;
    if (role === "lan") sel.lan.push(name);
  }
  function geoPanel(g) {
    let body;
    if (g.on && (g.phase === 1 || g.phase === 2)) {
      body = [geoProgress(g)];
    } else {
      body = [h("p", "The free DB-IP City Lite database puts connections on the map and makes country blocking possible. It's about " + g.size_note.replace(/^about /, "") + ", is never downloaded unless you turn this on, and updates once a month."),
        g.loaded ? h("p.ok", "Loaded: " + g.month + (g.fetched_at ? " (fetched " + when(g.fetched_at) + ")" : "")) : null,
        g.on && g.error ? geoFailed(g) : null,
        g.on && g.error && !g.loaded ? geoRetry() : null, " ",
        h("div.row.same",
          g.on && g.loaded ? h("button.quiet", { perm: "admin", title: "Download the latest database now instead of waiting for the monthly update.", onclick: () => change("/api/settings", { action: "geo_update" }) }, "Update now") : null,
          h("button" + (g.on ? ".danger" : ""), { onclick: () => change("/api/settings", { action: "geo", on: !g.on }) }, g.on ? "Turn off" : "Turn on and download"))];
    }
    return panel("Location database", null, body, h("div.attr", "Source ", g.source));
  }

  let helpBundle = null, helpQ = "", helpTab = "getting-started";
  function mdInline(s) {
    s = String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/(^|[^*])\*([^*]+)\*(?![*])/g, "$1<em>$2</em>");
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
    return s;
  }
  function mdToHtml(md) {
    const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0, inCode = false, code = [], inUl = false, inOl = false, inSub = false, table = [];
    const closeSub = () => { if (inSub) { out.push("</ul></li>"); inSub = false; } };
    const closeLists = () => { closeSub(); if (inUl) { out.push("</ul>"); inUl = false; } if (inOl) { out.push("</ol>"); inOl = false; } };
    const flushTable = () => {
      if (!table.length) return;
      out.push('<table class="help-table">');
      table.forEach((row, ri) => {
        if (ri === 1 && row.every((c) => /^:?-{3,}:?$/.test(c.trim()))) return;
        const tag = ri === 0 ? "th" : "td";
        out.push("<tr>" + row.map((c) => "<" + tag + ">" + mdInline(c.trim()) + "</" + tag + ">").join("") + "</tr>");
      });
      out.push("</table>");
      table = [];
    };
    while (i < lines.length) {
      const line = lines[i];
      if (line.startsWith("```")) {
        closeLists(); flushTable();
        if (inCode) { out.push('<pre class="help-pre"><code>' + code.join("\n").replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</code></pre>"); code = []; inCode = false; }
        else inCode = true;
        i++; continue;
      }
      if (inCode) { code.push(line); i++; continue; }
      if (/^\|.+\|$/.test(line.trim())) {
        closeLists();
        table.push(line.trim().replace(/^\||\|$/g, "").split("|"));
        i++; continue;
      }
      if (table.length) flushTable();
      if (!line.trim()) { closeLists(); i++; continue; }
      if (line.startsWith("# ")) { closeLists(); out.push("<h1>" + mdInline(line.slice(2).trim()) + "</h1>"); i++; continue; }
      if (line.startsWith("## ")) { closeLists(); out.push("<h2>" + mdInline(line.slice(3).trim()) + "</h2>"); i++; continue; }
      if (line.startsWith("### ")) { closeLists(); out.push("<h3>" + mdInline(line.slice(4).trim()) + "</h3>"); i++; continue; }
      const sub = line.match(/^\s{2,}[-*]\s+(.*)$/);
      if (sub && (inUl || inOl)) {
        if (!inSub) { const last = out.pop(); out.push(last.replace(/<\/li>$/, "")); out.push("<ul>"); inSub = true; }
        out.push("<li>" + mdInline(sub[1]) + "</li>"); i++; continue;
      }
      closeSub();
      const om = line.match(/^(\d+)\.\s+(.*)$/);
      if (om) { if (inUl) { out.push("</ul>"); inUl = false; } if (!inOl) { out.push("<ol>"); inOl = true; } out.push("<li>" + mdInline(om[2]) + "</li>"); i++; continue; }
      if (/^[-*]\s+/.test(line)) { if (inOl) { out.push("</ol>"); inOl = false; } if (!inUl) { out.push("<ul>"); inUl = true; } out.push("<li>" + mdInline(line.replace(/^[-*]\s+/, "")) + "</li>"); i++; continue; }
      closeLists();
      out.push("<p>" + mdInline(line.trim()) + "</p>");
      i++;
    }
    closeLists(); flushTable();
    if (inCode) out.push('<pre class="help-pre"><code>' + code.join("\n").replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</code></pre>");
    return out.join("\n");
  }
  function highlightHtml(htmlStr, q) {
    if (!q) return htmlStr;
    const esc = q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    try {
      return htmlStr.replace(/(<[^>]+>)|([^<]+)/g, (m, tag, text) => {
        if (tag) return tag;
        const re = new RegExp("(" + esc + ")", "ig");
        return text.split(/(&(?:[a-z]+|#\d+);)/i).map((part, i) => i % 2 ? part : part.replace(re, '<mark class="help-hit">$1</mark>')).join("");
      });
    } catch (e) { return htmlStr; }
  }
  async function loadHelp() {
    if (helpBundle) return helpBundle;
    const r = await fetch("/s/help/bundle.json", { cache: "no-store" });
    if (!r.ok) throw new Error("Couldn't load Help.");
    helpBundle = await r.json();
    return helpBundle;
  }

