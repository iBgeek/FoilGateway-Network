  function bytes(n) {
    n = Number(n) || 0;
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n)) + " " + u[i];
  }
  const rate = (n) => bytes(n) + "/s";
  function dur(s) {
    s = Number(s) || 0;
    const d = Math.floor(s / 86400), hr = Math.floor(s / 3600) % 24, m = Math.floor(s / 60) % 60;
    if (d) return d + "d " + hr + "h";
    if (hr) return hr + "h " + m + "m";
    return m + "m";
  }
  function dualUp(st) {
    const dev = "Device Up " + dur(st && st.uptime);
    if (st && st.daemon_uptime != null) return dev + " · FoilGateway Up " + dur(st.daemon_uptime);
    return dev;
  }

  const GLOSS = {
    WAN: "The port with the cable to your modem or router.",
    LAN: "The side toward your switch, Wi-Fi and devices.",
    SSH: "A way to log in to the gateway from a terminal.",
    MAC: "A device’s hardware address on the network.",
    CIDR: "A way to write a range of addresses, like 10.0.0.0/8.",
    HTTPS: "The encrypted web address for this settings page.",
    DHCP: "How devices get their network address automatically, usually from your router.",
    DNS: "How devices turn names like example.com into addresses.",
    IPv6: "The newer kind of internet address. Most homes use it next to the older IPv4.",
    "Block All Telemetry": "Telemetry is usage and diagnostic data devices send to their makers or others. This stops the known addresses for it.",
    "Threat Lists": "Downloaded lists of known bad networks and botnet servers (Spamhaus DROP / DROPv6, abuse.ch Feodo).",
    "Block Encrypted DNS (Port 853)": "DNS over TLS (DoT) hides name lookups on port 853, which can skip name-based blocks. This stops it.",
    "Strict Outbound": "Only new connections out to the internet that match your rules get through.",
    "Block IPv6": "When On, no IPv6 traffic passes the gateway onto your network.",
    "Stronger Device Identity": "Keeps recognizing a phone that changes its hardware (MAC) address for privacy.",
    ONT: "The box your fiber internet provider installs, which connects the fiber line to your network.",
    NAT: "Lets all your devices share the one internet address your provider gives you.",
    "Double NAT": "Two routers in a row both sharing addresses. Most things still work, but port forwards, games and the VPN can have trouble.",
    CGNAT: "Your provider shares one internet address between many customers. Browsing works, but nothing from outside can reach your network.",
    VLAN: "A way to split one network into separate groups, each with its own number (tag).",
    SQM: "Smart queue management keeps calls and games smooth while something big is downloading or uploading.",
    PPPoE: "A way some internet providers make you sign in with a username and password before you get online.",
    DoH: "DNS over HTTPS hides name lookups inside encrypted web traffic, which can skip name-based blocks.",
    UPnP: "Lets apps and games open ports on the router by themselves.",
  };
  function gloss(word) {
    const tip = GLOSS[word];
    if (!tip) return word;
    return h("span.gloss", { title: tip, tabindex: 0 }, word, h("span.gloss-tip", h("b", word), tip));
  }

  const POLICY = { trusted: "Trusted", normal: "Normal", lan_only: "Local Network Only", block: "Block All" };
  const MODE = { normal: "Normal", audit: "Audit", lan_only: "Local Network Only", block_all: "Block Everything" };
  const CARDS = [
    { id: "mode", label: "Mode", on: true },
    { id: "path", label: "Traffic Path", on: true },
    { id: "wan", label: "WAN speed", on: true },
    { id: "lan", label: "LAN speed", on: true },
    { id: "countries", label: "Countries Now", on: true },
    { id: "devices", label: "Devices online", on: true },
    { id: "cpu", label: "CPU load", on: true },
    { id: "temp", label: "CPU Temperature", on: true },
    { id: "disk", label: "Disk", on: true },
    { id: "memory", label: "Memory", on: true },
    { id: "blocked", label: "Blocked Today", on: true },
  ];
  const cardOn = (st, c) => (st.cards && c.id in st.cards ? st.cards[c.id] : c.on);
  const CARD_MIN = 165, CARD_GAP = 8;
  function cardCols(n, width) {
    if (n <= 1) return 1;
    const fit = Math.max(1, Math.min(n, Math.floor((width + CARD_GAP) / (CARD_MIN + CARD_GAP))));
    return Math.ceil(n / Math.ceil(n / fit));
  }
  function layCards(el) {
    if (!el) return;
    const n = el.children.length, cols = cardCols(n, el.clientWidth);
    const v = "repeat(" + cols + ", minmax(0, 1fr))";
    if (el.style.gridTemplateColumns !== v) el.style.gridTemplateColumns = v;
    [...el.children].forEach((c, i) => c.classList.toggle("span", cols > 1 && n % cols === 1 && i === n - 1));
  }
  const qp0 = new URLSearchParams(location.search);
  function bits(n) {
    n = Number(n) || 0;
    const u = ["b/s", "kb/s", "Mb/s", "Gb/s"];
    let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n)) + " " + u[i];
  }
  function thrPut(bps) {
    let n = (Number(bps) || 0) / 8;
    const u = ["B/s", "KB/s", "MB/s", "GB/s"];
    let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    const whole = Math.floor(n + 1e-9);
    const frac = ((n - whole) + 1e-9).toFixed(2).slice(1);
    const nb = " ";
    const digits = String(whole).padStart(4, nb) + frac;
    const unit = (u[i] + nb + nb + nb + nb).slice(0, 4);
    return h("span.thr-val", h("span.thr-digits", digits), h("span.thr-unit", unit));
  }
  function speedLines(p, bps) {
    if (!(p && p.link)) return portMissing(p);
    return h("div.thr",
      h("div.thr-row", h("span.thr-lab", "In"), h("span.thr-num.in", thrPut(bps[0]))),
      h("div.thr-row", h("span.thr-lab", "Out"), h("span.thr-num.out", thrPut(bps[1]))));
  }
  function portMissing(p) { return p ? (p.link ? (p.speed || "link") : "no cable") : "missing"; }
  const pill = (p) => h("span.pill." + p, POLICY[p] || p);

  const overlay = h("div.overlay", { hidden: true });
  document.body.append(overlay);
  let boxReturn = null;
  const focusables = () => [...overlay.querySelectorAll("button, a[href], input, select, textarea, [tabindex]:not([tabindex='-1'])")].filter((x) => !x.disabled && x.offsetParent !== null);
  function showBox(...kids) {
    const wasOpen = !overlay.hidden;
    const at = wasOpen ? focusables().indexOf(document.activeElement) : -1;
    if (!wasOpen) boxReturn = document.activeElement;
    const box = h("div.box", { role: "dialog", "aria-modal": "true", tabindex: "-1" }, kids);
    const title = box.querySelector("h2, h3");
    if (title) { title.id = "box-title"; box.setAttribute("aria-labelledby", "box-title"); }
    overlay.replaceChildren(box); overlay.hidden = false;
    if (wasOpen && at >= 0 && focusables()[at]) { focusables()[at].focus(); return; }
    const first = focusables().find((x) => x.matches("input, select, textarea")) || focusables()[0];
    (first || box).focus();
  }
  function hideBox() {
    overlay.hidden = true; overlay.replaceChildren();
    if (boxReturn && boxReturn.isConnected && boxReturn.focus) boxReturn.focus();
    boxReturn = null;
  }
  overlay.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      const c = [...overlay.querySelectorAll("button")].find((b) => /^(Cancel|Close|Not now)$/i.test(b.textContent.trim()));
      if (c) { e.preventDefault(); c.click(); }
    } else if (e.key === "Tab") {
      const f = focusables(); if (!f.length) return;
      const i = f.indexOf(document.activeElement);
      if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && i === f.length - 1) { e.preventDefault(); f[0].focus(); }
    }
  });
  const openFolds = new Set();
  function foldKeyToggle(key, ev) {
    if (ev) { ev.preventDefault(); ev.stopPropagation(); }
    if (openFolds.has(key)) { openFolds.delete(key); openFolds.add(key + ":seen"); }
    else { openFolds.add(key); openFolds.add(key + ":seen"); }
  }
  function foldEl(key, summaryText, bodyKids, cls) {
    const open = openFolds.has(key);
    const tag = "details." + (cls || "fold");
    return h(tag, open ? { open: true, "data-fold": key } : { "data-fold": key },
      h("summary", { onclick: (e) => { foldKeyToggle(key, e); const d = e.currentTarget.parentElement; if (d) d.open = openFolds.has(key); } }, summaryText),
      ...(Array.isArray(bodyKids) ? bodyKids : [bodyKids]));
  }

  function helpReach() {
    showBox(
      h("h3", "If You Can’t Reach This Page"),
      h("p", "Use these in order. Most lockouts clear on their own."),
      h("ol.help",
        h("li", h("b", "Use a safety computer. "), "The computer you added during setup can always open this page, whatever else you changed."),
        h("li", h("b", "Wait about 3 minutes. "), "A change that cuts you off undoes itself within the rollback timer (usually 3 minutes) if this browser can’t reach the gateway."),
        h("li", h("b", "Log in over SSH, then run: "), h("code", "foilgw rollback"), " to put the last good settings back, or ", h("code", "foilgw rollback-version"), " to go to the previous release."),
        h("li", h("b", "Pulling the power is safe. "), "Unplug the gateway, wait a few seconds, plug it back in. Settings stay; only the running state restarts.")),
      h("p.hint", "This help is linked from every confirm dialog that can lock you out."),
      h("div.acts", h("button", { onclick: hideBox }, "Close")));
  }
  function helpLink() {
    return h("p.hint", h("a", { href: "#", onclick: (e) => { e.preventDefault(); helpReach(); } }, "If you can’t reach this page"));
  }

  function undoHint(secs) {
    const n = Number(secs) || 180;
    const label = n >= 60 ? (Math.round(n / 60) + " minute" + (Math.round(n / 60) === 1 ? "" : "s")) : (n + " seconds");
    return "If this page can’t reach the gateway afterwards, the change undoes itself within " + label + ".";
  }

  const MODE_HELP = {
    normal: "Applies the Normal protection level. Settings can be changed afterward.",
    audit: "Lets all traffic through and logs what would have been blocked.",
    lan_only: "Blocks traffic between the LAN and the internet.",
    block_all: "Blocks all traffic to and through the gateway. Safety computers can open the settings pages and connect over SSH. Both require signing in.",
  };
  function diffTable(rows) {
    if (!rows || !rows.length) return h("p.hint", "No settings change.");
    return h("table.compact.diff-why",
      h("thead", h("tr", h("th", "Setting"), h("th", "Now"), h("th", "After"))),
      h("tbody", rows.map((x) => h("tr",
        h("td", h("div", x.label), x.why ? h("div.hint", x.why) : null),
        h("td.mute", x.from),
        h("td", x.to)))));
  }
  async function previewAsk(title, applyBody, opts) {
    opts = opts || {};
    const danger = !!opts.danger;
    let prev;
    try {
      prev = await api("/api/firewall", Object.assign({ preview: true }, applyBody));
    } catch (e) {
      showBox(h("h3", title), h("p.bad", (e && e.message) || "Could not preview."), h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel")));
      return;
    }
    const rows = (prev && prev.diff) || [];
    const go = h("button" + (danger ? ".danger" : ""), { onclick: () => {
      hideBox();
      if (opts.afterOk) return opts.afterOk();
      change("/api/firewall", applyBody);
    } }, "OK");
    showBox(h("div.dlg",
      h("h3", title),
      opts.lead ? h("p", opts.lead) : null,
      h("p.hint", "These settings will change:"),
      diffTable(rows),
      opts.extra || null,
      helpLink(),
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go)));
  }
