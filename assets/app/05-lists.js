  function datePicker(id, value, onpick) {
    const field = h("input.datefield", { id, readonly: true, value, placeholder: "Any day", "aria-haspopup": "dialog" });
    const wrap = h("span.datewrap", { "data-ref": "" }, field);
    let shown = value ? new Date(value + "T00:00") : new Date();
    const pick = (v) => { field.value = v; closeCal(); onpick(v); };
    const draw = () => {
      closeCal();
      const y = shown.getFullYear(), m = shown.getMonth(), first = (new Date(y, m, 1).getDay() + 6) % 7, days = new Date(y, m + 1, 0).getDate(), today = ymd(new Date());
      const cells = [];
      for (let i = 0; i < first; i++) cells.push(h("span"));
      for (let d = 1; d <= days; d++) {
        const v = y + "-" + pad(m + 1) + "-" + pad(d);
        cells.push(h("button" + (v === field.value ? ".isOn" : "") + (v === today ? ".today" : ""), { type: "button", onclick: () => pick(v) }, String(d)));
      }
      const step = (n) => { shown = new Date(y, m + n, 1); draw(); };
      wrap.append(h("div.cal", { role: "dialog" },
        h("div.cal-head", h("button.small.quiet", { type: "button", onclick: () => step(-1), "aria-label": "Previous month" }, "‹"), shown.toLocaleDateString(undefined, { month: "long", year: "numeric" }), h("button.small.quiet", { type: "button", onclick: () => step(1), "aria-label": "Next month" }, "›")),
        h("div.cal-grid", ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"].map((d) => h("span", d)), cells),
        h("div.row", { style: "margin-top:8px;justify-content:space-between" }, h("button.small.quiet", { type: "button", onclick: () => pick(today) }, "Today"), h("button.small.quiet", { type: "button", onclick: () => pick("") }, "Clear"))));
    };
    field.addEventListener("click", () => (wrap.querySelector(".cal") ? closeCal() : draw()));
    return wrap;
  }
  function ask(title, text, okLabel, onok, danger) {
    showBox(h("h3", title), h("p", text), h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), h("button" + (danger ? ".danger" : ""), { onclick: () => { hideBox(); onok(); } }, okLabel)));
  }
  function sameSitePath(p) {
    if (typeof p !== "string") return "";
    p = p.trim();
    if (!p.startsWith("/") || p.startsWith("//") || p.startsWith("/\\")) return "";
    if (p.includes("\\") || p.includes("://") || /[\s\x00-\x1f\x7f]/.test(p)) return "";
    return p;
  }

  function listLine(i, would) {
    if (!i || !i.list) return null;
    const l = i.list;
    return h("div.mute.why", (would ? "Would be blocked by " : "Blocked by ") + l.list + (l.covers ? ", which covers " + l.covers : "") + ". ",
      h("span", "What usually breaks: " + l.breaks + "."), l.link ? [" ", h("a", { href: l.link, target: "_blank", rel: "noopener" }, "About this list")] : null);
  }
  const blockWhat = (b, would) => b.info ? [h("div", b.info.desc), listLine(b.info, would)] : b.text;
  function blockedRows(list) {
    return list.map((b) => h("tr", { "data-key": String(b.id) }, h("td.when", h("span.mute", when(b.last))), h("td", blockWhat(b)), h("td.num", h("span.count", "×" + b.count))));
  }
  const connKey = (c) => c.key || [c.device, c.dir, c.remote, c.proto, c.port].join(" ");
  const connHref = (c) => c.mac ? "/devices?" + new URLSearchParams({ conn: c.key || "", remote: c.remote }) + "#" + c.mac : "/log?" + new URLSearchParams({ q: c.remote });
  function connRows(list, pick) {
    return list.map((c) => h("tr" + (pick ? (pick(c) ? ".sel" : "") : ".click"), { "data-key": c._key || connKey(c), onclick: pick ? null : () => { location.href = connHref(c); } }, h("td", { title: c.desc || "" }, c.device), h("td", { title: c.desc || "" }, h("span." + c.dir, c.dir === "out" ? "→" : "←"), " ", c.domain || c.remote, h("div.mute", c.domain ? c.remote + (c.owner ? " · " + c.owner : "") : c.owner || "")), h("td", c.proto + (c.port ? "/" + c.port : ""), c.port ? h("div.mute", c.what) : null), h("td", c.place ? c.place.country : h("span.mute", "-")), h("td.num", bytes(c.bytes))));
  }
  function geoProgress(g) {
    const pct = g.total ? Math.round(g.done * 100 / g.total) : 0;
    const what = g.phase === 2 ? "Building the location database" : g.done ? "Downloading the location database" : "Connecting to " + g.source;
    return h("div", { style: "width:70%" }, h("b", what), h("div.track", h("span", { style: "width:" + (g.phase === 2 ? 100 : pct) + "%" })),
      h("div.mute", g.phase === 2 ? "Downloaded " + bytes(g.done) + ", sorting it for lookups. This takes a few minutes on the gateway." : g.total ? bytes(g.done) + " of " + bytes(g.total) + " (" + pct + "%)" : g.done ? bytes(g.done) : "Waiting for the server…"));
  }
  function geoFailed(g) {
    const next = g.next_try && g.next_try * 1000 > Date.now() ? " Trying again at " + when(g.next_try) + "." : "";
    return h("div", h("b.bad", "The location download failed."), h("div", g.error), h("div.mute", next));
  }
  function geoRetry() {
    return h("button", { perm: "admin", onclick: () => change("/api/settings", { action: "geo", on: true }) }, "Try now");
  }
  function geoCard(g, conns, home) {
    if (!g.on || !g.loaded) {
      if (g.on && (g.phase === 1 || g.phase === 2)) return h("div.map-off", geoProgress(g));
      map.set({ flows: [] }, home);
      return h("div.mapwrap",
        h("div.map-stage", map.cv),
        h("div.v3-map-note",
          h("span", g.on ? (g.error ? geoFailed(g) : "Location database is on but not downloaded yet.") : "Enable the free DB-IP location database (" + g.size_note + ") to plot live connection flows."),
          g.on && g.error ? geoRetry() : h("a.btn.small", { perm: "admin", href: "/settings/general#geo" }, "Location settings")));
    }
    map.set(conns, home);
    return h("div", h("div.map-stage", map.cv), h("div.legend", h("span", h("i.sw.out"), "Outbound from your network"), h("span", h("i.sw.in"), "Inbound to your network"), home ? h("span", h("i.sw.home"), "This gateway") : null, h("span.hint", "Hover a dot to see devices and destination · " + (conns && conns.blocked ? "stopped attempts in the last 1-2 minutes (log rate-limited)" : "fresh forwarded activity"))),
      h("div.attr", "IP locations by ", h("a", { href: "https://db-ip.com", target: "_blank", rel: "noopener" }, "DB-IP"), " (" + (g.month || "") + ")"));
  }
  const map = (() => {
    const RGB = { in: "62, 198, 255", out: "255, 138, 61" };
    const cv = h("canvas", { id: "map" });
    let flows = [], home = null, raf = 0, last = 0, clock = 0, land = null, size = "", anim = true;
    function set(conns, at) {
      home = at && at.lat != null ? at : null;
      const old = new Map(flows.map((f) => [f.key, f]));
      const list = Array.isArray(conns) ? conns : ((conns && conns.flows) || []);
      flows = list.map((f) => {
        const lat = f.lat != null ? f.lat : (f.place && f.place.lat);
        const lon = f.lon != null ? f.lon : (f.place && f.place.lon);
        const key = Number(lat).toFixed(1) + "," + Number(lon).toFixed(1) + "," + f.dir;
        return { ...f, lat, lon, key, t: old.get(key)?.t ?? Math.random() };
      }).filter((f) => f.lat != null && f.lon != null);
      if (!raf) raf = requestAnimationFrame(frame);
    }
    const redMot = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    function frame(ms) {
      raf = 0;
      if (!cv.isConnected) return;
      const active = anim && !document.hidden && !redMot();
      const dt = active && last ? Math.min(0.1, (ms - last) / 1000) : 0;
      last = ms; if (active) clock += dt;
      draw(active ? dt : 0);
      if (active && (flows.length || home)) raf = requestAnimationFrame(frame);
    }
    function draw(dt) {
      const w = cv.clientWidth, ht = cv.clientHeight, sc = window.devicePixelRatio || 1;
      if (!w || !ht) return;
      if (size !== w + "x" + ht + "x" + sc) { size = w + "x" + ht + "x" + sc; cv.width = w * sc; cv.height = ht * sc; land = null; }
      const o = cv.getContext("2d");
      o.setTransform(sc, 0, 0, sc, 0, 0);
      const worldW = Math.min(w, ht * 2), worldH = worldW / 2;
      const ox = (w - worldW) / 2, oy = (ht - worldH) / 2;
      const P = (lon, lat) => [ox + (lon + 180) / 360 * worldW, oy + (90 - lat) / 180 * worldH];
      o.fillStyle = "#07111e"; o.fillRect(0, 0, w, ht);
      o.strokeStyle = "rgba(56, 189, 248, 0.06)"; o.lineWidth = 0.6;
      for (let g = 1; g < 6; g++) {
        const gy = oy + (worldH * g) / 6;
        o.beginPath(); o.moveTo(ox, gy); o.lineTo(ox + worldW, gy); o.stroke();
      }
      for (let g = 1; g < 12; g++) {
        const gx = ox + (worldW * g) / 12;
        o.beginPath(); o.moveTo(gx, oy); o.lineTo(gx, oy + worldH); o.stroke();
      }
      if (typeof LAND !== "undefined") {
        if (!land) {
          land = new Path2D();
          for (const ring of LAND) {
            ring.forEach((pt, i) => { const [x, y] = P(pt[0], pt[1]); if (i === 0 || Math.abs(pt[0] - ring[i - 1][0]) > 180) land.moveTo(x, y); else land.lineTo(x, y); });
            land.closePath();
          }
        }
        o.fillStyle = "#163552"; o.fill(land);
        o.strokeStyle = "rgba(56, 189, 248, 0.55)"; o.lineWidth = 0.7; o.stroke(land);
      }
      const maxB = Math.max(1, ...flows.map((f) => f.bytes));
      const hx = home ? P(home.lon, home.lat) : null;
      for (const f of flows) {
        const [x, y] = P(f.lon, f.lat), rgb = RGB[f.dir] || RGB.out;
        f.x = x; f.y = y;
        f.t = (f.t + dt * 0.4 * (0.5 + 0.9 * Math.sqrt(Math.min(1, f.bytes / maxB)))) % 1;
        if (hx) {
          const span = Math.hypot(x - hx[0], y - hx[1]);
          const cx = (x + hx[0]) / 2, cy = (y + hx[1]) / 2 - span * 0.35;
          o.strokeStyle = "rgba(" + rgb + ", 0.35)"; o.lineWidth = 0.8;
          o.beginPath(); o.moveTo(hx[0], hx[1]); o.quadraticCurveTo(cx, cy, x, y); o.stroke();
          const t = f.dir === "in" ? 1 - f.t : f.t, u = 1 - t;
          const px = u * u * hx[0] + 2 * u * t * cx + t * t * x, py = u * u * hx[1] + 2 * u * t * cy + t * t * y;
          o.fillStyle = "rgba(" + rgb + ", 0.95)";
          o.beginPath(); o.arc(px, py, 1.8, 0, 7); o.fill();
        } else {
          o.strokeStyle = "rgba(" + rgb + ", " + (0.6 * (1 - f.t)).toFixed(2) + ")"; o.lineWidth = 1;
          o.beginPath(); o.arc(x, y, 2.4 + f.t * 9, 0, 7); o.stroke();
        }
        o.shadowColor = "rgb(" + rgb + ")"; o.shadowBlur = 7;
        o.fillStyle = "rgb(" + rgb + ")";
        o.beginPath(); o.arc(x, y, 2.4, 0, 7); o.fill();
        o.shadowBlur = 0;
      }
      if (hx) {
        const pulse = (clock % 2) / 2;
        o.strokeStyle = "rgba(255, 255, 255, " + (0.7 * (1 - pulse)).toFixed(2) + ")"; o.lineWidth = 1.2;
        o.beginPath(); o.arc(hx[0], hx[1], 3 + pulse * 12, 0, 7); o.stroke();
        o.fillStyle = "#fff"; o.beginPath(); o.arc(hx[0], hx[1], 3, 0, 7); o.fill();
      }
    }
    const tip = h("div.maptip", { hidden: true });
    document.body.append(tip);
    cv.addEventListener("mousemove", (e) => {
      const r = cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
      let best = null, bd = 100;
      for (const f of flows) {
        if (f.x == null) continue;
        const d = (f.x - mx) ** 2 + (f.y - my) ** 2;
        if (d < bd) { bd = d; best = f; }
      }
      if (!best) { tip.hidden = true; return; }
      const who = (best.devices && best.devices.length) ? best.devices.join(", ") : "Unknown device";
      const dest = (best.names && best.names.length) ? best.names.join(", ") : (best.dest || "unknown place");
      const dir = best.dir === "in" ? "Inbound to your network" : "Outbound from your network";
      tip.replaceChildren(
        h("div.tip-row", h("i.sw." + (best.dir === "in" ? "in" : "out"), { "aria-hidden": "true" }), h("span.tip-k", "Devices"), h("span.tip-v", who)),
        h("div.tip-row", h("span.tip-gap"), h("span.tip-k", "Destination"), h("span.tip-v", dest)),
        h("div.tip-row.tip-meta", h("span.tip-gap"), h("span.tip-v", (best.blocked ? "Stopped attempt · " : "") + dir + " · " + best.n + (best.blocked ? (best.n === 1 ? " logged attempt" : " logged attempts") : (best.n === 1 ? " active path" : " active paths")) + (best.blocked ? "" : " · " + (best.rate != null ? bytes(best.rate) + "/s" : bytes(best.bytes) + " in the last few seconds")))));
      tip.hidden = false;
      const tw = tip.offsetWidth, th = tip.offsetHeight;
      const dx = r.left + best.x, dy = r.top + best.y;
      let left = dx + 14;
      if (left + tw > innerWidth - 4) left = dx - tw - 14;
      left = Math.max(4, Math.min(innerWidth - tw - 4, left));
      let top = dy - th / 2;
      top = Math.max(4, Math.min(innerHeight - th - 4, top));
      tip.style.left = left + "px";
      tip.style.top = top + "px";
    });
    cv.addEventListener("mouseleave", () => { tip.hidden = true; });
    return { cv, set, setAnim: (on) => { anim = !!on; }, running: () => raf !== 0, count: () => flows.length };
  })();
  window.__map = map;
  let mapFull = false, mapAnim = true, mapView = "traffic";
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && mapFull) { mapFull = false; refresh(); } });
  function countryBox(list) {
    const body = list.length
      ? h("div.scroll.clist", h("table.countries-now", h("thead", h("tr", h("th", "Country"), h("th.num", "Connections"))), h("tbody", list.map((c) => h("tr", h("td.name", c.name), h("td.num", String(c.n)))))))
      : h("p.empty", "No live connections reach another country right now.");
    showBox(h("h3", "Countries now"), h("div.countries-now-box", body), h("div.acts", h("button", { onclick: hideBox }, "Close")));
  }
  function alertKind(a) {
    if (a.kind === "device") return / tried (tcp|udp) /.test(a.text) ? "port" : "device";
    return "block";
  }
  const ALERT = { device: "new device", port: "new port", block: "suspicious" };
  const alertKey = (a) => [alertKind(a), a.device || "", a.text].join(" ");
  const linkOk = (href) => {
    const path = (href || "").split(/[?#]/)[0];
    const page = path === "/" ? "dashboard" : path.split("/")[1];
    return pageOk(page) && (!SUB_PERM[path] || subOk(path));
  };
  async function clearAlerts(ids) {
    await change("/api/alerts/clear", { ids });
  }
