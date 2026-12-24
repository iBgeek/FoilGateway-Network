  function updatesPage() {
    every(2000, async () => {
      const d = await settingsOrStatus();
      const st = d.status || {};
      statusBox(st);
      let u;
      try { u = await api("/api/updates"); } catch (e) {
        render(header("Settings · Updates", st), h("p.notice", e.message || String(e)));
        return;
      }
      if (u.pending) { try { await api("/api/updates/ack", {}); u.pending = null; } catch (e) {} }
      const prog = u.progress || {};
      const whenChecked = u.last_checked ? when(u.last_checked) : "Never";
      const fmtLocalDate = (iso) => {
        if (!iso) return "—";
        const dt = new Date(iso);
        return isNaN(dt.getTime()) ? String(iso).slice(0, 10) : dt.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
      };
      const pub = fmtLocalDate(u.published_at);
      const err = u.error || (prog.phase === "Failed" ? prog.error : "") || "";
      const busy = !!prog.busy;
      const canInstall = u.newer && !busy && u.latest;
      const checkBtn = h("button", {
        perm: "updates_check",
        disabled: busy,
        onclick: async () => {
          try {
            await api("/api/updates/check", {});
            refresh();
          } catch (e) { showBox(h("h3", "Check Failed"), h("p", e.message || String(e)), h("div.acts", h("button", { onclick: hideBox }, "Close"))); }
        }
      }, "Check Now");
      const installBtn = (getLayout() === "v3" && (!u.newer || !u.latest)) ? null : h("button", {
        perm: "admin",
        disabled: !canInstall,
        onclick: () => updateInstallAsk(u)
      }, "Install Update");
      const rollBtn = (getLayout() === "v3" && !u.previous) ? null : h("button.quiet", {
        perm: "admin",
        disabled: !u.previous || busy,
        title: u.previous ? "" : "No earlier version kept",
        onclick: () => rollbackAsk({ previous: u.previous, current: u.current, lost: (d.release && d.release.lost) || [], schema_differs: !!(d.release && d.release.schema_differs) })
      }, "Roll Back To Previous Version");
      const notes = (u.notes || "").trim();
      let cachedNotes = [];
      try { cachedNotes = JSON.parse(localStorage.getItem("foilgw_recent_notes") || "[]"); } catch (e) { cachedNotes = []; }
      const freshNotes = Array.isArray(u.recent_notes) && u.recent_notes.length
        ? u.recent_notes.slice(0, 3)
        : (notes || u.latest ? [{ version: u.latest || "", published_at: u.published_at || "", notes }] : []);
      if (freshNotes.length) {
        try { localStorage.setItem("foilgw_recent_notes", JSON.stringify(freshNotes.slice(0, 3))); } catch (e) {}
      }
      const recentRaw = freshNotes.length ? freshNotes : (Array.isArray(cachedNotes) ? cachedNotes.slice(0, 3) : []);
      const recent = recentRaw.filter((r) => r && (r.version || (r.notes || "").trim()));
      const notesPill = recent.length > 1
        ? h("span.mute", "Last " + recent.length + " builds")
        : (u.latest ? h("span.mute", u.latest) : null);
      const notesBody = recent.length
        ? h("div", { "data-k": "rn-list" }, recent.map((r, i) => {
            const body = (r.notes || "").trim();
            const dt = r.published_at ? fmtLocalDate(r.published_at) : "";
            const ver = r.version ? (String(r.version).startsWith("v") ? r.version : "v" + r.version) : "Release";
            return h("div", {
              "data-k": "rn-" + (r.version || i),
              style: i > 0 ? "margin-top:12px;padding-top:12px;border-top:1px solid var(--line)" : ""
            },
              h("div.kv-row", { style: "margin-bottom:4px" }, h("b", ver), dt ? h("span.mute", dt) : null),
              body ? h("pre.help-pre", { style: "white-space:pre-wrap;max-height:none;margin:0" }, body)
                : h("p.hint", { style: "margin:0" }, "No release notes."));
          }))
        : h("p.empty", "Check Now to load the latest release notes.");
      render(
        header("Settings · Updates", st),
        h("div.body.two",
          h("div.col", { "data-k": "upd-main" },
            panel("Updates", (() => {
              const failed = !!err || u.check_ok === false;
              const never = !u.last_checked && !err;
              const label = failed ? (never ? "Not Checked Yet" : "Check Failed") : u.newer ? "Update Available" : "Up To Date";
              return h("span.pill." + (failed ? (never ? "warn" : "bad") : u.newer ? "ok" : ""), { id: "updates-status-pill" }, label);
            })(),
              h("div.stat-grid",
                h("div.kv-row", h("span.mute", "Current Version"), h("span", u.current || "—")),
                h("div.kv-row", h("span.mute", "Latest Version"), h("span", u.latest || "—")),
                h("div.kv-row", h("span.mute", "Release Date"), h("span", pub)),
                h("div.kv-row", h("span.mute", "Last Checked"), h("span", whenChecked)),
                u.previous ? h("div.kv-row", h("span.mute", "Previous Version"), h("span", u.previous)) : null),
              err ? h("div.v3-err-box", h("span", "Update check failed: " + err), h("button.small", { perm: "updates_check", type: "button", onclick: () => api("/api/updates/check", {}).then(() => refresh()).catch(() => refresh()) }, "Retry")) : null,
              prog.phase && prog.phase !== "Idle" ? h("p.hint", h("b", prog.phase + (prog.detail ? " — " : "")), prog.detail || "") : null,
              u.pending ? h("p.notice", "This update is waiting to be kept. Stay on this page so FoilGateway knows it came back; if nobody signs in within 10 minutes of the update, the previous version comes back.") : null,
              h("div.row.same", { style: "margin-top:12px;gap:8px;flex-wrap:wrap" }, checkBtn, installBtn, rollBtn))),
          h("div.col", { "data-k": "upd-notes" },
            grow(panel("Release Notes", notesPill, notesBody)),
            panel("About Updates", null,
              h("p.hint", "FoilGateway checks GitHub Releases shortly after it starts, every hour after that, and when you tap Check Now. If a check fails it tries again sooner. Installs only when you ask. After Install Update, the previous version is kept for Roll Back To Previous Version. If nobody signs in within 10 minutes after the restart (for example because the new version can't start), the previous version is put back automatically.")))));
    });
  }
  function updateInstallAsk(u) {
    const err = h("div.err");
    const go = h("button", { onclick: async () => {
      go.disabled = true;
      try {
        await api("/api/updates/install", {});
        const line = h("p.hint", "Starting…");
        showBox(h("h3", "Installing Update"), line, h("p.hint", "Do not close this page."));
        const t0 = Date.now();
        for (;;) {
          await new Promise((r) => setTimeout(r, 800));
          let p = {};
          try { p = await api("/api/updates/progress"); } catch (e) {   p = { phase: "Restarting" }; }
          line.textContent = (p.phase || "") + (p.detail ? " — " + p.detail : "") + (p.error ? " — " + p.error : "");
          if (p.phase === "Failed" || p.error) {
            err.textContent = p.error || "Update failed.";
            showBox(h("h3", "Update Failed"), h("p", err.textContent), h("div.acts", h("button", { onclick: hideBox }, "Close")));
            return;
          }
          if (p.phase === "Restarting" || Date.now() - t0 > 30 * 60 * 1000) {
            restartWait("Updating to " + u.latest);
            return;
          }
        }
      } catch (e) {
        err.textContent = e.message || String(e);
        go.disabled = false;
      }
    } }, "Install Update");
    showBox(h("h3", "Install FoilGateway " + u.latest + "?"),
      h("p", "Updates from " + u.current + " to " + u.latest + ". The gateway restarts."),
      h("ul.warn",
        h("li", "Every device behind the gateway loses the internet for a few seconds."),
        h("li", "Everyone signed in to this page has to sign in again."),
        h("li", "The current version is kept so you can roll back."),
        h("li", h("b", "Sign in again within 10 minutes after the restart. "), "If nobody does (for example because the new version can't start), FoilGateway puts the previous version back.")),
      err,
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
  }

  function helpPage() {
    every(0, async () => {
      const d = await settingsOrStatus();
      const st = d.status || {};
      statusBox(st);
      let bundle;
      try { bundle = await loadHelp(); } catch (e) {
        render(header("Settings · Help", st), h("p.notice", e.message || String(e)));
        return;
      }
      const chapters = bundle.chapters || [];
      if (!chapters.some((c) => c.id === helpTab)) helpTab = (chapters[0] && chapters[0].id) || "getting-started";
      const q = (helpQ || "").trim().toLowerCase();
      const matches = !q ? chapters : chapters.filter((c) => (c.title + " " + (c.search || c.markdown || "")).toLowerCase().includes(q));
      const active = matches.find((c) => c.id === helpTab) || matches[0] || null;
      if (active) helpTab = active.id;
      const tabs = h("div.help-tabs", { "data-ref": "", role: "tablist" },
        matches.length ? matches.map((c) => h("button.help-tab" + (c.id === helpTab ? ".on" : ""), {
          type: "button", role: "tab", "aria-selected": String(c.id === helpTab),
          onclick: () => { helpTab = c.id; refresh(); }
        }, c.title)) : h("p.empty", "No matches."));
      const bodyHtml = active ? highlightHtml(mdToHtml(active.markdown), q) : "";
      const article = h("article.help-article", { "data-k": "help-body" });
      article.innerHTML = bodyHtml || '<p class="empty">No matches.</p>';
      const tools = h("div.help-tools",
        searchBox("help-q", helpQ, (v) => { helpQ = v; refresh(); }, "Search Help"),
        h("a.btn.quiet", { href: "/s/manual.html", download: "foilgateway-manual.html" }, "Download Manual"));
      render(
        header("Settings · Help", st), updateNote(st),
        h("p.hint", "Copyright (C) 2026 iBGeek · Manual matches this build."),
        h("div.body.one", grow(panel("Help", tools, h("div.help-layout", tabs, h("div.help-scroll.fillin", { "data-k": "help-scroll" }, article))))));
    });
  }
  function githubStarNote() {
    return h("p.hint", { "data-k": "github-star-note" },
      "If FoilGateway has made your home or office network safer or easier to manage, a star on GitHub is appreciated. It helps the project stay visible so more people can benefit from it, and it motivates ongoing updates and hardening improvements. Thanks for checking it out! ",
      h("a", { href: "https://github.com/iBgeek/FoilGateway-Network", target: "_blank", rel: "noopener noreferrer" }, "Star on GitHub"));
  }
  function aboutPage() {
    every(0, async () => {
      const d = await settingsOrStatus();
      const s = d.status || {};
      statusBox(s);
      let license = "";
      try {
        const r = await fetch("/s/LICENSE", { cache: "no-store" });
        if (r.ok) license = await r.text();
      } catch (e) {}
      const kv = (label, val) => h("div.kv-row", h("span.mute", label), h("span", val || h("span.mute", "—")));
      render(
        header("Settings · About", s), updateNote(s),
        h("div.body.two",
          h("div.col", { "data-k": "about-l" },
            panel("FoilGateway Network", h("div.row",
              h("a.btn.quiet", { href: "/s/manual.html", download: "foilgateway-manual.html" }, "Download Manual"),
              h("a.btn.quiet", { href: "https://github.com/iBgeek/FoilGateway-Network", target: "_blank", rel: "noopener" }, "Star on GitHub")),
              h("div.stat-grid",
                kv("Product", "FoilGateway Network"),
                kv("Version", s.version || d.release && d.release.current || ""),
                kv("OS", s.os || ""),
                kv("Architecture", s.arch || ""),
                kv("Board", s.board || ""),
                kv("Host", s.host || "")),
              h("p.hint", dualUp(s)),
              h("p.hint", "Copyright (C) 2026 iBGeek. For commercial licensing, contact iBGeek."),
              h("p.hint", h("a", { href: "https://github.com/iBgeek/FoilGateway-Network/discussions/1", target: "_blank", rel: "noopener" }, "Support")),
              githubStarNote())),
          h("div.col", { "data-k": "about-r" },
            grow(panel("Software License", null,
              h("pre.help-pre.license", { "data-k": "license" }, license || "License text unavailable."))))));
    });
  }

  function speedTestPanel() {
    let state = null, polling = false, next = null, actionError = "";
    const action = h("button", { id: "speed-test-action", onclick: async () => {
      action.disabled = true;
      actionError = "";
      try { await api("/api/speed-test", { action: state && state.running ? "cancel" : "run" }); }
      catch (e) { actionError = e.message; message.textContent = actionError; }
      finally { action.disabled = false; clearTimeout(next); await poll(); }
    } }, "Run speed test");
    action.hidden = !can("speed_run");
    const values = h("div.row", { style: "justify-content:space-between;gap:16px;margin:12px 0" });
    const message = h("p.hint", { style: "margin-bottom:0", "aria-live": "polite" }, "Loading test status…");
    const progress = h("progress", { max: 100, value: 0, hidden: true, style: "width:100%;accent-color:var(--blue)" });
    const root = panel("Internet speed test", action,
      h("p.hint", "Tests gateway internet, not client Wi-Fi; uses up to 80 MiB and may slow other traffic."), values, progress, message);
    root.id = "internet-speed-test";
    root.setAttribute("data-ref", "");
    const metric = (name, number, unit) => h("div", h("span.mute", name), h("div", { style: "font-size:var(--fs-value);font-weight:var(--fw-bold);color:var(--strong)" }, number, h("span", { style: "font-size:var(--fs-body)" }, " " + unit)));
    async function poll() {
      if (!root.isConnected || polling) return;
      polling = true;
      try {
        const v = await api("/api/speed-test");
        if (!root.isConnected) return;
        state = v;
        action.textContent = v.running ? "Cancel" : "Run speed test";
        action.className = v.running ? "quiet" : "";
        action.disabled = v.state === "cancelling";
        progress.hidden = !v.running;
        progress.value = v.progress;
        const r = v.running ? null : v.last;
        values.replaceChildren(metric("Download", r ? r.download_mbps.toFixed(1) : "—", "Mbps"), metric("Upload", r ? r.upload_mbps.toFixed(1) : "—", "Mbps"), metric("HTTP response latency", r ? r.latency_ms.toFixed(0) : "—", "ms"));
        let text = v.running ? (v.state === "cancelling" ? "Cancelling…" : v.phase + " · " + v.progress + "% · " + v.elapsed_secs + " s")
          : v.state === "failed" ? "Test failed: " + v.error
          : v.state === "cancelled" ? "Test cancelled. No partial result saved."
          : v.last ? "Last run: " + when(v.last.at) : "Not run yet.";
        if (v.last && (v.state === "failed" || v.state === "cancelled")) text += " Last completed result: " + when(v.last.at) + ".";
        message.textContent = actionError || text;
      } catch (e) { if (root.isConnected) message.textContent = "Cannot read speed-test status: " + e.message; }
      finally { polling = false; if (root.isConnected) next = setTimeout(poll, state && state.running ? 500 : 5000); }
    }
    next = setTimeout(poll, 0);
    return root;
  }

  const yesMark = () => h("span.ok", "✓");
  const noMark = () => h("span.mute", "-");
  const dayOf = (t) => t ? fmtDate(local(t)) : "";
  function copyText(input, btn) {
    const done = () => { btn.textContent = "Copied"; };
    input.select();
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(input.value).then(done, () => { document.execCommand("copy"); done(); });
    else { document.execCommand("copy"); done(); }
  }
