  function storagePage() {
    let errText = "";
    const where = { drive: "on the USB drive", builtin: "on built-in storage", ram: "in memory, which is cleared at restart" };
    const pbar = (pct) => h("div.pbar", { role: "progressbar", "aria-valuenow": pct || 0, "aria-valuemin": 0, "aria-valuemax": 100 }, h("span", { style: "width:" + Math.max(0, Math.min(100, pct || 0)) + "%" }));
    const size = (n) => { n = Number(n) || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i]; };
    const facts = (x) => [size(x.size), x.fs || "not formatted", x.conn].filter(Boolean).flatMap((t, i) => i ? [" · ", h("span.nowrap", t)] : [h("span.nowrap", t)]);
    const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    let draft = null;
    let snaps = [], snapErr = "", snapMsg = "";
    every(5000, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/storage")]);
      try { snaps = (await api("/api/snapshots")).snapshots || []; snapErr = ""; } catch (e) { snapErr = e.message || String(e); }
      statusBox(st);
      const post = async (body) => { errText = ""; try { await api("/api/storage", body); } catch (e) { errText = e.message; } refresh(); };
      const D = d.drive || {}, dest = d.dest || {};
      const nowLine = () => h("p.hint", "Logs are " + (where[dest.logs] || where.builtin) + ". Backups are " + (where[dest.backups] || where.builtin) + ".");
      const stopAsk = () => ask("Stop Using This Drive?", "Logs and backups move back to built-in storage. Nothing on the drive is erased.", "Stop Using It", () => post({ action: "off" }));
      const formatAsk = (x) => {
        const ok = h("input", { type: "checkbox", style: "width:auto;flex:none;margin:0", onchange: () => { go.disabled = !ok.checked; } });
        const go = h("button.danger", { disabled: true, onclick: () => { hideBox(); post({ action: "format", uuid: x.uuid }); } }, "Erase and Format");
        showBox(h("h3", "Erase This Drive?"),
          h("p", h("b", x.name), " (" + size(x.size) + ") is erased and set up for the gateway."),
          h("ul.warn",
            h("li", "Everything on it is erased" + (x.fs ? ", including its " + x.fs + " files." : ".")),
            h("li", "It's formatted as ext4, which the gateway needs. Windows and Mac computers can't read ext4 without extra software.")),
          h("label.check", ok, " I understand everything on this drive is erased."),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
      };
      const sw = qs(swBtn(!!d.on, () => d.on ? stopAsk() : post({ action: "on" })), "Use an Extra Drive",
        "Keep logs and backups on a second drive, internal or USB, so the gateway's built-in storage lasts longer and backups live on a separate disk.");
      let body = [];
      if (!d.on) body = [nowLine()];
      else if (d.state === "choose") {
        const list = (d.drives || []).map((x) => h("div.kv-row", { "data-key": x.uuid },
          h("span", h("b", x.name), h("br"), h("span.mute", facts(x))),
          h("span", x.fs === "ext4" ? h("button.small", { onclick: () => post({ action: "use", uuid: x.uuid }) }, "Use This Drive")
                                    : h("button.small.danger", { onclick: () => formatAsk(x) }, "Erase and Use"))));
        body = [h("h4", "Pick a Drive"),
          list.length ? h("div", list) : h("p.empty", "No extra drives found. Plug in a USB drive or add an internal one, and it shows up here."),
          h("p.hint", "The gateway never picks a drive on its own. A drive that isn't ext4 has to be erased first."), nowLine()];
      } else if (d.state === "formatting") {
        const F = d.format || {};
        body = [h("div.sect", h("b", spinner(), " Formatting " + D.name), F.pct != null ? [pbar(F.pct), h("p.mute", F.pct + "%")] : h("p.mute", "Getting the drive ready…"),
          h("p.hint", "Logs and backups stay on built-in storage until it's done. Keep the drive plugged in."))];
      } else if (d.state === "format_failed") {
        const F = d.format || {};
        body = [h("div.notice.bad", h("b", "The drive couldn't be formatted. "), "Nothing else changed, and logs and backups are still on built-in storage.",
          h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, F.error || "The gateway gave no reason."),
          h("div.row", { style: "margin-top:8px" }, h("button.small.danger", { onclick: () => formatAsk(D) }, "Try Again"),
            h("button.small.quiet", { onclick: () => post({ action: "choose" }) }, "Pick Another Drive")))];
      } else if (d.state === "missing") {
        body = [h("div.notice", h("b", D.name + " isn't connected. "), "Until it's back, logs are " + (where[dest.logs] || where.builtin) + " and backups are " + (where[dest.backups] || where.builtin) + ". Your network keeps working. Reconnect it and it's used again."),
          h("div.row", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: stopAsk }, "Stop Using It"))];
      } else {
        const pct = D.size ? Math.round(100 * (D.used || 0) / D.size) : 0;
        const rpct = D.size && D.reserve ? Math.max(1, Math.round(100 * D.reserve / D.size)) : 0;
        body = [h("div.kv", h("span.mute", "Drive"), h("span", h("b", D.name), " · ", facts(D)),
            h("span.mute", "Space"), h("span", D.used != null ? size(D.used) + " used, " + size(D.free) + " free" : "Checking…"),
            D.reserve ? [h("span.mute", "Kept for logs"), h("span", size(D.reserve) + ". Backups never use it, so logging always has room.")] : null),
          D.used == null ? null : h("div.pbar.stor" + (d.space === "full" ? ".bad" : d.space === "low" ? ".warn" : ""), { role: "progressbar", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100 },
            h("span", { style: "width:" + Math.min(pct, 100 - rpct) + "%" }), h("i"), rpct ? h("em", { style: "width:" + rpct + "%" }) : null),
          d.space === "full" ? h("div.notice.bad", h("b", "The drive is full. "), "New backups can't be saved without using the space kept for logs. Lower Backups to Keep, or free up space on the drive.")
            : d.space === "low" ? h("div.notice", h("b", "The drive is nearly full. "), "Lower Backups to Keep, or free up space on the drive.") : null,
          nowLine()];
      }
      const schedPanel = (S) => {
        if (!draft) draft = { every: S.every || "daily", days: (S.days || [0]).slice(), time: S.time || "", keep: S.keep || "" };
        const redraw = () => refresh();
        const seg = h("div.seg", [["daily", "Daily"], ["weekly", "Weekly"], ["custom", "Custom"]].map(([k, t]) =>
          h("button" + (draft.every === k ? ".on" : ""), { type: "button", onclick: () => { draft.every = k; if (k === "weekly") draft.days = draft.days.slice(0, 1); redraw(); } }, t)));
        const time = h("input", { type: "time", value: draft.time, "aria-label": "Time", style: "width:130px", onchange: (e) => { draft.time = e.target.value; } });
        const day = h("select", { "aria-label": "Day", onchange: (e) => { draft.days = [Number(e.target.value)]; } }, DAYS.map((n, i) => h("option", { value: i, selected: draft.days[0] === i }, n)));
        const picks = h("div.seg.days", DAYS.map((n, i) => h("button" + (draft.days.includes(i) ? ".on" : ""), { type: "button", "aria-pressed": String(draft.days.includes(i)),
          onclick: () => { draft.days = draft.days.includes(i) ? draft.days.filter((x) => x !== i) : draft.days.concat(i).sort(); redraw(); } }, n.slice(0, 3))));
        const keep = h("input", { type: "number", min: 1, max: 365, value: draft.keep, "aria-label": "Backups to keep", style: "width:90px", oninput: (e) => { draft.keep = e.target.value; }, onchange: (e) => { draft.keep = e.target.value; } });
        const save = async () => {
          errText = "";
          try { await api("/api/storage", { action: "schedule", on: true, every: draft.every, days: draft.every === "daily" ? [0, 1, 2, 3, 4, 5, 6] : draft.days, time: draft.time, keep: Number(draft.keep) }); draft = null; } catch (e) { errText = e.message; }
          refresh();
        };
        return panel("Scheduled Backups", null,
          qs(swBtn(!!S.on, () => post({ action: "schedule", on: !S.on })), "Back Up Automatically", "Save a backup of your settings on a schedule. Backups go " + (where[dest.backups] || where.builtin).replace(/^(on|in) /, "to ") + "."),
          S.on ? [h("label", "How Often"), seg,
            draft.every === "weekly" ? [h("label", "Day"), day] : draft.every === "custom" ? [h("label", "Days"), picks] : null,
            h("label", "Time"), time,
            h("label", "Backups to Keep"), h("div.row", keep, h("button", { onclick: save }, "Save")),
            h("p.hint", "Scheduled and manual backups both count toward this number. When there are more, the oldest are removed, and lowering it removes the extra ones as soon as you save."),
            S.next ? h("p.hint", "Next backup: " + when(S.next) + ".") : null] : null);
      };
      const keptPanel = (K) => {
        const list = K.list || [], R = K.restore, L = K.last;
        const restoreAsk = (b) => {
          const go = h("button.danger", { onclick: () => { hideBox(); post({ action: "restore", id: b.id }); } }, "Restore");
          showBox(h("h3", "Replace Your Settings?"),
            h("p", "Settings go back to the backup from ", h("b", when(b.at)), ". Anything changed since then is lost."),
            h("ul.warn",
              h("li", "Ports, safety, firewall, lists and device policies are replaced."),
              h("li", "Admin accounts and passwords stay as they are.")),
            h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
        };
        const removeAsk = (b) => {
          const go = h("button.danger", { onclick: () => { hideBox(); post({ action: "delete", id: b.id }); } }, "Remove");
          showBox(h("h3", "Remove This Backup?"),
            h("p", "The backup from ", h("b", when(b.at)), " is deleted from the gateway. Your current settings stay as they are."),
            h("p.hint", "Download it first if you might want it later."),
            h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
        };
        const status = R && R.state === "running" ? h("div.sect", h("b", spinner(), " Restoring the backup from " + when(R.from)), h("p.hint", "This page reloads when it's done."))
          : R && R.state === "done" ? h("div.notice.ok", h("b", "Restored. "), "Settings are back to the backup from " + when(R.from) + ".", h("div.row", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: () => post({ action: "restore_clear" }) }, "OK")))
          : R && R.state === "failed" ? h("div.notice.bad", h("b", "The restore didn't work. "), "Your settings weren't changed.",
              h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, R.error || "The gateway gave no reason."),
              h("div.row", { style: "margin-top:8px" }, h("button.small.quiet", { onclick: () => post({ action: "restore_clear" }) }, "OK")))
          : K.running ? h("div.sect", h("b", spinner(), " Backing up now"))
          : L && L.ok === false ? h("div.notice.bad", h("b", "The last backup failed. "), when(L.at) + ".",
              h("pre", { style: "white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0;font-size:var(--fs-small)" }, L.error || "The gateway gave no reason."))
          : K.missed ? h("div.notice", h("b", "A backup was missed. "), "The one planned for " + when(K.missed) + " didn't run.")
          : L ? h("p.hint", "Last backup " + when(L.at) + ", saved.") : null;
        const busy = K.running || (R && R.state === "running");
        return panel("Kept Backups", h("button.small", { disabled: busy, onclick: () => post({ action: "backup_now" }) }, "Back Up Now"), status,
          list.length ? h("div", list.map((b) => h("div.kv-row", { "data-key": b.id },
            h("span", h("span.nowrap", when(b.at)), h("br"), h("span.mute", h("span.nowrap", size(b.size)), " · ", h("span.nowrap", b.kind === "manual" ? "made by hand" : "scheduled"))),
            h("span.row", { style: "gap:6px;flex-wrap:wrap;justify-content:flex-end" },
              h("a.btn.small.quiet", { href: "/api/storage/backup?id=" + encodeURIComponent(b.id), download: b.id, perm: "admin" }, "Download"),
              h("button.small.quiet", { disabled: busy, onclick: () => restoreAsk(b) }, "Restore"),
              h("button.small.quiet", { disabled: busy, perm: "admin", onclick: () => removeAsk(b) }, "Remove")))))
            : h("p.empty", "No backups kept yet."));
      };
      const snapAsk = (sn) => {
        const go = h("button.danger", { id: "snap-restore-go", onclick: async () => {
          hideBox();
          snapMsg = ""; errText = "";
          try {
            const res = await change("/api/snapshots/restore", { id: sn.id });
            if (res) snapMsg = "Settings restored from the snapshot taken " + when(sn.timestamp) + ".";
          } catch (e) { if (e.message !== "redirect") errText = e.message; }
          refresh();
        } }, "Restore Snapshot");
        showBox(h("h3", "Restore This Snapshot?"),
          h("p", "Settings go back to the automatic snapshot from ", h("b", when(sn.timestamp)), " (" + (sn.reason || "settings change") + "). Anything changed since then is lost."),
          h("ul.warn",
            h("li", "Ports, safety, firewall, lists and device policies are replaced."),
            h("li", "Admin accounts and passwords stay as they are."),
            h("li", "A snapshot of the current settings is saved first, so you can undo this.")),
          h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), go));
      };
      const snapPanel = panel("Automatic Config Snapshots", h("span.mute", snaps.length + " of 10 kept"),
        h("p.hint", { style: "margin-top:0" }, "The gateway saves a snapshot of your settings by itself before important changes. The newest 10 are kept."),
        snapErr ? h("p.err", snapErr) : null,
        snapMsg ? h("p.notice.ok", { role: "status" }, snapMsg) : null,
        snaps.length ? h("div", { id: "snap-list" }, snaps.map((sn) => h("div.kv-row", { "data-key": sn.id },
          h("span", h("span.nowrap", when(sn.timestamp)), h("br"), h("span.mute", sn.reason || "settings change", " · ", h("span.nowrap", size(sn.size_bytes)))),
          h("span", h("button.small.quiet", { perm: "admin", onclick: () => snapAsk(sn) }, "Restore")))))
          : h("p.empty", "No automatic snapshots yet."));
      render(header("Settings · Storage and Backups", st), errText ? h("p.err", errText) : null,
        h("div.body.two",
          h("div.col", { "data-k": "stor-l" }, panel("External Storage", null, sw, body)),
          h("div.col", { "data-k": "stor-r" }, snapPanel, schedPanel(d.schedule || {}), keptPanel(d.backups || {}), panel("About External Storage", null,
            h("p.hint", "The gateway finds the drive by its ID, so it's the same drive after a restart, even on another port."),
            h("p.hint", "If the drive is unplugged or fails, the gateway keeps working and uses built-in storage until it's back.")))));
    });
  }

  function notifyPage() {
    let errText = "";
    let sel = null, draft = null, showEditor = false;
    every(5000, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/notify")]);
      statusBox(st);
      if (sel !== "new" && !d.dests.some((x) => x.id === sel)) { sel = d.dests.length ? d.dests[0].id : "new"; draft = null; }
      const saved = d.dests.find((x) => x.id === sel) || { id: "", name: "", url: "", events: ["new_device", "look", "settings", "update", "started"], secret_made: 0 };
      if (!draft) draft = { name: saved.name, url: saved.url, pin: saved.pin || "", events: saved.events.slice(), local_ok: !!saved.local_ok };
      const pick = (id) => { sel = id; draft = null; errText = ""; showEditor = true; refresh(); };
      const post = async (body) => {
        errText = "";
        try { const r = await api("/api/notify", body); return r; } catch (e) { errText = e.message; refresh(); return null; }
      };
      const secretBox = (sec) => copyNowBox("Copy the Signing Secret Now", "This is the only time the secret is shown. Paste it into the receiver, such as Home Assistant or your own script, so it can check each message.", sec);
      const dests = d.dests.map((x) => h("tr" + (x.id === sel ? ".on" : ""), { "data-key": x.id },
        h("td.nowrap", x.name), h("td.nowrap", hostOf(x.url)),
        h("td.nowrap" + (x.last_result === "delivered" ? ".ok" : x.last_result === "retrying" ? ".warn" : x.last_result ? ".bad" : ""),
          x.last_sent ? shortWhen(x.last_sent) + ", " + (x.last_result === "failed" ? "not delivered" : x.last_result) : "never"),
        h("td.num", h("button.small.quiet", { onclick: () => pick(x.id) }, "Edit"), " ",
          h("button.small.quiet", { onclick: async () => { if (await post({ action: "test", id: x.id })) refresh(); } }, "Send Test"))));
      const recent = d.recent.map((r) => {
        const [sum, det, full, count] = sendLines(r.what, d.events);
        const failed = r.error && r.result !== "delivered";
        const note = failed ? r.error : count;
        return h("div.send", { "data-key": "r" + r.seq },
          h("span.s-when", shortWhen(r.at)), h("span.s-sum", { title: full }, sum), sendResult(r),
          h("span.s-to", r.to), h("span.s-det" + (note ? ".short" : ""), { title: full }, det + (failed && count ? " (" + count + ")" : "")),
          note ? h("span.s-err", note) : null);
      });
      const name = h("input", { id: "nd-name", value: draft.name, style: "width:100%", oninput: (e) => { draft.name = e.target.value; } });
      const urlNote = h("div.hint.warn");
      const noteUrl = () => { urlNote.textContent = plainOverInternet(draft.url) ? "This address uses plain http:// and isn't on your home network. Anyone along the way can read these messages (device names and addresses). Use https:// if the receiver supports it." : ""; };
      const url = h("input", { id: "nd-url", value: draft.url, placeholder: "http://192.168.1.40:8797/foilgateway", style: "width:100%", oninput: (e) => { draft.url = e.target.value; noteUrl(); } });
      noteUrl();
      const localOk = h("label.check", h("input", { type: "checkbox", checked: draft.local_ok, onchange: (e) => { draft.local_ok = e.target.checked; } }), " Send to an address on this gateway or link-local (127.x, localhost, 169.254.x, fe80::)");
      const pin = h("input", { id: "nd-pin", value: draft.pin, placeholder: "Optional", spellcheck: "false", style: "width:100%", oninput: (e) => { draft.pin = e.target.value; } });
      const evs = d.events.map((ev) => {
        const [label, hint] = EVENT_TEXT[ev.id] || [ev.title, ""];
        const box = h("input", { type: "checkbox", checked: draft.events.includes(ev.id), onchange: (e) => {
          draft.events = draft.events.filter((x) => x !== ev.id);
          if (e.target.checked) draft.events.push(ev.id);
        } });
        return [h("label.check", box, " " + label), hint ? h("div.hint", { style: "margin:-4px 0 4px 26px" }, hint) : null];
      });
      const isNew = sel === "new";
      const save = async () => {
        const r = await post({ action: "save", id: saved.id, name: draft.name, url: draft.url, pin: draft.pin, events: draft.events, local_ok: draft.local_ok });
        if (!r) return;
        if (isNew) { sel = (r.dests.find((x) => x.name.toLowerCase() === draft.name.trim().toLowerCase()) || {}).id || null; draft = null; secretBox(r.secret); }
        else { draft = null; refresh(); }
      };
      render(
        header("Settings · Notifications", st), pendingNote(st), errText ? h("p.err", errText) : null,
        h("div.body.two",
          h("div.col", { "data-k": "notify-l" },
            panel("Where Notifications Go", h("button", { onclick: () => pick("new") }, "Add Destination"),
              table(["Name", "Address", "Last sent", "#"], dests, "No destinations yet."),
              h("p.hint", "When something happens, the gateway sends it to each address straight away as a short JSON message. New devices, needs-a-look and blocked messages go once per device every 5 minutes; the rest of those 5 minutes arrive as one message with a count. Sign-ins are sent only when you tick Sign-ins. If an address can't be reached, the gateway tries again for 10 minutes. Email comes in a later version.")),
            grow(panel("Recent Sends", null, recent.length ? h("div.sends", recent) : h("p.empty", "Nothing sent yet.")))),
          h("div.col", { "data-k": "notify-r" },
            grow(panel(isNew ? "New Destination" : "Destination: " + saved.name, null,
              h("label", { for: "nd-name" }, "Name"), name,
              h("label", { for: "nd-url" }, "Address"), url, urlNote, localOk,
              h("label", { for: "nd-pin" }, "Certificate fingerprint"), pin,
              h("p.hint", "Only for an https:// address whose receiver uses its own self-made certificate, such as a home server. Paste the SHA-256 fingerprint the receiver shows, with or without colons. The gateway then sends only to that certificate. Leave empty to use the usual public certificates."),
              h("label", "Signing secret"),
              h("div.row", isNew ? h("span.mute", "Made when you save") : [h("span.mute", "Set " + dayOf(saved.secret_made)),
                h("button.small.quiet", { onclick: () => ask("Make a New Secret?", "The old secret stops working at once. Messages are rejected until the receiver has the new one.", "Make New Secret", async () => { const r = await post({ action: "new_secret", id: saved.id }); if (r) secretBox(r.secret); }) }, "New Secret")]),
              h("p.hint", "Each message is signed with this secret so the receiver can tell it came from this gateway."),
              h("label", "Send these"), evs,
              h("div.row", { style: "margin-top:14px;justify-content:flex-end" },
                isNew ? null : h("button.danger", { onclick: () => ask("Remove " + saved.name + "?", "Nothing more is sent to this address.", "Remove", async () => { if (await post({ action: "remove", id: saved.id })) { sel = null; draft = null; refresh(); } }) }, "Remove"),
                h("button.quiet", { onclick: () => { if (isNew) sel = null; draft = null; errText = ""; refresh(); } }, "Cancel"),
                h("button", { onclick: save }, "Save")))))));
      if (showEditor) { showEditor = false; const ed = document.querySelector('[data-k="notify-r"]'); if (ed && ed.getBoundingClientRect().top > window.innerHeight - 80) ed.scrollIntoView({ behavior: "smooth", block: "start" }); }
    });
  }
