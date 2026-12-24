  function copyNowBox(title, text, value) {
    const input = h("textarea.copyval", { readonly: true, rows: 1, spellcheck: false }, value);
    const copy = h("button", { onclick: () => copyText(input, copy) }, "Copy");
    showBox(h("h3", title), h("p", text), h("div.row", input, copy), h("div.acts", h("button", { onclick: () => { hideBox(); refresh(); } }, "Done")));
    const fit = () => { input.style.height = "auto"; input.style.height = input.scrollHeight + 2 + "px"; };
    fit();
    new ResizeObserver(fit).observe(overlay.firstChild);
    input.focus(); input.select();
  }
  function keyBox(key) {
    copyNowBox("Copy the Key Now", "This is the only time the whole key is shown. Paste it where the API will be used, such as Home Assistant or your own script.", key);
  }
  function usersPage() {
    let errText = "";
    every(5000, async () => {
      const [st, d] = await Promise.all([api("/api/status"), api("/api/users")]);
      statusBox(st);
      const users = d.users.map((u) => h("tr", { "data-key": u.name },
        h("td", u.name, u.name === d.me ? [" ", h("span.mute", "(you)")] : null),
        h("td", h("span.pill." + (u.role === "admin" ? "trusted" : "normal"), u.role === "admin" ? "Admin" : "Custom")),
        h("td", u.web ? yesMark() : noMark()), h("td", u.api ? yesMark() : noMark()),
        h("td.num", h("button.small.quiet", { onclick: () => userEdit(d, u) }, "Edit"),
          u.name === d.me ? null : [" ", h("button.small.danger", { onclick: () => ask("Remove " + u.name + "?", "Their sign-ins end and their API key stops working at once.", "Remove", () => userPost({ action: "remove", name: u.name })) }, "Remove")])));
      const sessions = d.sessions.map((x) => h("tr", { "data-key": x.id },
        h("td", x.user), h("td", x.ip), h("td", when(x.started)),
        h("td.num", h("button.small.quiet", { onclick: () => userPost({ action: "end_session", id: x.id }) }, "Sign out"))));
      const keys = d.users.filter((u) => u.has_key).map((u) => h("tr", { "data-key": u.name },
        h("td", u.name), h("td", u.key_hint), h("td", u.key_used ? when(u.key_used) : "never"), h("td", u.key_from || h("span.mute", "-")),
        h("td.num", h("button.small.danger", { onclick: () => ask("Revoke the key for " + u.name + "?", "Anything using this key stops working at once.", "Revoke", () => userPost({ action: "revoke_key", name: u.name })) }, "Revoke"))));
      render(
        header("Settings · Users", st), pendingNote(st), errText ? h("p.err", errText) : null,
        h("div.body.two",
          h("div.col", { "data-k": "users-l" },
            panel("Users", h("button", { onclick: () => userEdit(d, null) }, "Add User"),
              table(["Name", "Type", "Web", "API", "#"], users, "No users."),
              h("p.hint", "Admins can do everything. Custom users can only do what you tick for them. Each user can sign in on this page, use the API with a key, or both.")),
            grow(panel("Your Password", null,
              h("p.hint", "Changing it asks for your current password and the new one twice, and signs you out everywhere else."),
              h("div.row", h("button", { onclick: () => passwordBox() }, "Change Your Password"))))),
          h("div.col", { "data-k": "users-r" },
            panel("Signed In", null, table(["User", "From", "Since", "#"], sessions, "Nobody is signed in.")),
            grow(panel("API Keys", null,
              table(["User", "Key", "Last used", "From", "#"], keys, "No API keys yet. Edit a user and turn on Use the API with a key."),
              h("p.hint", "Every key has the same access: it can read everything and change protection settings, but never users, keys, passwords, certificates, backups, updates, restart or setup. A key works until it's revoked or its user is removed. Send it in the Authorization header as ", h("b", "Bearer fgk_…")),
              h("div.row", { style: "margin-top:8px" }, h("a.btn.quiet", { href: "/settings/api" }, "Open the API Reference")))))));
      async function userPost(body) {
        errText = "";
        try { await api("/api/users", body); refresh(); return true; }
        catch (e) { errText = e.message; refresh(); return false; }
      }
    });
  }
  function userEdit(d, u) {
    const isNew = !u;
    u = u || { name: "", role: "custom", perms: [], web: false, api: true, has_password: false, has_key: false };
    let role = u.role;
    const err = h("p.err");
    const name = h("input", { id: "ue-name", value: u.name, autocomplete: "off" });
    const web = h("input", { type: "checkbox", checked: u.web });
    const apiOn = h("input", { type: "checkbox", checked: u.api });
    const pw = h("input", { id: "ue-pw", type: "password", autocomplete: "new-password", placeholder: u.has_password ? "Leave empty to keep the current one" : "10 or more characters", disabled: !u.web });
    const pwWrap = h("div", { hidden: getLayout() === "v3" && !u.web }, h("label", { for: "ue-pw" }, "Password (for signing in on this page)"), pw);
    web.addEventListener("change", () => { pw.disabled = !web.checked; if (getLayout() === "v3") pwWrap.hidden = !web.checked; });
    const segBtn = (k, t) => h("button" + (role === k ? ".on.isOn" : ""), { type: "button", "data-role": k, onclick: (e) => {
      role = k;
      seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b === e.currentTarget));
      seg.querySelectorAll("button").forEach((b) => b.classList.toggle("isOn", b === e.currentTarget));
      lockViews();
    } }, t);
    const seg = h("div.seg", segBtn("admin", "Admin"), segBtn("custom", "Custom"));
    const chk = (p) => h("label.check", h("input", { type: "checkbox", value: p.id, checked: u.perms.includes(p.id), disabled: role === "admin" }), " " + p.label);
    const group = (g) => [h("h4", g), d.perms.filter((p) => p.group === g).map(chk)];
    const permBox = h("div", group("Monitoring"), group("Actions"));
    const lockViews = () => {
      const box = (id) => permBox.querySelector('input[value="' + id + '"]');
      if (getLayout() === "v3") permBox.hidden = role === "admin";
      permBox.querySelectorAll("input").forEach((i) => { i.disabled = role === "admin"; i.parentNode.title = ""; });
      if (role === "admin") return;
      (d.implies || []).forEach(([a, v]) => {
        const ai = box(a), vi = box(v);
        if (ai && vi && ai.checked) { vi.checked = true; vi.disabled = true; vi.parentNode.title = "Needed by another ticked permission"; }
      });
    };
    permBox.addEventListener("change", lockViews);
    lockViews();
    const keyLine = isNew ? h("div.row", h("span.mute", "A key is made when you save."))
      : h("div.row", h("span.mute", u.has_key ? u.key_hint + ", made " + dayOf(u.key_made) : "No key yet"));
    const keyAsk = (text, label, go) => {
      const back = () => keyBtns.replaceChildren(...keyBtnKids());
      keyBtns.replaceChildren(h("span.notice", text), h("button.small.quiet", { type: "button", onclick: back }, "Cancel"),
        h("button.small.danger", { type: "button", onclick: async () => { err.textContent = ""; try { await go(); } catch (e) { err.textContent = e.message; back(); } } }, label));
    };
    const keyBtnKids = () => [
      h("button.small.quiet", { type: "button", onclick: () => keyAsk(u.has_key ? "Replace " + u.name + "'s key? Anything using the old key stops working now." : "Make a key for " + u.name + "?", u.has_key ? "Replace Key" : "Make Key",
        async () => { const r = await api("/api/users", { action: "new_key", name: u.name }); keyBox(r.key); }) }, "New Key"),
      u.has_key ? h("button.small.danger", { type: "button", onclick: () => keyAsk("Revoke the key for " + u.name + "? Anything using this key stops working at once.", "Revoke",
        async () => { await api("/api/users", { action: "revoke_key", name: u.name }); hideBox(); refresh(); }) }, "Revoke") : null].filter(Boolean);
    const keyBtns = isNew ? null : h("div.row", { style: "margin-top:6px" }, keyBtnKids());
    const save = h("button", { onclick: async () => {
      err.textContent = "";
      const perms = [...permBox.querySelectorAll("input:checked")].map((i) => i.value);
      const body = { action: "save", old_name: isNew ? "" : u.name, name: name.value.trim(), role, perms: role === "admin" ? [] : perms, web: web.checked, api: apiOn.checked, password: web.checked ? pw.value : "" };
      try {
        await api("/api/users", body);
        if (isNew && apiOn.checked) { const r = await api("/api/users", { action: "new_key", name: body.name }); keyBox(r.key); return; }
        hideBox(); refresh();
      } catch (e) { err.textContent = e.message; }
    } }, "Save");
    showBox(h("h3", isNew ? "Add User" : "Edit User: " + u.name),
      h("div.grid2",
        h("div",
          h("h4", "Who"), h("label", { for: "ue-name" }, "Name"), name,
          h("label", "Type"), seg,
          h("h4", "How This User Gets In"),
          h("label.check", web, " Sign in on this page"), h("label.check", apiOn, " Use the API with a key"),
          pwWrap,
          h("label", "API key"), keyLine, keyBtns),
        permBox),
      h("p.hint", "Firewall mode, ports, settings, updates, backup, certificates and users stay with admins."),
      err,
      h("div.acts", h("button.quiet", { onclick: hideBox }, "Cancel"), save));
    overlay.firstChild.classList.add("wide");
  }

  const EVENT_TEXT = {
    new_device: ["New device on the network", "A device that hasn't been seen before."],
    look: ["Needs a look", "Alerts the gateway thinks you should check: threats, scans, bursts."],
    blocked: ["Blocked connections", "Every stopped connection. This can be many per minute."],
    audit: ["Audit (would have been blocked)", ""],
    settings: ["Settings changed", "Who changed what, and whether it was kept."],
    update: ["Update available", ""],
    started: ["Gateway started", "After a restart or power loss."],
    signins: ["Sign-ins", "Each successful sign-in on the settings page, with who and from where. Off unless ticked."],
  };
  function plainOverInternet(u) {
    const m = /^http:\/\/(\[[^\]]*\]|[^/:?#]*)/i.exec((u || "").trim());
    if (!m || !m[1]) return false;
    const host = m[1].replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
    const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
    if (v4) {
      const [a, b] = [+v4[1], +v4[2]];
      return !(a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
    }
    if (host.includes(":")) return !(/^(fc|fd|fe8|fe9|fea|feb)/.test(host) || host === "::1");
    if (!host.includes(".")) return false;
    return !/\.(local|lan|home\.arpa|internal|localhost)$/.test(host);
  }
  const shortWhen = (t) => {
    if (!t) return "never";
    const today = local(Math.floor(Date.now() / 1000)).toISOString().slice(0, 10);
    return local(t).toISOString().slice(0, 10) === today ? fmtTime(local(t)) : when(t);
  };

  const hostOf = (u) => { try { return new URL(u).host; } catch (e) { return u; } };
  function sendResult(r) {
    const cell = (cls, word) => h("span.s-res." + cls, word);
    if (r.result === "delivered") return r.tries > 1 ? cell("warn", "Retried, delivered " + shortWhen(r.done_at)) : cell("ok", "Delivered");
    if (r.result === "retrying") return cell("warn", "Retrying", r.error);
    if (r.result === "failed") return cell("bad", "Not delivered", r.error);
    return cell("bad", "Dropped", r.error);
  }
  function sendLines(what, events) {
    const full = shortIp6(what);
    const ev = (events || []).find((e) => full.startsWith(e.title + ": ")) || null;
    if (!ev) return [full, "", full];
    let rest = full.slice(ev.title.length + 2), sum = ev.title, more = "";
    const grouped = rest.match(/^(\d+) more like this in 5 minutes\. Latest: ([\s\S]*)$/);
    if (grouped) { more = (Number(grouped[1]) + 1) + " in 5 min"; rest = grouped[2]; }
    let who = "", det = rest;
    const blocked = ev.id === "blocked" && rest.match(/^(.+?) to (.+): ([^:]+)$/);
    const look = !blocked && rest.match(/^([^:]+): ([\s\S]+)$/);
    if (blocked) { who = blocked[1]; det = "To " + blocked[2] + ": " + blocked[3]; }
    else if (look && (ev.id === "look" || ev.id === "new_device")) { who = look[1]; det = look[2]; }
    det = det
      .replace(/^TCP attempts (to|from) (\d+) different addresses on port (\d+) were refused or unanswered within 60 seconds \(.*\)\.?$/, (m, dir, n, port) => dir === "to" ? "Tried port " + port + " on " + n + " addresses in 60 seconds; none answered" : n + " addresses tried port " + port + " in 60 seconds; none answered")
      .replace(/^too many new connections (to|from) (.+) to check one by one \((\d+) at once, possibly a scan\)\.?$/, (m, dir, remote, n) => n + " new connections " + dir + " " + remote + " at once, possibly a scan")
      .replace(/^(\d+) distinct TCP destination ports (to|from) (.+) in 60 seconds\.?$/, (m, n, dir, remote) => n + " different TCP ports " + dir + " " + remote + " in 60 seconds")
      .replace(/^(\d+) TCP attempts (to|from) (.+) were refused or had no SYN-ACK within 10 seconds\.?$/, (m, n, dir, remote) => n + " TCP attempts " + dir + " " + remote + " got no answer in 10 seconds");
    const nb = (t) => t.replace(/-/g, "\u2011");
    return [nb(sum + (who ? ": " + who : "")), nb(det), full, more];
  }
  function shortIp6(text) {
    return String(text || "").replace(/\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}\b/gi, (a) => {
      const g = a.split(":").map((x) => x.replace(/^0+(?=.)/, "").toLowerCase());
      let best = -1, len = 0;
      for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && g[j] === "0") j++; if (j - i > len && j - i > 1) { best = i; len = j - i; } }
      if (best < 0) return g.join(":");
      return g.slice(0, best).join(":") + "::" + g.slice(best + len).join(":");
    });
  }
