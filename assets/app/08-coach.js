  function coachPage(d) {
    const answers = {};
    const dismissed = new Set((d.dismissed || []));
    const box = h("div.body.two");
    const startBtn = () => h("button", { onclick: () => runWizard().catch((e) => { if (e.message !== "redirect") showBox(h("h3", "Best Practices didn't start"), h("p", e.message), h("div.acts", h("button", { onclick: hideBox }, "OK"))); }) }, "Start Best Practices Check");
    const landing = () => {
      box.replaceChildren(
        h("div.col", { "data-k": "coach-land" },
          panel("Best Practices", h("span.pill", d.preset_chip || "Custom"),
            h("p", "Answer a few questions to get the best practices that match your answers. You can then make those changes or skip them."),
            h("div.row", { style: "margin-top:12px" }, startBtn()))),
        h("div.col", { "data-k": "coach-side" },
          panel("Why This Helps", null,
            h("p.hint", "Questions your settings already answer are skipped. Recommendations follow your current Normal, FortNox, or Custom level."))));
    };
    const explainQ = (q) => q.explain || q.hint || "";
    async function fetchCoach() {
      return api("/api/coach", { answers });
    }
    async function runWizard() {
      let data = await api("/api/coach");
      d.questions = data.questions || [];
      d.preset_chip = data.preset_chip || d.preset_chip;
      const qs = (d.questions || []).filter((q) => !q.skip);
      let i = 0;
      const step = async () => {
        if (i >= qs.length) return showResults();
        const q = qs[i];
        const body = h("div.dlg.coach-wiz");
        body.replaceChildren(
          h("h3", "Best Practices · " + (i + 1) + " of " + qs.length),
          h("p.mute", "Level: " + (d.preset_chip || "Custom")),
          h("b.coach-q", q.text),
          h("p.coach-explain", explainQ(q)),
          h("div.acts.coach-acts",
            h("button.quiet", { onclick: () => { hideBox(); } }, "Cancel"),
            h("button.quiet", { onclick: () => { answers[q.id] = false; i++; step(); } }, "No"),
            h("button", { onclick: () => { answers[q.id] = true; i++; step(); } }, "Yes")));
        showBox(body);
      };
      const showResults = async () => {
        const r = await fetchCoach();
        let list = (r.suggestions || []).filter((s) => !dismissed.has(s.id));
        const body = h("div.dlg.coach-wiz");
        const redraw = () => {
          const cards = list.map((s) => h("div.qs.coach-card",
            h("div", h("b", s.title), h("p", s.why),
              s.placement_block ? h("p.notice", s.placement_block) : null,
              s.risky && !s.placement_block ? h("p.hint", undoHint(d.status && d.status.rollback_secs)) : null),
            h("div.stack",
              s.placement_block
                ? h("button.quiet", { disabled: true }, "Not Available For Your Placement")
                : h("button", { onclick: () => change("/api/coach", { accept: s.id, answers }).then((res) => { if (!res) return; list = list.filter((x) => x.id !== s.id); if (overlay.hidden && list.length) showBox(body); redraw(); }) }, "Apply"),
              h("button.quiet", { onclick: (ev) => api("/api/coach", { dismiss: s.id, answers }).then(() => { dismissed.add(s.id); list = list.filter((x) => x.id !== s.id); redraw(); }, (e) => { ev.target.replaceWith(h("p.notice", "Skip didn't save: " + e.message)); }) }, "Skip"))));
          body.replaceChildren(
            h("h3", "Suggested Changes"),
            h("p.hint", list.length
              ? ("Based on " + (d.preset_chip || "Custom") + " and your answers. Nothing is on until you Apply one item.")
              : "All good, nothing to do."),
            list.length ? h("div.scroll", { style: "max-height:50vh" }, cards) : h("p.empty.padded", "All good, nothing to do."),
            h("div.acts.coach-acts",
              h("button.quiet", { onclick: () => { hideBox(); landing(); } }, "Done")));
        };
        showBox(body);
        redraw();
      };
      step();
    }
    landing();
    return box;
  }

