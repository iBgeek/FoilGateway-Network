#!/usr/bin/env python3
"""Regenerate assets/help FULL/bundle/index/manual.html from chapter .md files.
Meta / version_note is plain "Version <Cargo.toml version>" (never "Help for … behavior").
"""
from pathlib import Path
import re, json, html

ROOT = Path(__file__).resolve().parents[1]
help_dir = ROOT / "assets/help"

CHAPTERS = [
    ("getting-started", "Getting Started", "01-getting-started.md"),
    ("setup-gateway-only", "Setup: Gateway Only", "02a-setup-gateway-only.md"),
    ("setup-gateway-dns", "Setup: Gateway + DNS", "02b-setup-gateway-dns.md"),
    ("setup-router-isp-dns", "Setup: Router + DHCP (ISP DNS)", "02c-setup-router-isp-dns.md"),
    ("setup-router-custom-dns", "Setup: Router + DHCP (Custom DNS)", "02d-setup-router-custom-dns.md"),
    ("setup-all-in-one", "Setup: All-in-One", "02e-setup-all-in-one.md"),
    ("setup-external-dhcp", "Setup: External DHCP", "02f-setup-external-dhcp.md"),
    ("changing-setup", "Changing Your Setup Later", "02g-changing-setup.md"),
    ("dashboard-devices", "Dashboard, Devices & Log", "02h-dashboard-devices.md"),
    ("protection", "Firewall & Protection", "03-protection.md"),
    ("ports", "Ports", "04-ports.md"),
    ("router", "Router & DHCP", "04a-router.md"),
    ("dns", "DNS Server", "04b-dns.md"),
    ("settings", "Settings", "05-settings.md"),
    ("breaks", "If Something Breaks", "06-if-something-breaks.md"),
    ("limits", "Limits", "07-limits.md"),
    ("about", "About", "08-about.md"),
    ("glossary", "Glossary", "99-glossary.md"),
]

def cargo_version() -> str:
    for line in (ROOT / "Cargo.toml").read_text().splitlines():
        if line.startswith("version"):
            return line.split('"')[1]
    raise SystemExit("no version in Cargo.toml")

def search_text(md: str) -> str:
    s = re.sub(r"^#+\s*", "", md, flags=re.M)
    s = s.replace("**", "").replace("*", "").replace("`", "")
    return re.sub(r"\s+", " ", s).strip().lower()

def inline(s: str) -> str:
    parts = []
    last = 0
    for m in re.finditer(r"\[([^\]]+)\]\(([^)]+)\)", s):
        parts.append(html.escape(s[last:m.start()]))
        label = html.escape(m.group(1))
        href = html.escape(m.group(2), quote=True)
        parts.append(f'<a href="{href}">{label}</a>')
        last = m.end()
    parts.append(html.escape(s[last:]))
    s = "".join(parts)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return s

def md_to_html(md: str) -> str:
    lines = md.splitlines()
    out = []
    i = 0
    in_code = False
    code_buf = []
    list_type = None
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            if in_code:
                out.append('<pre class="help-pre"><code>' + html.escape("\n".join(code_buf)) + "</code></pre>")
                code_buf = []
                in_code = False
            else:
                if list_type:
                    out.append(f"</{list_type}>")
                    list_type = None
                in_code = True
            i += 1
            continue
        if in_code:
            code_buf.append(line)
            i += 1
            continue
        if not line.strip():
            if list_type:
                out.append(f"</{list_type}>")
                list_type = None
            i += 1
            continue
        m = re.match(r"^(#{1,3})\s+(.*)$", line)
        if m:
            if list_type:
                out.append(f"</{list_type}>")
                list_type = None
            lvl = len(m.group(1))
            out.append(f"<h{lvl}>{inline(m.group(2).strip())}</h{lvl}>")
            i += 1
            continue
        m = re.match(r"^(\d+)\.\s+(.*)$", line)
        if m:
            if list_type != "ol":
                if list_type:
                    out.append(f"</{list_type}>")
                out.append("<ol>")
                list_type = "ol"
            out.append(f"<li>{inline(m.group(2))}")
            j = i + 1
            nested = []
            while j < len(lines) and re.match(r"^\s{2,}[-*]\s+", lines[j]):
                nested.append(re.match(r"^\s{2,}[-*]\s+(.*)$", lines[j]).group(1))
                j += 1
            if nested:
                out.append("<ul>")
                for n in nested:
                    out.append(f"<li>{inline(n)}</li>")
                out.append("</ul>")
                i = j
            else:
                i += 1
            out.append("</li>")
            continue
        m = re.match(r"^[-*]\s+(.*)$", line)
        if m:
            if list_type != "ul":
                if list_type:
                    out.append(f"</{list_type}>")
                out.append("<ul>")
                list_type = "ul"
            out.append(f"<li>{inline(m.group(1))}")
            j = i + 1
            nested = []
            while j < len(lines) and re.match(r"^\s{2,}[-*]\s+", lines[j]):
                nested.append(re.match(r"^\s{2,}[-*]\s+(.*)$", lines[j]).group(1))
                j += 1
            if nested:
                out.append("<ul>")
                for n in nested:
                    out.append(f"<li>{inline(n)}</li>")
                out.append("</ul>")
                i = j
            else:
                i += 1
            out.append("</li>")
            continue
        if list_type:
            out.append(f"</{list_type}>")
            list_type = None
        out.append(f"<p>{inline(line)}</p>")
        i += 1
    if list_type:
        out.append(f"</{list_type}>")
    if in_code:
        out.append('<pre class="help-pre"><code>' + html.escape("\n".join(code_buf)) + "</code></pre>")
    return "\n".join(out)

def main():
    ver = cargo_version()
    note = f"Version {ver}"
    parts = [help_dir.joinpath(f).read_text().rstrip() + "\n" for _, _, f in CHAPTERS]
    help_dir.joinpath("FULL.md").write_text("\n\n".join(parts) + "\n")
    chapters = []
    index_chapters = []
    manual_pages = []
    for cid, title, fname in CHAPTERS:
        md = help_dir.joinpath(fname).read_text()
        st = search_text(md)
        chapters.append({"id": cid, "title": title, "file": fname, "markdown": md, "search": st})
        index_chapters.append({"id": cid, "title": title, "file": fname})
        manual_pages.append({"id": cid, "title": title, "search": st, "html": md_to_html(md)})
    help_dir.joinpath("bundle.json").write_text(json.dumps({
        "product": "FoilGateway Network",
        "copyright": "Copyright (C) 2026 iBGeek",
        "version_note": note,
        "chapters": chapters,
    }, ensure_ascii=False, indent=2) + "\n")
    help_dir.joinpath("index.json").write_text(json.dumps({
        "copyright": "Copyright (C) 2026 iBGeek",
        "chapters": index_chapters,
    }, ensure_ascii=False, indent=2) + "\n")

    pages_json = json.dumps(manual_pages, ensure_ascii=False).replace("</", r"<\/")
    first_html = manual_pages[0]["html"]
    first_tabs = "".join(
        f'<button type="button" class="help-tab{" on" if i == 0 else ""}" data-id="{p["id"]}" role="tab" aria-selected="{"true" if i == 0 else "false"}">{html.escape(p["title"])}</button>'
        for i, p in enumerate(manual_pages)
    )

    manual = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>FoilGateway Network - Help Manual</title><style>
:root {{ --bg:#050b14; --panel:#091320; --card:#0b1724; --line:#16304a; --text:#d5dde6; --text-2:#c4ced8; --strong:#f3f6f8; --dim:#a7b4c1; --link:#7fc4ff; --accent:#38bdf8; --warn-strong:#fde68a; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.55 "Segoe UI", system-ui, sans-serif; }}
.wrap {{ max-width:1180px; margin:0 auto; padding:20px 18px 28px; min-height:100vh; display:flex; flex-direction:column; }}
.top {{ margin-bottom:10px; }}
.top h1 {{ margin:0 0 4px; color:var(--strong); font-size:1.35rem; }}
.meta {{ margin:0; color:var(--dim); font-size:.88rem; }}
.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:14px; display:flex; flex-direction:column; flex:1 1 auto; min-height:0; }}
.help-tools {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; justify-content:space-between; }}
.help-tools h2 {{ margin:0; color:var(--strong); font-size:1rem; }}
.help-tools input[type=search] {{ flex:0 1 280px; min-width:180px; padding:7px 10px; border-radius:8px; border:1px solid var(--line); background:var(--card); color:var(--strong); font:inherit; font-size:.92rem; }}
.help-tools input[type=search]:focus {{ outline:1px solid var(--accent); }}
.help-layout {{ display:grid; grid-template-columns:max-content minmax(0, 1fr); gap:12px; margin-top:10px; flex:1 1 auto; min-height:0; }}
.help-tabs {{ display:flex; flex-direction:column; gap:4px; min-width:190px; }}
button.help-tab {{ width:100%; text-align:left; background:var(--card); border:1px solid var(--line); color:var(--text-2); border-radius:8px; padding:8px 11px; cursor:pointer; font:inherit; line-height:1.3; white-space:nowrap; }}
button.help-tab:hover {{ color:var(--strong); background:#0c2238; }}
button.help-tab.on {{ color:var(--strong); border-color:var(--accent); background:#0c2238; }}
.help-scroll {{ min-height:0; overflow:auto; border:1px solid var(--line); border-radius:8px; background:var(--card); padding:16px 20px 24px; }}
.help-article {{ color:var(--text-2); line-height:1.58; max-width:820px; }}
.help-article h1 {{ margin:0 0 10px; font-size:1.35rem; color:var(--strong); }}
.help-article h2 {{ margin:20px 0 8px; font-size:1.08rem; color:var(--strong); }}
.help-article h3 {{ margin:14px 0 6px; font-size:.98rem; color:var(--strong); }}
.help-article p, .help-article li {{ margin:0 0 8px; overflow-wrap:break-word; }}
.help-article ul, .help-article ol {{ margin:0 0 10px; padding-left:1.35em; }}
.help-article a {{ color:var(--link); }}
.help-article code {{ background:#10243a; padding:1px 5px; border-radius:4px; font-size:.92em; }}
.help-pre {{ background:#07111c; border:1px solid var(--line); border-radius:8px; padding:10px 12px; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere; color:var(--text-2); font-size:.9rem; line-height:1.45; margin:0 0 10px; }}
.help-table {{ width:100%; border-collapse:collapse; margin:8px 0 12px; display:block; overflow-x:auto; }}
.help-table th, .help-table td {{ text-align:left; padding:5px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
.help-table th {{ color:var(--strong); }}
.empty {{ color:var(--dim); margin:6px 0; }}
mark.help-hit {{ background:#5a4214; color:var(--warn-strong); padding:0 2px; border-radius:3px; }}
.pager {{ display:flex; justify-content:space-between; gap:10px; margin-top:22px; padding-top:12px; border-top:1px solid var(--line); }}
.pager button {{ background:var(--panel); border:1px solid var(--line); color:var(--text-2); border-radius:8px; padding:7px 12px; cursor:pointer; font:inherit; font-size:.9rem; }}
.pager button:hover {{ color:var(--strong); border-color:var(--accent); background:#0c2238; }}
@media (max-width: 860px) {{
  .wrap {{ padding:12px 10px 20px; }}
  .help-layout {{ grid-template-columns:minmax(0, 1fr); }}
  .help-tabs {{ flex-direction:row; flex-wrap:wrap; min-width:0; }}
  button.help-tab {{ width:auto; flex:1 1 auto; text-align:center; padding:7px 10px; font-size:.9rem; }}
  .help-scroll {{ padding:12px 14px 20px; }}
}}
</style></head><body><div class="wrap">
  <div class="top">
    <h1>FoilGateway Network · Help</h1>
    <p class="meta">Copyright (C) 2026 iBGeek · {html.escape(note)}</p>
  </div>
  <section class="panel">
    <div class="help-tools">
      <h2>Help</h2>
      <input id="help-q" type="search" placeholder="Search Help" aria-label="Search Help">
    </div>
    <div class="help-layout">
      <div class="help-tabs" id="help-tabs" role="tablist">{first_tabs}</div>
      <div class="help-scroll" id="help-scroll">
        <article class="help-article" id="help-body">{first_html}</article>
        <div class="pager" id="help-pager"></div>
      </div>
    </div>
  </section>
</div>
<script>
(function(){{
  const PAGES = {pages_json};
  const tabsEl = document.getElementById("help-tabs");
  const bodyEl = document.getElementById("help-body");
  const scrollEl = document.getElementById("help-scroll");
  const pagerEl = document.getElementById("help-pager");
  const qEl = document.getElementById("help-q");
  let activeId = (location.hash || "").replace(/^#/, "") || PAGES[0].id;
  if (!PAGES.some(p => p.id === activeId)) activeId = PAGES[0].id;

  function highlight(htmlStr, q) {{
    if (!q) return htmlStr;
    const esc = q.replace(/[.*+?^${{}}()|[\\]\\\\]/g, "\\\\$&");
    try {{
      return htmlStr.replace(/(<[^>]+>)|([^<]+)/g, (m, tag, text) => {{
        if (tag) return tag;
        const re = new RegExp("(" + esc + ")", "ig");
        return text.split(/(&(?:[a-z]+|#\\d+);)/i).map((part, i) => i % 2 ? part : part.replace(re, '<mark class="help-hit">$1</mark>')).join("");
      }});
    }} catch (e) {{ return htmlStr; }}
  }}

  function render() {{
    const q = qEl.value.trim().toLowerCase();
    const matches = !q ? PAGES : PAGES.filter(p => (p.title + " " + p.search).toLowerCase().includes(q));
    let cur = matches.find(p => p.id === activeId) || matches[0] || null;
    if (cur) activeId = cur.id;
    tabsEl.innerHTML = "";
    if (!matches.length) {{
      const p = document.createElement("p");
      p.className = "empty";
      p.textContent = "No matches.";
      tabsEl.appendChild(p);
      bodyEl.innerHTML = '<p class="empty">No matches.</p>';
      pagerEl.innerHTML = "";
      return;
    }}
    matches.forEach(p => {{
      const b = document.createElement("button");
      b.type = "button";
      b.className = "help-tab" + (p.id === activeId ? " on" : "");
      b.setAttribute("role", "tab");
      b.setAttribute("aria-selected", String(p.id === activeId));
      b.textContent = p.title;
      b.onclick = () => {{ activeId = p.id; history.replaceState(null, "", "#" + p.id); render(); scrollEl.scrollTop = 0; window.scrollTo(0, 0); }};
      tabsEl.appendChild(b);
    }});
    bodyEl.innerHTML = highlight(cur.html, q);
    const idx = matches.findIndex(p => p.id === activeId);
    pagerEl.innerHTML = "";
    const prev = idx > 0 ? matches[idx - 1] : null;
    const next = idx >= 0 && idx < matches.length - 1 ? matches[idx + 1] : null;
    if (prev) {{
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = "← " + prev.title;
      b.onclick = () => {{ activeId = prev.id; history.replaceState(null, "", "#" + prev.id); render(); scrollEl.scrollTop = 0; window.scrollTo(0, 0); }};
      pagerEl.appendChild(b);
    }} else {{
      pagerEl.appendChild(document.createElement("span"));
    }}
    if (next) {{
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = next.title + " →";
      b.onclick = () => {{ activeId = next.id; history.replaceState(null, "", "#" + next.id); render(); scrollEl.scrollTop = 0; window.scrollTo(0, 0); }};
      pagerEl.appendChild(b);
    }}
  }}

  qEl.addEventListener("input", render);
  window.addEventListener("hashchange", () => {{
    const id = (location.hash || "").replace(/^#/, "");
    if (PAGES.some(p => p.id === id)) {{ activeId = id; render(); scrollEl.scrollTop = 0; }}
  }});
  render();
}})();
</script></body></html>
"""
    help_dir.joinpath("manual.html").write_text(manual)
    (ROOT / "assets/manual.html").write_text(manual)
    print(f"regen-help: {note}")

if __name__ == "__main__":
    main()
