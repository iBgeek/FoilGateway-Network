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
    ("daily-use", "Daily Use", "02-daily-use.md"),
    ("protection", "Protection", "03-protection.md"),
    ("ports", "Ports", "04-ports.md"),
    ("router", "Router", "04a-router.md"),
    ("dns", "DNS", "04b-dns.md"),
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

def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "section"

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

def md_to_html(md: str, cid: str = ""):
    lines = md.splitlines()
    out = []
    headings = []
    used_ids = set()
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
            raw_title = m.group(2).strip()
            if lvl == 2 and cid:
                hid = f"{cid}-{slugify(raw_title)}"
                n = 2
                base = hid
                while hid in used_ids:
                    hid = f"{base}-{n}"
                    n += 1
                used_ids.add(hid)
                headings.append((hid, raw_title))
                out.append(f'<h2 id="{hid}">{inline(raw_title)}</h2>')
            else:
                out.append(f"<h{lvl}>{inline(raw_title)}</h{lvl}>")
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
    return "\n".join(out), headings

def main():
    ver = cargo_version()
    note = f"Version {ver}"
    parts = [help_dir.joinpath(f).read_text().rstrip() + "\n" for _, _, f in CHAPTERS]
    help_dir.joinpath("FULL.md").write_text("\n\n".join(parts) + "\n")
    chapters = []
    index_chapters = []
    for cid, title, fname in CHAPTERS:
        md = help_dir.joinpath(fname).read_text()
        chapters.append({"id": cid, "title": title, "file": fname, "markdown": md, "search": search_text(md)})
        index_chapters.append({"id": cid, "title": title, "file": fname})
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

    sections = []
    nav_items = []
    for cid, title, fname in CHAPTERS:
        md = help_dir.joinpath(fname).read_text()
        body_md = re.sub(r"^# .*\n+", "", md, count=1)
        body_html, headings = md_to_html(body_md, cid)
        sections.append(f'<section id="{cid}"><h1>{html.escape(title)}</h1>\n{body_html}\n</section>')
        sub_links = "".join(
            f'<a class="nav-sub" href="#{hid}">{html.escape(htitle)}</a>'
            for hid, htitle in headings
        )
        nav_items.append(
            f'<div class="nav-group"><a class="nav-chap" href="#{cid}">{html.escape(title)}</a>'
            + (f'<div class="nav-subs">{sub_links}</div>' if sub_links else "")
            + "</div>"
        )
    nav_html = "".join(nav_items)

    head = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>FoilGateway Network - Help Manual</title><style>
:root {{ --bg:#050b14; --card:#0c1826; --line:#1c3348; --text:#d5dde6; --text-2:#c4ced8; --strong:#f3f6f8; --dim:#a7b4c1; --link:#7fc4ff; --active:#12304d; }}
* {{ box-sizing:border-box; }}
html {{ scroll-behavior:smooth; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.55 "Segoe UI", system-ui, sans-serif; }}
.layout {{ display:flex; min-height:100vh; }}
aside.sidebar {{ width:270px; flex:0 0 270px; position:sticky; top:0; height:100vh; overflow-y:auto; background:var(--card); border-right:1px solid var(--line); padding:20px 14px 32px; }}
.brand {{ font-weight:700; color:var(--strong); font-size:1rem; margin:0 0 2px; }}
.ver {{ color:var(--dim); font-size:.82rem; margin:0 0 14px; }}
#nav-search {{ width:100%; padding:7px 10px; border-radius:6px; border:1px solid var(--line); background:var(--bg); color:var(--text); font:inherit; font-size:.9rem; margin-bottom:12px; }}
#nav-search:focus {{ outline:1px solid var(--link); }}
.nav-group {{ margin-bottom:8px; }}
.nav-chap {{ display:block; padding:6px 9px; border-radius:6px; color:var(--strong); text-decoration:none; font-weight:600; font-size:.93rem; }}
.nav-chap:hover, .nav-chap.active {{ background:var(--active); color:#fff; }}
.nav-subs {{ margin:2px 0 4px 10px; border-left:1px solid var(--line); padding-left:8px; }}
.nav-sub {{ display:block; padding:3px 6px; border-radius:4px; color:var(--dim); text-decoration:none; font-size:.84rem; }}
.nav-sub:hover {{ color:var(--strong); background:rgba(127,196,255,.08); }}
.mob-toggle {{ display:none; }}
main {{ flex:1 1 auto; min-width:0; max-width:860px; margin:0 auto; padding:28px 32px 80px; }}
h1 {{ color:var(--strong); font-size:1.65rem; scroll-margin-top:20px; }}
h2 {{ color:var(--strong); font-size:1.22rem; margin-top:1.7em; scroll-margin-top:20px; }}
h3 {{ color:var(--strong); font-size:1.05rem; }}
p, li {{ color:var(--text-2); }}
a {{ color:var(--link); }}
code {{ background:#10243a; padding:1px 5px; border-radius:4px; font-size:.92em; }}
.help-pre {{ background:#0b1724; border:1px solid var(--line); border-radius:8px; padding:12px; overflow:auto; }}
.help-table {{ width:100%; border-collapse:collapse; margin:12px 0; display:block; overflow-x:auto; }}
.help-table th, .help-table td {{ text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
.help-table th {{ color:var(--strong); }}
.help-table th:first-child, .help-table td:first-child {{ white-space:nowrap; }}
.meta {{ color:var(--dim); font-size:.9rem; margin-bottom:2rem; }}
hr.chap {{ border:0; border-top:1px solid var(--line); margin:2.5rem 0; }}
@media (max-width: 860px) {{
  .layout {{ display:block; }}
  aside.sidebar {{ position:static; width:100%; height:auto; max-height:none; border-right:0; border-bottom:1px solid var(--line); padding:12px 14px; }}
  .mob-toggle {{ display:flex; align-items:center; justify-content:space-between; width:100%; padding:8px 10px; border-radius:6px; border:1px solid var(--line); background:var(--bg); color:var(--strong); font:600 .95rem inherit; cursor:pointer; margin-top:8px; }}
  .nav-list {{ display:none; margin-top:10px; }}
  aside.sidebar.open .nav-list {{ display:block; }}
  main {{ padding:20px 16px 60px; }}
  h1, h2 {{ scroll-margin-top:12px; }}
}}
</style></head><body><div class="layout">
<aside class="sidebar" id="sidebar">
  <div class="brand">FoilGateway Network</div>
  <div class="ver">Help Manual · {html.escape(note)}</div>
  <button class="mob-toggle" type="button" onclick="document.getElementById('sidebar').classList.toggle('open')"><span>Menu · Chapters</span><span>▾</span></button>
  <div class="nav-list">
    <input id="nav-search" type="search" placeholder="Filter topics..." aria-label="Filter topics">
    <nav id="toc">{nav_html}</nav>
  </div>
</aside>
<main><h1>FoilGateway Network - Help Manual</h1><p class="meta">Copyright (C) 2026 iBGeek · {html.escape(note)}</p>"""

    script = """<script>
(function(){
  const sb = document.getElementById("sidebar");
  const inp = document.getElementById("nav-search");
  const groups = Array.from(document.querySelectorAll(".nav-group"));
  const chaps = Array.from(document.querySelectorAll(".nav-chap"));
  const secs = Array.from(document.querySelectorAll("main > section[id]"));
  inp.addEventListener("input", () => {
    const q = inp.value.trim().toLowerCase();
    groups.forEach(g => {
      const chap = g.querySelector(".nav-chap");
      const subs = Array.from(g.querySelectorAll(".nav-sub"));
      const chapMatch = !q || chap.textContent.toLowerCase().includes(q);
      let anySub = false;
      subs.forEach(s => {
        const ok = !q || chapMatch || s.textContent.toLowerCase().includes(q);
        s.style.display = ok ? "" : "none";
        if (ok) anySub = true;
      });
      g.style.display = (chapMatch || anySub) ? "" : "none";
    });
  });
  document.getElementById("toc").addEventListener("click", (e) => {
    if (e.target.tagName === "A") sb.classList.remove("open");
  });
  function markActive() {
    let cur = secs[0] && secs[0].id;
    for (const s of secs) {
      if (s.getBoundingClientRect().top <= 90) cur = s.id;
    }
    chaps.forEach(a => a.classList.toggle("active", a.getAttribute("href") === "#" + cur));
  }
  window.addEventListener("scroll", markActive, { passive: true });
  markActive();
})();
</script>"""

    manual = head + '<hr class="chap">'.join(sections) + "</main></div>" + script + "</body></html>\n"
    help_dir.joinpath("manual.html").write_text(manual)
    (ROOT / "assets/manual.html").write_text(manual)
    print(f"regen-help: {note}")

if __name__ == "__main__":
    main()
