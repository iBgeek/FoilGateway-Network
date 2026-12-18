const fs = require("fs");
const path = require("path");
const src = fs.readFileSync(path.join(__dirname, "..", "assets", "app", "11-log.js"), "utf8");
const body = src.match(/function highlightHtml[\s\S]*?\n  }\n/);
if (!body) { console.log("FAIL highlightHtml not found"); process.exit(1); }
const highlightHtml = new Function(body[0] + "; return highlightHtml;")();
const cases = [
  ["<p>A &amp; B &lt;tag&gt; ampere</p>", "amp", "<p>A &amp; B &lt;tag&gt; <mark class=\"help-hit\">amp</mark>ere</p>"],
  ["<p>less &lt; than</p>", "lt", "<p>less &lt; than</p>"],
  ["<p>Port &#39;x&#39; 39</p>", "39", "<p>Port &#39;x&#39; <mark class=\"help-hit\">39</mark></p>"],
  ["<h2>Wi-Fi</h2>", "wi-fi", "<h2><mark class=\"help-hit\">Wi-Fi</mark></h2>"],
  ["<p>x</p>", "", "<p>x</p>"],
];
let bad = 0;
for (const [html, q, want] of cases) {
  const got = highlightHtml(html, q);
  if (got !== want) { bad++; console.log("FAIL", JSON.stringify(q), got); } else console.log("ok", JSON.stringify(q));
}
console.log(bad ? "FAIL " + bad : "PASS " + cases.length);
process.exit(bad ? 1 : 0);
