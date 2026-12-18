const puppeteer = require("puppeteer-core");
const fs = require("fs");
const [base, jar, shot] = process.argv.slice(2);
(async () => {
  const tok = (fs.readFileSync(jar, "utf8").split("\n").find((l) => /\tfg_session\t/.test(l)) || "").split("\t").pop().trim();
  const b = await puppeteer.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", headless: true, acceptInsecureCerts: true, userDataDir: fs.mkdtempSync("/tmp/done-"), args: ["--no-sandbox", "--ignore-certificate-errors", "--window-size=1440,1000", "--disable-crash-reporter", "--disable-breakpad", "--no-first-run", "--disable-dev-shm-usage", "--disable-gpu"], timeout: 120000, protocolTimeout: 120000 });
  const p = await b.newPage();
  await p.setViewport({ width: 1440, height: 1000 });
  let rc = 1;
  p.on("response", async (r) => { if (r.url().endsWith("/api/setup/confirm")) { const t = await r.text().catch(() => ""); if (t.includes('"kept":true')) console.log("CONFIRM " + t); } });
  try {
    if (tok) await p.setCookie({ name: "fg_session", value: tok, url: base });
    await p.goto(base + "/setup", { waitUntil: "load", timeout: 20000 });
    await p.waitForFunction(() => document.body.innerText.includes("From now on, open FoilGateway at") || document.body.innerText.includes("or at the fixed address you gave it"), { timeout: 60000 });
    const r = await p.evaluate(() => {
      const ps = [...document.querySelectorAll("p")].map((e) => e.innerText);
      const btn = [...document.querySelectorAll("a.btn")].map((e) => e.innerText + " -> " + e.getAttribute("href"));
      const cut = [...document.querySelectorAll("main *")].filter((e) => { const s = getComputedStyle(e); return e.scrollWidth > e.clientWidth + 1 && s.overflowX !== "visible" && s.overflowX !== "auto" && s.overflowX !== "scroll"; }).map((e) => e.tagName + "." + e.className);
      return { line: ps.find((t) => t.startsWith("From now on")) || ps.find((t) => t.includes("fixed address")) || "", btn, cut };
    });
    console.log("DONE LINE " + r.line);
    console.log("BUTTON " + r.btn.join(" | "));
    console.log("CUT OFF " + (r.cut.join(" ") || "none"));
    if (shot) await p.screenshot({ path: shot, fullPage: true }).catch((e) => console.log("no screenshot: " + e.message));
    const okLine = /^From now on, open FoilGateway at https:\/\/[^ ]+:8443\/\./.test(r.line);
    const okBtn = r.btn.some((t) => /^(Sign In|Open the Dashboard) at \S+ -> https:\/\/\S+:8443\//.test(t));
    rc = okLine && okBtn && !r.cut.length ? 0 : 1;
  } catch (e) {
    console.log("FAILED " + e.message);
    console.log((await p.evaluate(() => document.body.innerText).catch(() => "")).slice(0, 400));
  }
  await b.close();
  process.exit(rc);
})();
