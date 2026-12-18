const puppeteer = require("puppeteer-core");
const [base, user, pass, shots] = process.argv.slice(2);
let fails = 0, step = "start";
const res = (what, want, got) => { const ok = want === got; if (!ok) fails++; console.log(`${ok ? "ok  " : "FAIL"} ${what}${ok ? "" : ` (expected ${want}, got ${got})`}`); };
(async () => {
  const b = await puppeteer.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", headless: true, acceptInsecureCerts: true, userDataDir: require("fs").mkdtempSync("/tmp/rdns-"), args: ["--no-sandbox", "--ignore-certificate-errors", "--window-size=1440,1000", "--disable-crash-reporter", "--disable-breakpad", "--no-first-run", "--disable-dev-shm-usage", "--disable-gpu"], timeout: 120000, protocolTimeout: 120000 });
  const p = await b.newPage();
  await p.setViewport({ width: 1440, height: 1000 });
  const errs = [];
  p.on("pageerror", (e) => errs.push(e.message));
  try {
    await p.goto(base + "/login", { waitUntil: "load", timeout: 30000 });
    await p.type("input[autocomplete=username]", user);
    await p.type("input[type=password]", pass);
    await p.keyboard.press("Enter");
    step = "sign-in"; await p.waitForFunction(() => location.pathname === "/" && document.querySelector("main") && document.querySelector("main").innerText.trim().length > 40, { timeout: 60000 });

    step = "settings page"; await p.goto(base + "/settings", { waitUntil: "load", timeout: 60000 });
    await p.waitForFunction(() => document.body.innerText.includes("Off while Router is on"), { timeout: 60000 });
    const a = await p.evaluate(() => {
      const n = [...document.querySelectorAll(".notice.calm")].find((e) => e.innerText.includes("Off while Router is on"));
      const box = n && n.parentElement.querySelector(".locked");
      const inputs = box ? [...box.querySelectorAll("input")] : [];
      const save = box && [...box.querySelectorAll("button")].find((x) => x.innerText.trim() === "Save address");
      return { text: n ? n.innerText : "", inputs: inputs.length, allOff: inputs.every((i) => i.disabled), empty: inputs.every((i) => i.type === "radio" ? !i.checked : !i.value), saveOff: !!(save && save.disabled), link: !!(n && n.querySelector('a[href="/router/dhcp"]')) };
    });
    res("Settings: banner says it's off while Router is on", true, a.text.length > 0);
    res("Settings: banner names the router LAN IP 10.10.10.1", true, a.text.includes("10.10.10.1"));
    res("Settings: banner names the DNS address 10.10.10.3", true, a.text.includes("10.10.10.3"));
    res("Settings: banner links to the router LAN settings", true, a.link);
    res("Settings: every field is switched off and empty", true, a.inputs > 0 && a.allOff && a.empty);
    res("Settings: Save address is switched off", true, a.saveOff);
    const pa = await p.$(".locked");
    if (pa) await (await pa.evaluateHandle((e) => e.parentElement)).screenshot({ path: shots + "/settings-address.png" });

    step = "DHCP page"; await p.goto(base + "/router/dhcp", { waitUntil: "load", timeout: 60000 });
    await p.waitForSelector("#d-dns_ip", { timeout: 60000 });
    res("DHCP page: DNS address shows 10.10.10.3", "10.10.10.3", await p.$eval("#d-dns_ip", (e) => e.value));
    const set = async (v) => {
      await p.focus("#d-dns_ip"); await p.$eval("#d-dns_ip", (e) => e.select());
      await p.keyboard.press("Backspace"); await p.keyboard.type(v, { delay: 30 }); await new Promise((r) => setTimeout(r, 600));
      res("DHCP page: the field holds what was typed (" + v + ")", v, await p.$eval("#d-dns_ip", (e) => e.value));
    };
    await set("10.10.10.150");
    const bad = await p.evaluate(() => { const f = document.querySelector("#d-dns_ip").closest(".fld"); const e = f && f.querySelector("p.err"); return { msg: e ? e.innerText : "", save: document.querySelector("#d-save").disabled }; });
    res("DHCP page: an address in the DHCP range shows a reason under the field", true, bad.msg.length > 0);
    res("DHCP page: Save is switched off while it's wrong", true, bad.save);
    await p.screenshot({ path: shots + "/dhcp-bad.png" });
    await set("10.10.11.3");
    res("DHCP page: an address outside the subnet shows a reason", true, (await p.evaluate(() => (document.querySelector("#d-dns_ip").closest(".fld").querySelector("p.err") || {}).innerText || "")).length > 0);
    await set("10.10.10.3");
    console.log("DHCP data: " + JSON.stringify(await p.evaluate(() => fetch("/api/router/dhcp").then((r) => r.json()).then((d) => ({ lan_ip: d.lan_ip, prefix_len: d.prefix_len, start: d.start, end: d.end, dns_ip: d.dns_ip, reserved: (d.leases || []).filter((l) => l.reserved).map((l) => l.ip) })))));
    const back = await p.evaluate(() => { const f = document.querySelector("#d-dns_ip"), e = f.closest(".fld").querySelector("p.err"); return { value: f.value, err: e ? e.innerText : "", saveOff: document.querySelector("#d-save").disabled }; });
    res("DHCP page: back to 10.10.10.3 clears the reason and Save comes back", JSON.stringify({ value: "10.10.10.3", err: "", saveOff: false }), JSON.stringify(back));
    await p.screenshot({ path: shots + "/dhcp-ok.png" });
    res("no script errors on the pages", "", errs.join(" | "));
  } catch (e) {
    fails++;
    console.log("FAIL at " + step + ": " + e.message + " (page " + p.url() + ")");
    console.log((await p.evaluate(() => document.body.innerText).catch(() => "")).slice(-400));
  }
  await b.close();
  console.log(`browser passed checks, failed ${fails}`);
  for (const f of require("fs").readdirSync(shots)) console.log("SHOT " + f + " " + require("fs").readFileSync(shots + "/" + f).toString("base64"));
  process.exit(fails ? 1 : 0);
})();
