/* FoilGateway Interactive Browser Demo Shim
 * Real FoilGateway v3.0.1 UI backed by a full in-browser mock API & live traffic simulator.
 * Zero network traffic leaves the browser. All changes stay in memory and reset on reload.
 */
(function () {
  "use strict";

  const DEMO_VERSION = "3.0.1";
  const START_TS = Math.floor(Date.now() / 1000);
  const now = () => Math.floor(Date.now() / 1000);

  // ---------- URL & Demo Mode ----------
  const params = new URLSearchParams(window.location.search);
  const INITIAL_MODE = params.get("mode") || "router_switch"; // setup | router_switch | internet_switch | router_wifi | modem_router

  const MODES = {
    setup:           { label: "First Setup Wizard",       placement: "router_switch",   router_on: false, dns_on: false, setup: true },
    router_switch:   { label: "Between Router & Switch",  placement: "router_switch",   router_on: false, dns_on: true,  setup: false },
    internet_switch: { label: "Full Router (Internet)",   placement: "internet_switch", router_on: true,  dns_on: true,  setup: false },
    router_wifi:     { label: "Behind ISP Router + Wi-Fi",placement: "router_wifi",     router_on: true,  dns_on: true,  setup: false },
    modem_router:    { label: "Between Modem & Router",   placement: "modem_router",    router_on: false, dns_on: true,  setup: false },
  };

  // ---------- Subpath-Safe Virtual Router (never escapes /demo/) ----------
  const DEMO_BASE_PATH = window.location.pathname.replace(/[^/]*$/, "");
  let vPath = (MODES[INITIAL_MODE] && MODES[INITIAL_MODE].setup) ? "/setup" : "/";
  let vSearch = "";
  let vHash = "";

  function parseVirtual(raw) {
    let s = String(raw || "/").trim();
    if (s.startsWith("#")) s = s.slice(1);
    if (!s.startsWith("/")) s = "/" + s;
    const hIdx = s.indexOf("#");
    const hash = hIdx >= 0 ? s.slice(hIdx) : "";
    const beforeHash = hIdx >= 0 ? s.slice(0, hIdx) : s;
    const qIdx = beforeHash.indexOf("?");
    const search = qIdx >= 0 ? beforeHash.slice(qIdx) : "";
    const pathname = (qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash).replace(/\/+$/, "") || "/";
    return { pathname, search, hash };
  }

  // Restore deep link from docs/404.html fallback before app.js boots
  try {
    const savedRedirect = sessionStorage.getItem("fg_demo_redirect");
    if (savedRedirect) {
      sessionStorage.removeItem("fg_demo_redirect");
      const target = savedRedirect.replace(/^\/demo(?=(\/|$|\?|#))/, "") || "/";
      if (target && target !== "/" && !location.hash) {
        history.replaceState(null, "", DEMO_BASE_PATH + "#" + target);
      }
    }
  } catch (_) {}

  function syncFromLocationHash() {
    const raw = window.location.hash || "";
    if (raw.startsWith("#/")) {
      const p = parseVirtual(raw.slice(1));
      vPath = p.pathname;
      vSearch = p.search;
      vHash = p.hash;
    }
  }
  syncFromLocationHash();

  window.__demoPath = () => vPath;
  window.__demoSearch = () => vSearch;
  window.__demoHash = () => vHash;
  window.__demoFull = () => vPath + vSearch + vHash;

  function demoUrlForBrowser(full) {
    const modeQ = "?mode=" + encodeURIComponent(S ? S.modeKey : INITIAL_MODE);
    return DEMO_BASE_PATH + modeQ + (full && full !== "/" ? "#" + full : "");
  }

  window.__demoPush = (url, push) => {
    const p = parseVirtual(url);
    vPath = p.pathname;
    vSearch = p.search;
    vHash = p.hash;
    const full = vPath + vSearch + vHash;
    const target = demoUrlForBrowser(full);
    try {
      if (push === false) window.history.replaceState({ demoUrl: full }, "", target);
      else window.history.pushState({ demoUrl: full }, "", target);
    } catch (_) {}
  };
  window.__demoReplace = (url) => window.__demoPush(url, false);

  window.addEventListener("popstate", (ev) => {
    if (ev && ev.state && ev.state.demoUrl) {
      const p = parseVirtual(ev.state.demoUrl);
      vPath = p.pathname; vSearch = p.search; vHash = p.hash;
    } else {
      syncFromLocationHash();
    }
  });
  window.addEventListener("hashchange", syncFromLocationHash);

  window.__demoDownload = async (url) => {
    try {
      const resp = await window.fetch(url, { method: "GET" });
      const blob = await resp.blob();
      const cd = resp.headers.get("Content-Disposition") || "";
      const m = cd.match(/filename="?([^";]+)"?/i);
      let fname = m ? m[1] : "";
      if (!fname) {
        if (url.includes("log.txt")) fname = "foilgateway-demo-capture-log.txt";
        else if (url.includes("backup")) fname = "foilgateway-demo-backup.json";
        else if (url.includes(".crt")) fname = "foilgateway-ca.crt";
        else if (url.includes(".cer")) fname = "foilgateway-ca.cer";
        else fname = "foilgateway-demo-export.txt";
      }
      const a = document.createElement("a");
      const objUrl = URL.createObjectURL(blob);
      a.href = objUrl;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(objUrl); a.remove(); }, 1000);
    } catch (_) {
      showDemoNotice("Demo download", "This file is generated in-browser for the live demo.", "On a real FoilGateway box, this downloads the live file directly from the gateway.");
    }
  };

  const TIMEZONES = [
    "America/Los_Angeles", "America/Denver", "America/Chicago", "America/New_York",
    "America/Anchorage", "Pacific/Honolulu", "America/Toronto", "America/Vancouver",
    "UTC", "Europe/London", "Europe/Dublin", "Europe/Paris", "Europe/Berlin",
    "Europe/Amsterdam", "Europe/Stockholm", "Asia/Tokyo", "Asia/Singapore",
    "Australia/Sydney", "Pacific/Auckland"
  ];

  const ALL_COUNTRIES = {
    US: "United States", CA: "Canada", GB: "United Kingdom", DE: "Germany",
    NL: "Netherlands", FR: "France", IE: "Ireland", SE: "Sweden", CH: "Switzerland",
    NO: "Norway", FI: "Finland", ES: "Spain", IT: "Italy", PL: "Poland",
    JP: "Japan", SG: "Singapore", KR: "South Korea", AU: "Australia", NZ: "New Zealand",
    BR: "Brazil", MX: "Mexico", IN: "India", TW: "Taiwan", HK: "Hong Kong",
    RU: "Russia", CN: "China", KP: "North Korea", IR: "Iran", BY: "Belarus",
    UA: "Ukraine", RO: "Romania", BG: "Bulgaria", TR: "Turkey", ZA: "South Africa",
    AE: "United Arab Emirates", IL: "Israel", AT: "Austria", BE: "Belgium",
    DK: "Denmark", CZ: "Czechia", PT: "Portugal", GR: "Greece", AR: "Argentina"
  };

  const API_PERMS = [
    { id: "status", group: "View", label: "Dashboard and status" },
    { id: "devices", group: "View", label: "Device list and details" },
    { id: "alerts", group: "View", label: "Alerts, Audit, and Troubleshooter" },
    { id: "firewall_view", group: "View", label: "Firewall rules and ports" },
    { id: "log", group: "View", label: "Capture Log" },
    { id: "speed_view", group: "View", label: "Speed test history" },
    { id: "updates_view", group: "View", label: "Software updates" },
    { id: "device_actions", group: "Act", label: "Block, allow, and rename devices" },
    { id: "block_list", group: "Act", label: "Edit Black list" },
    { id: "allow_list", group: "Act", label: "Edit White list and allow findings" },
    { id: "handle_alerts", group: "Act", label: "Clear alerts and mark ports seen" },
    { id: "speed_run", group: "Act", label: "Run speed tests" },
    { id: "updates_check", group: "Act", label: "Check for updates" }
  ];

  const API_ROUTES = [
    { method: "GET",  path: "/api/me",                needs: "any",            what: "Who the key or session belongs to, and what it may do." },
    { method: "GET",  path: "/api/reference",         needs: "any",            what: "This list." },
    { method: "POST", path: "/api/confirm",           needs: "any",            what: "Keep the change just made before the automatic undo timer runs out." },
    { method: "GET",  path: "/api/status",            needs: "any",            what: "Traffic path, mode, links, safety, and dashboard summary numbers." },
    { method: "GET",  path: "/api/dashboard",         needs: "status",         what: "Everything on the dashboard, including live connections, map, and alerts." },
    { method: "GET",  path: "/api/devices",           needs: "devices",        what: "Every device on the network, new and waiting devices included." },
    { method: "GET",  path: "/api/troubleshoot",      needs: "alerts",         what: "What stopped a device's connections. Add ?mac=." },
    { method: "GET",  path: "/api/audit",             needs: "alerts",         what: "Connections Audit mode would have blocked." },
    { method: "GET",  path: "/api/firewall",          needs: "firewall_view",  what: "Firewall mode, presets, lists, hardening toggles, and rules." },
    { method: "GET",  path: "/api/firewall/telemetry",needs: "firewall_view",  what: "Recently blocked telemetry: device, name, address, list, and why." },
    { method: "GET",  path: "/api/ports",             needs: "firewall_view",  what: "Open and watched ports (global or ?tab=devices)." },
    { method: "GET",  path: "/api/log",               needs: "log",            what: "Capture Log lines. Takes kind, q, since, sort, offset, and limit." },
    { method: "GET",  path: "/api/log.txt",           needs: "log",            what: "The Capture Log as a plain text file." },
    { method: "GET",  path: "/api/speed-test",        needs: "speed_view",     what: "The last speed test results." },
    { method: "GET",  path: "/api/updates",           needs: "updates_view",   what: "The installed version and whether a newer release is out." },
    { method: "POST", path: "/api/device",            needs: "device_actions", what: "Block, allow, rename, or mark a device seen." },
    { method: "POST", path: "/api/list",              needs: "block_list",     what: "Add or remove a Black list or White list entry." },
    { method: "POST", path: "/api/allow",             needs: "allow_list",     what: "Allow something the Troubleshooter found." },
    { method: "POST", path: "/api/alert",             needs: "handle_alerts",  what: "Mark one alert, device, block, or audit line handled." },
    { method: "POST", path: "/api/alerts/clear",      needs: "handle_alerts",  what: "Mark several dashboard alerts handled at once." },
    { method: "POST", path: "/api/audit",             needs: "handle_alerts",  what: "Mark an audit finding handled." },
    { method: "POST", path: "/api/ports",             needs: "handle_alerts",  what: "Change a port rule or mark a port as seen." },
    { method: "POST", path: "/api/speed-test",        needs: "speed_run",      what: "Run or cancel a speed test." },
    { method: "POST", path: "/api/updates/check",     needs: "updates_check",  what: "Ask GitHub for the latest release now." }
  ];

  const NOTIFY_EVENTS = [
    { id: "new_device", title: "New device joined the network" },
    { id: "threat_block", title: "Threat feed blocked a connection" },
    { id: "alert", title: "Suspicious activity alert" },
    { id: "wan_change", title: "Internet link went down or failed over" },
    { id: "update", title: "New FoilGateway update available" }
  ];

  const FLOW_POOL_ALLOWED = [
    { cc: "US", city: "Seattle",     lat: 47.61, lon: -122.33, remote: "140.82.114.4",   host: "github.com",             owner: "GitHub, Inc.",       what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 0 },
    { cc: "US", city: "San Jose",    lat: 37.33, lon: -121.89, remote: "17.253.144.10",  host: "icloud.com",             owner: "Apple Inc.",         what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 1 },
    { cc: "US", city: "Ashburn",     lat: 39.04, lon: -77.49,  remote: "52.94.236.248",  host: "api.netflix.com",        owner: "Amazon / Netflix",   what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 5 },
    { cc: "US", city: "Los Angeles", lat: 34.05, lon: -118.24, remote: "142.250.191.46", host: "youtube.com",            owner: "Google LLC",         what: "QUIC / HTTP3",proto: "udp", port: 443,  devIdx: 0 },
    { cc: "GB", city: "London",      lat: 51.51, lon: -0.13,   remote: "151.101.0.81",   host: "bbc.co.uk",              owner: "Fastly",             what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 1 },
    { cc: "DE", city: "Frankfurt",   lat: 50.11, lon: 8.68,    remote: "185.199.108.153",host: "releases.ubuntu.com",    owner: "Canonical / Fastly", what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 2 },
    { cc: "NL", city: "Amsterdam",   lat: 52.37, lon: 4.90,    remote: "95.211.219.66",  host: "cdn.home-assistant.io",  owner: "Cloudflare",         what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 3 },
    { cc: "IE", city: "Dublin",      lat: 53.35, lon: -6.26,   remote: "54.76.112.19",   host: "updates.synology.com",   owner: "Amazon AWS",         what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 2 },
    { cc: "JP", city: "Tokyo",       lat: 35.68, lon: 139.69,  remote: "103.245.222.133",host: "store.steampowered.com", owner: "Valve / Akamai",     what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 9 },
    { cc: "US", city: "Dallas",      lat: 32.78, lon: -96.80,  remote: "162.159.135.232",host: "gateway.discord.gg",     owner: "Cloudflare",         what: "Voice / QUIC",proto: "udp", port: 443,  devIdx: 9 },
    { cc: "SG", city: "Singapore",   lat: 1.35,  lon: 103.82,  remote: "13.228.54.11",   host: "registry.npmjs.org",     owner: "Cloudflare",         what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 0 },
    { cc: "CA", city: "Toronto",     lat: 43.65, lon: -79.38,  remote: "23.227.38.65",   host: "cdn.shopify.com",        owner: "Shopify Inc.",       what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 8 },
    { cc: "AU", city: "Sydney",      lat: -33.87,lon: 151.21,  remote: "104.18.26.120",  host: "cloudflare-dns.com",     owner: "Cloudflare",         what: "DNS over TLS",proto: "tcp", port: 853,  devIdx: 3 },
    { cc: "US", city: "Portland",    lat: 45.52, lon: -122.68, remote: "34.117.59.81",   host: "stream.plex.tv",         owner: "Google Cloud",       what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 4 },
    { cc: "FR", city: "Paris",       lat: 48.85, lon: 2.35,    remote: "212.129.46.50",  host: "s3.fr-par.scw.cloud",    owner: "Scaleway",           what: "Offsite Sync",proto: "tcp", port: 443,  devIdx: 2 },
    { cc: "US", city: "Chicago",     lat: 41.88, lon: -87.63,  remote: "35.190.80.1",    host: "api.ecobee.com",         owner: "Google Cloud",       what: "HTTPS",       proto: "tcp", port: 443,  devIdx: 7 }
  ];

  const FLOW_POOL_BLOCKED = [
    { cc: "RU", city: "Moscow",      lat: 55.75, lon: 37.62,   remote: "91.214.124.88",  host: "91.214.124.88",                  proto: "tcp", port: 23,   devIdx: 6, reason: "geo",       list: "Geo-Block (RU)" },
    { cc: "CN", city: "Shenzhen",    lat: 22.54, lon: 114.05,  remote: "47.88.59.142",   host: "cloud-telemetry.reolink-cn.net", proto: "tcp", port: 443,  devIdx: 6, reason: "telemetry", list: "IoT Telemetry" },
    { cc: "US", city: "Oregon",      lat: 45.52, lon: -122.68, remote: "54.187.211.90",  host: "acr.samsungcloudsolution.com",   proto: "tcp", port: 443,  devIdx: 4, reason: "telemetry", list: "Smart TV Telemetry" },
    { cc: "US", city: "Virginia",    lat: 38.95, lon: -77.45,  remote: "52.201.44.18",   host: "logs.netflix.com",               proto: "tcp", port: 443,  devIdx: 5, reason: "telemetry", list: "Streaming Telemetry" },
    { cc: "NL", city: "Amsterdam",   lat: 52.37, lon: 4.90,    remote: "185.220.101.42", host: "185.220.101.42",                 proto: "tcp", port: 4444, devIdx: 7, reason: "threat",    list: "Spamhaus DROP" },
    { cc: "KR", city: "Seoul",       lat: 37.56, lon: 126.97,  remote: "211.45.27.19",   host: "osb-kr.samsungqbe.com",          proto: "tcp", port: 443,  devIdx: 4, reason: "telemetry", list: "Smart TV Telemetry" },
    { cc: "DE", city: "Nuremberg",   lat: 49.45, lon: 11.08,   remote: "194.26.135.72",  host: "194.26.135.72",                  proto: "tcp", port: 3389, devIdx: 2, reason: "threat",    list: "Emerging Threats" },
    { cc: "US", city: "California",  lat: 37.38, lon: -122.08, remote: "172.217.14.110", host: "doubleclick.net",                proto: "tcp", port: 443,  devIdx: 1, reason: "dns",       list: "HaGeZi Multi Pro" },
    { cc: "US", city: "Seattle",     lat: 47.61, lon: -122.33, remote: "52.168.117.170", host: "vortex.data.microsoft.com",      proto: "tcp", port: 443,  devIdx: 9, reason: "telemetry", list: "Windows Telemetry" },
    { cc: "US", city: "Santa Clara", lat: 37.35, lon: -121.95, remote: "216.228.121.209",host: "events.gfe.nvidia.com",          proto: "tcp", port: 443,  devIdx: 9, reason: "telemetry", list: "GPU Telemetry" }
  ];

  const DNS_SIM_POOL = [
    { q: "api.github.com",                 qtype: "A",    action: "allowed", answer: "140.82.114.6",  ms: 11, devIdx: 0 },
    { q: "acr.samsungcloudsolution.com",   qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 4, list: "Smart TV Telemetry" },
    { q: "metrics.icloud.com",             qtype: "HTTPS",action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 1, list: "HaGeZi Multi Pro" },
    { q: "nas.home.lan",                   qtype: "A",    action: "local",   answer: "192.168.10.20", ms: 0,  devIdx: 0 },
    { q: "ha.home.lan",                    qtype: "A",    action: "local",   answer: "192.168.10.25", ms: 0,  devIdx: 1 },
    { q: "doubleclick.net",                qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 1, list: "OISD Big" },
    { q: "youtubei.googleapis.com",        qtype: "A",    action: "cached",  answer: "142.250.72.206",ms: 0,  devIdx: 5 },
    { q: "log-ingestion.tiktokv.com",      qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 8, list: "HaGeZi Multi Pro" },
    { q: "updates.synology.com",           qtype: "A",    action: "allowed", answer: "54.76.112.19",  ms: 16, devIdx: 2 },
    { q: "pixel.advertising.com",          qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 4, list: "OISD Big" },
    { q: "api.home-assistant.io",          qtype: "A",    action: "cached",  answer: "104.26.5.238",  ms: 0,  devIdx: 3 },
    { q: "p2p-cn.reolink.com",             qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 6, list: "IoT Telemetry" },
    { q: "store.steampowered.com",         qtype: "A",    action: "cached",  answer: "103.245.222.133",ms: 0, devIdx: 9 },
    { q: "vortex.data.microsoft.com",      qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 9, list: "Windows Telemetry" },
    { q: "events.gfe.nvidia.com",          qtype: "A",    action: "blocked", answer: "0.0.0.0",       ms: 1,  devIdx: 9, list: "GPU Telemetry" },
    { q: "gateway.discord.gg",             qtype: "A",    action: "allowed", answer: "162.159.135.232",ms: 9, devIdx: 9 }
  ];

  // ---------- Demo Explanation Toast / Modal ----------
  function showDemoNotice(title, why, realWorld) {
    let el = document.getElementById("fg-demo-modal");
    if (el) el.remove();
    el = document.createElement("div");
    el.id = "fg-demo-modal";
    el.innerHTML =
      '<div class="fg-dm-card">' +
        '<div class="fg-dm-head"><strong>' + escHtml(title) + '</strong><button type="button" class="fg-dm-x" aria-label="Close">✕</button></div>' +
        '<p class="fg-dm-why"><b>Why this is simulated in the browser demo:</b> ' + escHtml(why) + '</p>' +
        '<p class="fg-dm-real"><b>On a real FoilGateway box:</b> ' + escHtml(realWorld) + '</p>' +
        '<div class="fg-dm-foot"><button type="button" class="fg-dm-ok">Got it</button></div>' +
      '</div>';
    el.addEventListener("click", (e) => {
      if (e.target === el || e.target.classList.contains("fg-dm-x") || e.target.classList.contains("fg-dm-ok")) el.remove();
    });
    document.body.appendChild(el);
  }
  function escHtml(s) {
    return String(s || "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  }

  // ---------- Mutable In-Memory Demo State ----------
  function makeInitialState(modeKey) {
    const m = MODES[modeKey] || MODES.router_switch;
    const t = now();
    const devices = [
      // Active / online devices (indices 0..9)
      { mac: "a4:83:e7:21:0c:11", name: "Tony's Workstation", hostname: "workstation", ip: "192.168.10.10", vendor: "Apple",         policy: "trusted", telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 42, last_seen: t - 2,    new: false, up_rate: 1680000, down_rate: 11400000, up: 1820000000, down: 14600000000, online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 14,  vlan: 1,  allow: [], deny: [] },
      { mac: "f0:18:98:4b:92:02", name: "iPhone 16 Pro",      hostname: "iphone",      ip: "192.168.10.14", vendor: "Apple",         policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 31, last_seen: t - 4,    new: false, up_rate: 340000,  down_rate: 2850000,  up: 410000000,  down: 3800000000,  online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 38,  vlan: 1,  allow: [], deny: [] },
      { mac: "00:11:32:9e:44:7c", name: "Synology NAS",       hostname: "nas",         ip: "192.168.10.20", vendor: "Synology",      policy: "trusted", telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 90, last_seen: t - 1,    new: false, up_rate: 5800000, down_rate: 2150000,  up: 9400000000, down: 6100000000,  online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 6,   vlan: 1,  allow: ["updates.synology.com"], deny: [] },
      { mac: "dc:a6:32:77:10:a9", name: "Home Assistant",     hostname: "ha",          ip: "192.168.10.25", vendor: "Raspberry Pi",  policy: "trusted", telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 64, last_seen: t - 1,    new: false, up_rate: 210000,  down_rate: 480000,   up: 290000000,  down: 810000000,   online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 2,   vlan: 20, allow: [], deny: [] },
      { mac: "64:16:66:c1:88:3f", name: "Living Room TV",     hostname: "samsung-tv",  ip: "192.168.20.41", vendor: "Samsung",       policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 50, last_seen: t - 3,    new: false, up_rate: 260000,  down_rate: 18200000, up: 120000000,  down: 22400000000, online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 412, vlan: 20, allow: [], deny: ["acr.samsungcloudsolution.com"] },
      { mac: "b8:27:eb:19:55:2d", name: "Apple TV 4K",        hostname: "apple-tv",    ip: "192.168.10.42", vendor: "Apple",         policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 28, last_seen: t - 3,    new: false, up_rate: 420000,  down_rate: 12400000, up: 240000000,  down: 19100000000, online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 27,  vlan: 1,  allow: [], deny: [] },
      { mac: "ec:71:db:04:7a:51", name: "Front Porch Camera", hostname: "cam-porch",   ip: "192.168.20.61", vendor: "Reolink",       policy: "lan_only",     telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 19, last_seen: t - 2,    new: false, up_rate: 2850000, down_rate: 110000,   up: 8100000000, down: 95000000,    online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 289, vlan: 20, allow: [], deny: [] },
      { mac: "38:f7:3d:92:11:e0", name: "Smart Thermostat",   hostname: "thermostat",  ip: "192.168.20.62", vendor: "Ecobee",        policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 25, last_seen: t - 14,   new: false, up_rate: 22000,   down_rate: 31000,    up: 14000000,   down: 19000000,    online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 19,  vlan: 20, allow: [], deny: [] },
      { mac: "7c:2e:bd:63:40:98", name: "Guest Tablet",       hostname: "ipad-guest",  ip: "192.168.30.18", vendor: "Apple",         policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 600,        last_seen: t - 7,    new: true,  up_rate: 175000,  down_rate: 3600000,  up: 11000000,   down: 142000000,   online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 9,   vlan: 30, allow: [], deny: [] },
      { mac: "04:d4:c4:72:8b:19", name: "Gaming PC",          hostname: "rig-win11",   ip: "192.168.10.33", vendor: "ASUS",          policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 37, last_seen: t - 1,    new: false, up_rate: 1120000, down_rate: 24800000, up: 3100000000, down: 41200000000, online: true,  audit_until: 0, auditing: false, telemetry_blocked_count: 194, vlan: 1,  allow: [], deny: [] },
      // Non-active / offline devices (indices 10..14)
      { mac: "8c:85:90:14:2f:a1", name: "Guest MacBook",      hostname: "mbp-guest",   ip: "192.168.30.24", vendor: "Apple",         policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 12, last_seen: t - 3600 * 3 - 420,  new: false, up_rate: 0, down_rate: 0, up: 94000000,  down: 1280000000, online: false, audit_until: 0, auditing: false, telemetry_blocked_count: 11, vlan: 30, allow: [], deny: [] },
      { mac: "f0:27:2d:91:c0:44", name: "Kindle Paperwhite",  hostname: "kindle",      ip: "192.168.10.58", vendor: "Amazon",        policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 75, last_seen: t - 86400 * 2 - 900, new: false, up_rate: 0, down_rate: 0, up: 8200000,   down: 64000000,   online: false, audit_until: 0, auditing: false, telemetry_blocked_count: 53, vlan: 1,  allow: [], deny: [] },
      { mac: "a8:66:7f:33:9a:0c", name: "Work iPad",          hostname: "ipad-work",   ip: "192.168.10.47", vendor: "Apple",         policy: "trusted", telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 60, last_seen: t - 3600 * 7 - 120,  new: false, up_rate: 0, down_rate: 0, up: 215000000, down: 2450000000, online: false, audit_until: 0, auditing: false, telemetry_blocked_count: 7,  vlan: 1,  allow: [], deny: [] },
      { mac: "ec:71:db:04:7a:99", name: "Backyard Camera",    hostname: "cam-backyard",ip: "192.168.20.64", vendor: "Reolink",       policy: "lan_only",     telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 22, last_seen: t - 86400 * 1 - 1800,new: false, up_rate: 0, down_rate: 0, up: 4200000000,down: 52000000,   online: false, audit_until: 0, auditing: false, telemetry_blocked_count: 148,vlan: 20, allow: [], deny: [] },
      { mac: "24:0a:c4:8f:12:bb", name: "Garage Door Sensor", hostname: "esp32-garage",ip: "192.168.20.77", vendor: "Espressif",     policy: "lan_only",     telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 14, last_seen: t - 3600 * 5 - 300,  new: false, up_rate: 0, down_rate: 0, up: 4200000,   down: 3100000,    online: false, audit_until: 0, auditing: false, telemetry_blocked_count: 4,  vlan: 20, allow: [], deny: [] }
    ];

    const state = {
      modeKey: modeKey in MODES ? modeKey : "router_switch",
      loggedIn: !m.setup,
      setupMode: m.setup,
      setupDone: !m.setup,
      user: "tony",
      role: "admin",
      layout: "v3",
      theme: "dark",
      timezone: "America/Los_Angeles",
      placement: m.placement,
      router_on: m.router_on,
      dns_on: m.dns_on,
      fw_mode: "normal",
      preset: "balanced",
      threats: true,
      telemetry_all: true,
      block_ipv6: false,
      block_vpn: false,
      block_dot: true,
      dns_proxy: true,
      sticky_identity: true,
      deep_detect: true,
      peer_filter: false,
      l2_block: ["lldp", "cdp"],
      new_devices: "normal",
      countries: ["RU", "KP", "IR"],
      white: ["updates.synology.com", "api.github.com"],
      black: ["ads.samsung.com", "metrics.reolink.cn"],
      white_expiry: 0,
      admin_from: "lan",
      ssh_from: "lan",
      blocked_today: 1842,
      telemetry_today: 820,
      dns_queries_today: 24918,
      dns_blocked_today: 4112,
      dns_cached_today: 11280,
      wan_down_bps: 42800000,
      wan_up_bps: 10900000,
      simTick: 0,
      nextLogId: 500,
      nextAlertId: 200,
      devices,

      alerts: [
        {
          id: 101, ts: t - 240, kind: "alert",
          device: "64:16:66:c1:88:3f", label: "Living Room TV",
          guess: "Likely a Samsung device",
          text: "Living Room TV tried to reach acr.samsungcloudsolution.com 412 times in 24h (blocked by Smart TV Telemetry).",
          detail: "Automatic Content Recognition telemetry blocked cleanly.",
          handled: false
        },
        {
          id: 102, ts: t - 580, kind: "device",
          device: "7c:2e:bd:63:40:98", label: "Guest Tablet",
          guess: "Likely an Apple device",
          text: "New device Guest Tablet (192.168.30.18) joined VLAN 30.",
          detail: "Assigned Guest policy automatically.",
          handled: false
        },
        {
          id: 103, ts: t - 1140, kind: "alert",
          device: "ec:71:db:04:7a:51", label: "Front Porch Camera",
          guess: "Likely a Reolink device",
          text: "Front Porch Camera attempted an outbound connection to Shenzhen (47.88.59.142:443) — blocked by Local-Only policy.",
          detail: "Camera remains reachable on LAN for Home Assistant and NVR.",
          handled: false
        }
      ],

      ports: [
        { proto: "tcp", port: 443,   label: "TCP 443",   name: "HTTPS",       risk: "low",    choice: "default",   set: false, custom: false, group: false, new: false, direction: "out", hits: 14820, last_seen: t - 2,   from: "192.168.10.10", overrides: 0, own_devices: [] },
        { proto: "udp", port: 443,   label: "UDP 443",   name: "QUIC / HTTP3",risk: "low",    choice: "default",   set: false, custom: false, group: false, new: false, direction: "out", hits: 9310,  last_seen: t - 3,   from: "192.168.10.10", overrides: 0, own_devices: [] },
        { proto: "tcp", port: 22,    label: "TCP 22",    name: "SSH",         risk: "medium", choice: "block_wan", set: true,  custom: false, group: false, new: false, direction: "both",hits: 14,    last_seen: t - 420, from: "192.168.10.10", overrides: 1, own_devices: [{ mac: "00:11:32:9e:44:7c", label: "Synology NAS", choice: "block_wan" }] },
        { proto: "udp", port: 51820, label: "UDP 51820", name: "WireGuard",   risk: "low",    choice: "allow",     set: true,  custom: true,  group: false, new: false, direction: "in",  hits: 214,   last_seen: t - 15,  from: "172.58.19.44",  overrides: 1, own_devices: [{ mac: "00:11:32:9e:44:7c", label: "Synology NAS", choice: "allow" }] },
        { proto: "tcp", port: 3389,  label: "TCP 3389",  name: "RDP",         risk: "high",   choice: "block_both", set: true,  custom: false, group: false, new: true,  direction: "in",  hits: 6,     last_seen: t - 890, from: "194.26.135.72", overrides: 0, own_devices: [] },
        { proto: "tcp", port: 8123,  label: "TCP 8123",  name: "Home Assistant",risk:"low",   choice: "block_wan",  set: true,  custom: true,  group: false, new: false, direction: "in",  hits: 892,   last_seen: t - 5,   from: "192.168.10.14", overrides: 1, own_devices: [{ mac: "dc:a6:32:77:10:a9", label: "Home Assistant", choice: "block_wan" }] },
        { proto: "tcp", port: 23,    label: "TCP 23",    name: "Telnet",      risk: "high",   choice: "block_both", set: true,  custom: false, group: false, new: false, direction: "in",  hits: 41,    last_seen: t - 180, from: "91.214.124.88", overrides: 0, own_devices: [] },
        { proto: "tcp", port: 853,   label: "TCP 853",   name: "DNS over TLS",risk: "medium", choice: "block_wan", set: true,  custom: false, group: false, new: false, direction: "out", hits: 33,    last_seen: t - 95,  from: "64:16:66:c1:88:3f", overrides: 0, own_devices: [] }
      ],

      auditRows: [
        { id: 301, key: "a301", ts: t - 120,  last: t - 120,  device: "Living Room TV",     mac: "64:16:66:c1:88:3f", label: "Living Room TV",     remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443, count: 48, reason: "telemetry", why: "telemetry", dir: "out", handled: false, text: "Blocked Smart TV ACR telemetry to acr.samsungcloudsolution.com:443", info: { desc: "Smart TV ACR telemetry to acr.samsungcloudsolution.com (TCP 443)", list: { list: "Smart TV Telemetry", covers: "Samsung Automatic Content Recognition", breaks: "Nothing — streaming apps keep working" } } },
        { id: 302, key: "a302", ts: t - 420,  last: t - 420,  device: "Living Room TV",     mac: "64:16:66:c1:88:3f", label: "Living Room TV",     remote: "osb-kr.samsungqbe.com",        proto: "tcp", port: 443, count: 19, reason: "telemetry", why: "telemetry", dir: "out", handled: false, text: "Blocked Samsung background telemetry to osb-kr.samsungqbe.com:443", info: { desc: "Samsung background analytics to osb-kr.samsungqbe.com (TCP 443)", list: { list: "Smart TV Telemetry", covers: "Samsung TV telemetry beacons", breaks: "Nothing" } } },
        { id: 303, key: "a303", ts: t - 780,  last: t - 780,  device: "Front Porch Camera", mac: "ec:71:db:04:7a:51", label: "Front Porch Camera", remote: "47.88.59.142",                 proto: "tcp", port: 443, count: 27, reason: "lan_only",  why: "local-only",dir: "out", handled: false, text: "Blocked Local-Only camera attempting outbound 47.88.59.142:443", info: { desc: "Outbound cloud phone-home to 47.88.59.142 (TCP 443) — Local-Only policy" } },
        { id: 304, key: "a304", ts: t - 1320, last: t - 1320, device: "Guest Tablet",       mac: "7c:2e:bd:63:40:98", label: "Guest Tablet",       remote: "log-ingestion.tiktokv.com",    proto: "tcp", port: 443, count: 11, reason: "telemetry", why: "telemetry", dir: "out", handled: false, text: "Blocked app analytics to log-ingestion.tiktokv.com:443", info: { desc: "App telemetry to log-ingestion.tiktokv.com (TCP 443)", list: { list: "IoT & App Telemetry", covers: "Background analytics & tracking", breaks: "Nothing" } } }
      ],

      logRows: [
        { id: 401, ts: t - 12,  last: t - 12,  first: t - 3612, count: 48, kind: "block",   device: "64:16:66:c1:88:3f", label: "Living Room TV",     remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443,  reason: "telemetry", text: "Blocked Smart TV Telemetry from Living Room TV to acr.samsungcloudsolution.com:443" },
        { id: 402, ts: t - 35,  last: t - 35,  first: t - 1835, count: 27, kind: "block",   device: "ec:71:db:04:7a:51", label: "Front Porch Camera", remote: "47.88.59.142",                 proto: "tcp", port: 443,  reason: "lan_only",  text: "Blocked Front Porch Camera (Local-Only) attempting outbound 47.88.59.142:443" },
        { id: 403, ts: t - 78,  last: t - 78,  first: t - 978,  count: 14, kind: "block",   device: "",                  label: "WAN",                remote: "91.214.124.88",                proto: "tcp", port: 23,   reason: "geo",       text: "Blocked inbound Telnet scan from 91.214.124.88 (RU)" },
        { id: 404, ts: t - 140, last: t - 140, first: t - 1440, count: 6,  kind: "block",   device: "00:11:32:9e:44:7c", label: "Synology NAS",       remote: "194.26.135.72",                proto: "tcp", port: 3389, reason: "threat",    text: "Blocked threat-feed host 194.26.135.72 probing RDP (TCP 3389)" },
        { id: 405, ts: t - 260, last: t - 260, first: t - 260,  count: 1,  kind: "device",  device: "7c:2e:bd:63:40:98", label: "Guest Tablet",       remote: "192.168.30.18",                proto: "",    port: 0,    reason: "new",       text: "New device Guest Tablet (Apple) appeared at 192.168.30.18" },
        { id: 406, ts: t - 410, last: t - 410, first: t - 410,  count: 1,  kind: "setting", device: "",                  label: "tony",               remote: "",                             proto: "",    port: 0,    reason: "setting",   text: "tony updated Threat & Telemetry feeds (HaGeZi + OISD + Spamhaus DROP)." }
      ],

      dnsQueries: [
        { ts: t - 3,  client: "192.168.10.10", device: "Tony's Workstation", q: "api.github.com",               qtype: "A",     action: "allowed", answer: "140.82.114.6",   ms: 12, list: "" },
        { ts: t - 7,  client: "192.168.20.41", device: "Living Room TV",     q: "acr.samsungcloudsolution.com", qtype: "A",     action: "blocked", answer: "0.0.0.0",        ms: 1,  list: "Smart TV Telemetry" },
        { ts: t - 11, client: "192.168.10.14", device: "iPhone 16 Pro",      q: "doubleclick.net",              qtype: "A",     action: "blocked", answer: "0.0.0.0",        ms: 1,  list: "OISD Big" },
        { ts: t - 15, client: "192.168.10.10", device: "Tony's Workstation", q: "nas.home.lan",                 qtype: "A",     action: "local",   answer: "192.168.10.20",  ms: 0,  list: "" },
        { ts: t - 21, client: "192.168.10.42", device: "Apple TV 4K",        q: "youtubei.googleapis.com",      qtype: "A",     action: "cached",  answer: "142.250.72.206", ms: 0,  list: "" },
        { ts: t - 28, client: "192.168.20.61", device: "Front Porch Camera", q: "p2p-cn.reolink.com",           qtype: "A",     action: "blocked", answer: "0.0.0.0",        ms: 1,  list: "IoT Telemetry" }
      ],

      dnsLists: [
        { id: "hagezi_pro", name: "HaGeZi Multi Pro",    url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt", enabled: true,  count: 142310, updated: t - 3600, fetched_at: t - 3600, builtin: true,  category: "Ads & Trackers" },
        { id: "oisd_big",   name: "OISD Big",            url: "https://big.oisd.nl/domainswild",                                           enabled: true,  count: 184920, updated: t - 3600, fetched_at: t - 3600, builtin: true,  category: "Ads & Trackers" },
        { id: "smart_tv",   name: "Smart TV Telemetry",  url: "builtin://smart-tv-telemetry",                                              enabled: true,  count: 4120,   updated: t - 3600, fetched_at: t - 3600, builtin: true,  category: "Telemetry" },
        { id: "iot_tel",    name: "IoT Telemetry",       url: "builtin://iot-telemetry",                                                   enabled: true,  count: 6840,   updated: t - 3600, fetched_at: t - 3600, builtin: true,  category: "Telemetry" },
        { id: "malware",    name: "Threat Intelligence", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.txt",  enabled: true,  count: 98400,  updated: t - 3600, fetched_at: t - 3600, builtin: true,  category: "Malware" }
      ],

      vlans: [
        { id: 1,  tag: 1,  name: "Home LAN", untagged: true,  cidr: "192.168.10.0/24", subnet: "192.168.10.0/24", gateway: "192.168.10.1", dhcp: true, isolate: false, internet: true,  devices: 5 },
        { id: 20, tag: 20, name: "IoT & TV", untagged: false, cidr: "192.168.20.0/24", subnet: "192.168.20.0/24", gateway: "192.168.20.1", dhcp: true, isolate: true,  internet: true,  devices: 4 },
        { id: 30, tag: 30, name: "Guest",    untagged: false, cidr: "192.168.30.0/24", subnet: "192.168.30.0/24", gateway: "192.168.30.1", dhcp: true, isolate: true,  internet: true,  devices: 1 }
      ],

      forwards: [
        { id: "fwd-1", name: "WireGuard VPN", proto: "udp", ext_from: 51820, ext_to: 51820, int_ip: "192.168.10.20", int_port: 51820, device_id: "00:11:32:9e:44:7c", device_name: "Synology NAS", enabled: true, state: "working" },
        { id: "fwd-2", name: "Home Assistant (TLS)", proto: "tcp", ext_from: 8443, ext_to: 8443, int_ip: "192.168.10.25", int_port: 8123, device_id: "dc:a6:32:77:10:a9", device_name: "Home Assistant", enabled: true, state: "working" }
      ],

      notifyDests: [
        { id: "n1", name: "Home Pushover / ntfy", url: "https://ntfy.sh/ibgeek-foil-alerts", events: ["new_device", "threat_block", "wan_change"], secret_made: true, last_sent: t - 580, last_result: "200 OK" }
      ],

      speedHistory: [
        { ts: t - 7200,  down_mbps: 938.4, up_mbps: 412.6, ping_ms: 8.2,  jitter_ms: 1.1, server: "Seattle, WA (Demo)" },
        { ts: t - 43200, down_mbps: 941.1, up_mbps: 408.9, ping_ms: 7.9,  jitter_ms: 0.9, server: "Seattle, WA (Demo)" }
      ],
      speedRunning: false,

      _wizard: {
        step: "Welcome",
        first: true,
        admin: false,
        user: "",
        placement: "router_switch",
        ports: [
          { name: "eth0", mac: "e4:5f:01:10:00:01", link: true,  speed: "1000Mb/s", ips: ["192.168.1.2/24"],  here: false, default_route: true },
          { name: "eth1", mac: "e4:5f:01:10:00:02", link: true,  speed: "1000Mb/s", ips: ["192.168.10.1/24"], here: true,  default_route: false },
          { name: "eth2", mac: "e4:5f:01:10:00:03", link: false, speed: "—",        ips: [],                  here: false, default_route: false }
        ],
        wan: "eth0",
        lan: ["eth1"],
        admin_port: 8443,
        safety: true,
        safety_hosts: ["192.168.10.10"],
        rollback_secs: 60,
        ip_mode: "fixed",
        fixed_ip: "192.168.10.1/24",
        gateway_ip: "192.168.10.254",
        dns_servers: "1.1.1.1, 9.9.9.9"
      }
    };
    return state;
  }

  let S = makeInitialState(INITIAL_MODE);

  // ---------- Helpers ----------
  function deviceSub(d) {
    const parts = [];
    if (d.vendor) parts.push(d.vendor);
    if (d.ip) parts.push(d.ip);
    parts.push(d.mac);
    return parts.join(" · ");
  }

  function formatDevice(d) {
    return Object.assign({}, d, {
      label: d.name || d.hostname || d.mac,
      sub: deviceSub(d),
      online: (now() - d.last_seen) < 120,
      auditing: d.audit_until > now()
    });
  }

  // ---------- Extra Interconnected State Initializer ----------
  function ensureExtendedState() {
    const t = now();
    if (S._extInit) return;
    S._extInit = true;
    S.daemon_start_ts = START_TS;
    S.daemon_uptime_base = 86400 * 14;
    S.hour12 = true;
    S.date_fmt = "mdy";
    S.admin_port = 8443;
    S.safety = true;
    S.safety_hosts = ["192.168.10.10"];
    S.log_days = 30;
    S.geo_on = true;
    S.ca_notice = false;
    S.cards = {};
    S.address = { mode: "dhcp", ip: "192.168.10.1", mask: "255.255.255.0", gateway: "192.168.10.1", dns: "1.1.1.1, 9.9.9.9" };
    S.wan_iface = "eth0";
    S.lan_ifaces = ["eth1"];
    S.wan2_iface = "";
    S.port_defs = [
      { name: "eth0", role: "wan", mac: "e4:5f:01:10:00:01", link: true,  speed: "1000Mb/s", speed_mbps: 1000, here: false, default_route: true },
      { name: "eth1", role: "lan", mac: "e4:5f:01:10:00:02", link: true,  speed: "1000Mb/s", speed_mbps: 1000, here: true,  default_route: false },
      { name: "eth2", role: "unused", mac: "e4:5f:01:10:00:03", link: false, speed: "—", speed_mbps: 0, here: false, default_route: false }
    ];

    // Normalize device fields for full interactivity
    S.devices.forEach((d, idx) => {
      if (d.paused_until === undefined) d.paused_until = 0;
      if (d.audit_until === undefined) d.audit_until = 0;
      if (!d.telemetry_mode) d.telemetry_mode = d.telemetry === false ? "off" : "follow";
      if (!Array.isArray(d.allow)) d.allow = [];
      if (!Array.isArray(d.deny)) d.deny = [];
      if (d.vlan_id === undefined) d.vlan_id = d.ip.startsWith("192.168.20.") ? 20 : d.ip.startsWith("192.168.30.") ? 30 : 1;
      if (d.reserved === undefined) d.reserved = (d.policy === "trusted" || idx < 3);
      if (!d.qos) d.qos = idx === 0 ? "high" : "normal";
      if (d.dns_lists === undefined) d.dns_lists = null; // null = follow global
      if (d.base_down === undefined) d.base_down = d.down_rate || 450000;
      if (d.base_up === undefined) d.base_up = d.up_rate || 120000;
    });

    // Firewall feeds state
    S.feeds = [
      { id: "spamhaus",  name: "Spamhaus DROP & EDROP",   kind: "threat",    entries: 1482,  used: true, off: false, fetched_at: t - 3600 },
      { id: "feodo",     name: "Abuse.ch Feodo Tracker",  kind: "threat",    entries: 412,   used: true, off: false, fetched_at: t - 3600 },
      { id: "cins",      name: "CINS Army Bad IPs",       kind: "threat",    entries: 15000, used: true, off: false, fetched_at: t - 3600 },
      { id: "telemetry", name: "Smart TV & IoT Telemetry",kind: "telemetry", entries: 10960, used: true, off: false, fetched_at: t - 7200 }
    ];

    // Coach items state
    S.coachDismissed = [];

    // DNS full state
    S.dns_paused_until = 0;
    S.dns_cache_on = true;
    S.dns_cache_size = 10000;
    S.dns_cache_count = 3842;
    S.dns_rate_on = true;
    S.dns_rate_limit = 60;
    S.dns_keep_days = 7;
    S.dns_rebind_protect = true;
    S.dns_rebind_ok = ["plex.direct"];
    S.dns_dnssec = true;
    S.dns_encrypted_only = true;
    S.dns_order = "fastest";
    S.dns_via = "dot";
    S.dns_local_domain = "home.lan";
    S.dns_update_time = "03:30";
    S.dnsLists = (S.dnsLists || []).map((l, i) => ({
      id: l.id || ("list-" + (i + 1)),
      name: l.name,
      url: l.url || ("https://lists.ibgeek.me/" + (l.id || ("list-" + (i + 1))) + ".txt"),
      on: l.on !== undefined ? !!l.on : (l.enabled !== undefined ? !!l.enabled : true),
      enabled: l.on !== undefined ? !!l.on : (l.enabled !== undefined ? !!l.enabled : true),
      domains: l.domains || l.count || 24000,
      fetched_at: l.fetched_at || (t - 7200),
      starter: i < 3
    }));
    S.dnsUpstreams = [
      { id: "cf-dot", name: "Cloudflare", addr: "1.1.1.1:853", address: "tls://1.1.1.1:853 (cloudflare-dns.com)", proto: "dot", on: true,  ok: true, state: "ok", ms: 9 },
      { id: "q9-dot", name: "Quad9",      addr: "9.9.9.9:853", address: "tls://9.9.9.9:853 (dns.quad9.net)",      proto: "dot", on: true,  ok: true, state: "ok", ms: 14 },
      { id: "mb-doh", name: "Mullvad",    addr: "https://dns.mullvad.net/dns-query", address: "https://dns.mullvad.net/dns-query", proto: "doh", on: false, ok: true, state: "ok", ms: 21 }
    ];
    S.dnsRecords = [
      { id: "rec-1", name: "foil.home.lan", type: "A", answer: "192.168.10.1" },
      { id: "rec-2", name: "nas.home.lan",  type: "A", answer: "192.168.10.20" },
      { id: "rec-3", name: "ha.home.lan",   type: "A", answer: "192.168.10.25" },
      { id: "rec-4", name: "proxmox.home.lan", type: "A", answer: "192.168.10.30" }
    ];
    S.dnsForwards = [
      { id: "dfwd-1", match: "corp.internal", to: "10.20.0.53" }
    ];
    // Normalize initial dnsQueries so every row has domain/t/result/why/type/ms/device/ip
    S.dnsQueries = (S.dnsQueries || []).map((r) => ({
      t: r.t || r.ts || t,
      device: r.device || "Tony's Workstation",
      ip: r.ip || r.client || "192.168.10.10",
      domain: r.domain || r.q || "api.github.com",
      type: r.type || r.qtype || "A",
      result: r.result || r.action || "allowed",
      why: r.why || r.reason || (r.list || ((r.result || r.action) === "blocked" ? "blocklist" : (r.result || r.action) === "cached" ? "cache" : "upstream")),
      ms: r.ms != null ? r.ms : 8
    }));

    // Router full state
    S.wanCfg = {
      mode: "dhcp",
      port: "eth0",
      ip: "98.142.64.21",
      gateway: "98.142.64.1",
      dns: ["1.1.1.1", "9.9.9.9"],
      fixed: { ip: "98.142.64.21", prefix: 24, gateway: "98.142.64.1", dns: "1.1.1.1, 9.9.9.9" },
      pppoe: { user: "", pass: "", service: "" },
      mtu: 1500,
      mac_clone: "",
      ipv6: { mode: "off", pd_len: 56, prefix: "", addr: "" }
    };
    S.dhcpCfg = {
      lan_ip: "192.168.10.1",
      prefix_len: 24,
      start: "192.168.10.50",
      end: "192.168.10.220",
      lease_secs: 86400,
      dns_ip: "192.168.10.1",
      dns: { source: "foil", servers: ["1.1.1.1", "9.9.9.9"] }
    };
    S.vlanRules = {
      "1":  { "20": "allowed", "30": "blocked", "wan": "allowed" },
      "20": { "1": "blocked",  "30": "blocked", "wan": "allowed" },
      "30": { "1": "blocked",  "20": "blocked", "wan": "allowed" }
    };
    S.vlanDnsChoice = {
      "1":  { mode: "all",  lists: [] },
      "20": { mode: "all",  lists: [] },
      "30": { mode: "only", lists: ["HaGeZi Multi Pro", "Threat Intelligence"] }
    };
    S.upnpCfg = {
      on: false,
      mappings: [
        { id: "upnp-1", proto: "udp", ext_port: 3074, int_ip: "192.168.10.42", int_port: 3074, desc: "Xbox Live", lease_secs: 3200 }
      ]
    };
    S.natLoopback = true;
    S.vpnCfg = {
      on: true,
      port: 51820,
      subnet: "10.66.0.1/24",
      endpoint: "98.142.64.21:51820",
      public_key: "fG7kM9x2L4pQ8vR1nT5wY0zC3bN6jH8sD2aE4uI7mK0=",
      peers: [
        { id: "p1", name: "Tony's iPhone (Road Warrior)", ip: "10.66.0.2", pubkey: "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9=", last_handshake: t - 42, rx_bytes: 18400000, tx_bytes: 6200000, active: true },
        { id: "p2", name: "Travel Laptop", ip: "10.66.0.3", pubkey: "zY9xW7vU5tS3rQ1pO9nM7lK5jI3hG1fE9dC7bA5zY3=", last_handshake: t - 86400 * 2, rx_bytes: 94000000, tx_bytes: 21000000, active: false }
      ]
    };
    S.qosCfg = {
      state: "ready",
      on: true,
      tier: "cake",
      down_mbps: 900,
      up_mbps: 400,
      auto_tune: true,
      capabilities: { supported: true, label: "CAKE", note: "Low-latency fair queuing active on eth0.", cake: true, fq_codel: true, ifb: true },
      latency: { idle_ms: 7.4, loaded_ms: 9.1, grade: "A+" }
    };
    S.multiwanCfg = {
      state: "ready",
      on: true,
      enabled: true,
      mode: "failover",
      active: "primary",
      primary_ok: true,
      backup_ok: true,
      backup_iface: "eth2",
      last_probe_at: t - 12,
      last_switch_at: 0,
      failover_count: 0,
      primary: { id: "primary", name: "Fiber WAN (eth0)", port: "eth0", state: "up", ip: "98.142.64.21", latency_ms: 8, loss_pct: 0 },
      backup:  { id: "backup",  name: "5G / Backup WAN (eth2)", port: "eth2", state: "standby", ip: "172.20.14.8", latency_ms: 29, loss_pct: 0 },
      wans: [
        { id: "primary", port: "eth0", state: "up",      ip: "98.142.64.21", latency_ms: 8 },
        { id: "backup",  port: "eth2", state: "standby", ip: "172.20.14.8",  latency_ms: 29 }
      ]
    };

    // Users & sessions
    S.usersList = [
      { name: "tony", role: "admin", web: true, api: true, has_key: true, key_hint: "fgk_9a2c…e81f", key_used: t - 320, key_from: "192.168.10.10", perms: API_PERMS.map((p) => p.id) },
      { name: "ha-monitor", role: "viewer", web: false, api: true, has_key: true, key_hint: "fgk_41b0…c309", key_used: t - 45, key_from: "192.168.10.25", perms: ["status", "devices", "alerts"] }
    ];
    S.sessionsList = [
      { id: "sess-demo-1", user: "tony", ip: "192.168.10.10", since: START_TS, last: t, started: START_TS, current: true },
      { id: "sess-demo-2", user: "tony", ip: "192.168.10.14", since: t - 7200, last: t - 180, started: t - 7200, current: false }
    ];

    // Certs
    S.certState = {
      ca_installed: true,
      ca_thumbprint: "9F:3A:81:C4:22:7B:E0:19:4D:82:11:0A:55:F2:C8:3E:71:99:4B:D0",
      names: ["foil.home.lan", "192.168.10.1", "localhost"],
      ca: {
        subject: "CN=FoilGateway Local Root CA",
        issuer: "CN=FoilGateway Local Root CA",
        valid_from: "2026-01-01",
        valid_to: "2036-01-01",
        not_after: Math.floor(Date.UTC(2036, 0, 1) / 1000),
        sha256: "9F:3A:81:C4:22:7B:E0:19:4D:82:11:0A:55:F2:C8:3E:71:99:4B:D0"
      },
      server: {
        subject: "CN=foil.home.lan",
        names: ["foil.home.lan", "192.168.10.1", "localhost"],
        sans: ["foil.home.lan", "192.168.10.1", "localhost"],
        valid_from: "2026-11-01",
        valid_to: "2027-11-01",
        not_after: Math.floor(Date.UTC(2027, 10, 1) / 1000),
        sha256: "4B:12:9C:AA:08:3F:D1:77:2E:64:10:88:3A:E5:0C:91:22:7F:1A:44"
      }
    };

    // Notify recent sends
    S.notifySeq = 10;
    S.notifyDests = (S.notifyDests || []).map((d) => ({
      id: d.id,
      name: d.name,
      url: d.url,
      pin: d.pin || "",
      events: Array.isArray(d.events) ? d.events : ["new_device", "look", "settings", "update", "started"],
      local_ok: !!d.local_ok,
      secret_made: d.secret_made && typeof d.secret_made === "number" ? d.secret_made : (t - 86400 * 12),
      last_sent: d.last_sent || (t - 580),
      last_result: "delivered"
    }));
    S.notifyRecent = [
      { seq: 1, at: t - 580, to: (S.notifyDests[0] && S.notifyDests[0].name) || "Home Pushover / ntfy", what: "New device: Guest Tablet (192.168.30.18) joined VLAN 30", result: "delivered", error: "" },
      { seq: 2, at: t - 3600, to: (S.notifyDests[0] && S.notifyDests[0].name) || "Home Pushover / ntfy", what: "Gateway started: FoilGateway " + DEMO_VERSION + " is online and filtering", result: "delivered", error: "" }
    ];

    // Storage & Backups
    S.storageCfg = {
      on: true,
      state: "using",
      space: "ok",
      drive: { uuid: "usb-samsung-t7-001", name: "Samsung T7 USB SSD", dev: "/dev/sda1", fs: "ext4", size: 256 * 1024 * 1024 * 1024, used: 18 * 1024 * 1024 * 1024, free: 238 * 1024 * 1024 * 1024 },
      drives: [
        { uuid: "usb-samsung-t7-001", name: "Samsung T7 USB SSD", dev: "/dev/sda1", fs: "ext4", size: 256 * 1024 * 1024 * 1024, used: 18 * 1024 * 1024 * 1024, free: 238 * 1024 * 1024 * 1024 },
        { uuid: "usb-sandisk-64-002", name: "SanDisk Ultra 64GB", dev: "/dev/sdb1", fs: "vfat", size: 64 * 1024 * 1024 * 1024, used: 2 * 1024 * 1024 * 1024, free: 62 * 1024 * 1024 * 1024 }
      ],
      dest: { logs: "drive", backups: "drive" },
      schedule: { on: true, every: "daily", days: [0, 1, 2, 3, 4, 5, 6], time: "03:00", keep: 14, next: t + 3600 * 6 },
      backups: {
        list: [
          { id: "bkp-1", at: t - 3600 * 6, size: 328 * 1024, kind: "scheduled", label: "Daily backup" },
          { id: "bkp-2", at: t - 86400,    size: 318 * 1024, kind: "scheduled", label: "Daily backup" },
          { id: "bkp-3", at: t - 86400 * 3,size: 304 * 1024, kind: "manual",    label: "Manual backup" }
        ],
        last: { at: t - 3600 * 6, ok: true },
        missed: null,
        restore: null
      }
    };
    S.snapshots = [
      { id: "snap-1", ts: t - 86400,     at: t - 86400,     timestamp: t - 86400,     label: "Before v3.0.1 upgrade", reason: "Before v3.0.1 upgrade", size_kb: 312, size_bytes: 319488 },
      { id: "snap-2", ts: t - 86400 * 7, at: t - 86400 * 7, timestamp: t - 86400 * 7, label: "Weekly auto-snapshot",  reason: "Weekly auto-snapshot",  size_kb: 298, size_bytes: 305152 }
    ];

    // Speed test
    S.speedState = {
      state: "done",
      progress: 100,
      result: {
        at: t - 3600,
        download_mbps: 938.4,
        upload_mbps: 414.2,
        ping_ms: 7.8,
        jitter_ms: 0.9,
        server: "Seattle, WA (Demo)"
      },
      history: [
        { at: t - 3600,  download_mbps: 938.4, upload_mbps: 414.2, ping_ms: 7.8, jitter_ms: 0.9, server: "Seattle, WA (Demo)" },
        { at: t - 43200, download_mbps: 929.1, upload_mbps: 406.5, ping_ms: 8.1, jitter_ms: 1.1, server: "Seattle, WA (Demo)" }
      ]
    };
  }
  ensureExtendedState();

  function addLog(kind, text, extra) {
    S.nextLogId += 1;
    const _t = now();
    const row = Object.assign({
      id: S.nextLogId,
      ts: _t,
      last: _t,
      first: _t,
      count: 1,
      kind,
      device: "",
      label: "FoilGateway",
      remote: "",
      proto: "",
      port: 0,
      reason: "",
      text
    }, extra || {});
    S.logRows.unshift(row);
    if (S.logRows.length > 150) S.logRows.length = 150;
    emitSse("log", row);
    return row;
  }

  function hostInList(host, list) {
    if (!host || !Array.isArray(list)) return false;
    const h = host.toLowerCase();
    return list.some((entry) => {
      const e = String(entry || "").toLowerCase().trim();
      return e && (h === e || h.endsWith("." + e));
    });
  }

  function isDeviceBlockedFromInternet(dev) {
    if (!dev) return true;
    const t = now();
    if (!dev.online) return true;
    if (S.fw_mode === "block_all") return true;
    if (dev.policy === "block" || dev.policy === "lan" || dev.policy === "lan_only") return true;
    if (dev.paused_until && dev.paused_until > t) return true;
    return false;
  }

  function isPortBlockedWan(proto, port, dev) {
    const p = S.ports.find((x) => x.proto === proto && Number(x.port) === Number(port));
    if (!p) return false;
    if (dev && Array.isArray(p.own_devices)) {
      const ov = p.own_devices.find((o) => o.mac === dev.mac);
      if (ov) {
        if (ov.choice === "allow") return false;
        if (ov.choice === "block_wan" || ov.choice === "block_both") return true;
      }
    }
    return p.choice === "block_wan" || p.choice === "block_both";
  }

  function evaluateFlowBlockReason(f, dev) {
    const t = now();
    if (!dev) return null;
    if (S.fw_mode === "block_all") return "block_all";
    if (dev.audit_until && dev.audit_until > t) return null; // auditing lets it through while logging
    if (S.fw_mode === "audit") return null;
    if (dev.policy === "block") return "device_block";
    if (dev.policy === "lan" || dev.policy === "lan_only") return "lan_only";
    if (dev.paused_until && dev.paused_until > t) return "paused";
    if (hostInList(f.host, dev.allow) || hostInList(f.host, S.white)) return null;
    if (hostInList(f.host, dev.deny) || hostInList(f.host, S.black)) return "blacklist";
    if (f.cc && S.countries.includes(f.cc)) return "geo";
    if (f.port === 853 && S.block_dot) return "dot";
    if (isPortBlockedWan(f.proto, f.port, dev)) return "port";
    if (f.reason === "telemetry") {
      if (dev.telemetry_mode === "off") return null;
      if (dev.telemetry_mode === "on" || S.telemetry_all) return "telemetry";
      return null;
    }
    if (f.reason === "threat" && S.threats) return "threat";
    if (f.reason === "geo" && (!f.cc || S.countries.includes(f.cc))) return "geo";
    return null;
  }

  function buildConns(deviceMac) {
    ensureExtendedState();
    const t = now();
    const allowedList = [];
    const allowedFlows = [];
    const blockedFlows = [];
    const allowedCountries = {};
    const blockedCountries = {};

    FLOW_POOL_ALLOWED.forEach((f, i) => {
      const dev = S.devices[f.devIdx] || S.devices[0];
      if (!dev.online) return;
      if (deviceMac && dev.mac !== deviceMac) return;
      const wave = 0.72 + 0.52 * Math.abs(Math.sin((S.simTick + i * 1.7) * 0.6));
      const rate = Math.round((f.bps || 320000) * wave);
      const bytes = rate * 18;
      const blockWhy = evaluateFlowBlockReason(f, dev);
      if (blockWhy) {
        blockedFlows.push({
          lat: f.lat, lon: f.lon,
          dir: i % 4 === 0 ? "in" : "out",
          bytes, rate,
          n: 2 + ((S.simTick + i) % 9),
          devices: [dev.name],
          names: [f.host],
          dest: f.city || (ALL_COUNTRIES[f.cc] || f.cc),
          cc: f.cc,
          blocked: true,
          reason: blockWhy
        });
        blockedCountries[f.cc] = (blockedCountries[f.cc] || 0) + 1;
        return;
      }
      const portWhat = f.port === 443 ? "HTTPS" : f.port === 80 ? "HTTP" : f.port === 53 ? "DNS" : f.port === 853 ? "DoT" : f.port === 22 ? "SSH" : f.port === 123 ? "NTP" : "App";
      allowedList.push({
        device: dev.name,
        mac: dev.mac,
        label: dev.name,
        ip: dev.ip,
        remote: f.remote,
        domain: f.host,
        host: f.host,
        owner: f.city || (ALL_COUNTRIES[f.cc] || f.cc),
        proto: f.proto,
        port: f.port,
        what: portWhat,
        cc: f.cc,
        country: ALL_COUNTRIES[f.cc] || f.cc,
        place: { country: ALL_COUNTRIES[f.cc] || f.cc, city: f.city || "", cc: f.cc },
        city: f.city,
        bps: rate,
        bytes,
        dir: i % 3 === 0 ? "out" : "in",
        since: t - (35 + i * 17)
      });
      allowedFlows.push({
        lat: f.lat, lon: f.lon,
        dir: i % 3 === 0 ? "out" : "in",
        bytes, rate,
        n: 1 + ((S.simTick + i) % 5),
        devices: [dev.name],
        names: [f.host],
        dest: f.city || (ALL_COUNTRIES[f.cc] || f.cc),
        cc: f.cc,
        blocked: false
      });
      allowedCountries[f.cc] = (allowedCountries[f.cc] || 0) + 1;
    });

    FLOW_POOL_BLOCKED.forEach((f, i) => {
      const dev = S.devices[f.devIdx] || S.devices[0];
      if (!dev.online) return;
      if (deviceMac && dev.mac !== deviceMac) return;
      const blockWhy = evaluateFlowBlockReason(f, dev);
      const wave = 0.7 + 0.5 * Math.abs(Math.cos((S.simTick + i * 2.1) * 0.55));
      const rate = Math.round(48000 * (i + 1) * wave);
      const bytes = rate * 12;
      if (!blockWhy) {
        // User explicitly allowed this host or disabled telemetry/threats -> it now flows!
        allowedList.push({
          device: dev.name, mac: dev.mac, label: dev.name, ip: dev.ip,
          remote: f.remote, domain: f.host, host: f.host, owner: f.city || "",
          proto: f.proto, port: f.port, what: f.port === 443 ? "HTTPS" : "App",
          cc: f.cc, country: ALL_COUNTRIES[f.cc] || f.cc,
          place: { country: ALL_COUNTRIES[f.cc] || f.cc, city: f.city || "", cc: f.cc },
          city: f.city, bps: rate, bytes, dir: "out", since: t - (20 + i * 11)
        });
        allowedFlows.push({
          lat: f.lat, lon: f.lon, dir: "out", bytes, rate,
          n: 1 + ((S.simTick + i) % 4),
          devices: [dev.name], names: [f.host],
          dest: f.city || (ALL_COUNTRIES[f.cc] || f.cc), cc: f.cc, blocked: false
        });
        allowedCountries[f.cc] = (allowedCountries[f.cc] || 0) + 1;
        return;
      }
      blockedFlows.push({
        lat: f.lat, lon: f.lon,
        dir: f.reason === "geo" ? "in" : "out",
        bytes, rate,
        n: 4 + ((S.simTick + i * 3) % 19),
        devices: [dev.name],
        names: [f.host],
        dest: f.city || (ALL_COUNTRIES[f.cc] || f.cc),
        cc: f.cc,
        blocked: true,
        reason: blockWhy
      });
      blockedCountries[f.cc] = (blockedCountries[f.cc] || 0) + 1;
    });

    return {
      list: allowedList,
      map: {
        flows: allowedFlows,
        countries: Object.keys(allowedCountries),
        counts: allowedCountries,
        blocked: false
      },
      blockedMap: {
        flows: blockedFlows,
        countries: Object.keys(blockedCountries),
        counts: blockedCountries,
        blocked: true
      }
    };
  }

  function buildBlockedMap() {
    return buildConns(null).blockedMap;
  }

  function buildStatus() {
    ensureExtendedState();
    const t = now();
    const onlineCount = S.devices.filter((d) => d.online && (t - d.last_seen < 120)).length;
    const newCount = S.devices.filter((d) => d.new).length;
    const unhandledAlerts = S.alerts.filter((a) => !a.handled).length;
    const auditing = S.devices.filter((d) => d.audit_until > t).map((d) => ({ mac: d.mac, label: d.name, until: d.audit_until }));
    const uptime = 86400 * 14 + (t - START_TS);
    const daemonUptime = S.daemon_uptime_base + (t - S.daemon_start_ts);
    const downBps = S.fw_mode === "block_all" ? 0 : S.wan_down_bps;
    const upBps = S.fw_mode === "block_all" ? 0 : S.wan_up_bps;
    const out = {
      ok: true,
      user: S.user,
      admin: true,
      role: S.role,
      perms: API_PERMS.map((p) => p.id),
      version: DEMO_VERSION,
      os: "linux",
      arch: "x86_64",
      board: "Mini PC (Dual 2.5GbE · Demo)",
      host: "foil-demo",
      in_path: true,
      path_ok: true,
      path_note: S.router_on ? "Router active (eth0 WAN -> eth1 LAN)" : "Inline bridge active (eth0 <-> eth1)",
      mode: S.fw_mode,
      preset: S.preset,
      auditing,
      wan_bps: [downBps, upBps],
      lan_bps: [upBps, downBps],
      telemetry_all: S.telemetry_all,
      telemetry_hosts: 10960,
      strict_ports: 12,
      preset_chip: S.preset,
      wan: { name: S.wan_iface, link: true, speed: "1000Mb/s", mac: "e4:5f:01:10:00:01", ips: [S.router_on ? S.wanCfg.ip + "/24" : S.address.ip + "/24"] },
      lan: { name: S.lan_ifaces[0] || "eth1", link: true, speed: "1000Mb/s", mac: "e4:5f:01:10:00:02", ips: [S.dhcpCfg.lan_ip + "/24"] },
      wan_name: S.wan_iface,
      lan_name: S.lan_ifaces[0] || "eth1",
      lans: S.lan_ifaces.slice(),
      filtering: S.fw_mode !== "audit",
      bridge: true,
      uptime,
      uptime_secs: uptime,
      daemon_uptime: daemonUptime,
      cpu: 7 + (S.simTick % 6),
      temp: 43 + (S.simTick % 3),
      mem_used: 34 * 1024 * 1024,
      mem_total: 2048 * 1024 * 1024,
      disk_used: 2104 * 1024 * 1024,
      disk_total: 16384 * 1024 * 1024,
      blocked_today: S.blocked_today,
      blocked_usual: 1640,
      blocked_alarm_today: 18,
      blocked_alarm_usual: 14,
      alarm_quiet: false,
      cards: Object.assign({}, S.cards),
      new_devices: newCount,
      pending: null,
      safety: S.safety,
      now: t,
      offset: -28800,
      timezone: S.timezone,
      hour12: S.hour12,
      date_fmt: S.date_fmt,
      rollback_secs: 180,
      admin_from: S.admin_from,
      admin_nudge: false,
      ca_notice: S.ca_notice,
      hold: null,
      white_expiry: S.white_expiry,
      update_available: null,
      layout: S.layout,
      theme: S.theme,
      setup: S.setupMode,
      setup_mode: S.setupMode,
      placement: S.placement,
      router_on: S.router_on,
      dns_on: S.dns_on,
      online: onlineCount,
      devices: S.devices.length,
      alerts: unhandledAlerts,
      modules: {
        router: { on: S.router_on, available: true, enabled: S.router_on },
        dns:    { on: S.dns_on,    available: true, enabled: S.dns_on }
      },
      demo: true
    };
    if (S.router_on) {
      out.router = { wan_up: true, wan_ip: S.wanCfg.ip, leases: S.devices.length, vpn_peers: S.vpnCfg.peers.filter((p) => p.active).length };
    }
    return out;
  }

  function buildSummary() {
    const t = now();
    const online = S.devices.filter((d) => d.online && (t - d.last_seen < 120)).length;
    const locked = S.devices.filter((d) => d.policy === "block" || d.policy === "lan" || d.policy === "lan_only" || (d.paused_until > t)).length;
    return {
      devices_online: online,
      devices_total: S.devices.length,
      devices_locked: locked,
      blocked_today: S.blocked_today,
      telemetry_today: S.telemetry_today,
      dns_blocked_today: S.dns_blocked_today,
      dns_queries_today: S.dns_queries_today
    };
  }

  function buildHealthReport() {
    ensureExtendedState();
    const t = now();
    const m = S.multiwanCfg;
    const activeWan = m.active === "backup" ? m.backup : m.primary;
    const checks = [
      { id: "path",     label: "Traffic path",      name: "Traffic path",      ok: true, detail: S.router_on ? "Routing active on eth0 (WAN) and eth1 (LAN)." : "Inline bridge active across eth0 and eth1." },
      { id: "firewall", label: "Firewall engine",   name: "Firewall engine",   ok: true, detail: "nftables active (" + S.fw_mode + " mode, " + S.preset + " profile)." },
      { id: "dns",      label: "DNS & blocklists",  name: "DNS & blocklists",  ok: S.dns_on, detail: S.dns_on ? ("Running on " + S.dhcpCfg.lan_ip + ":53 with " + S.dnsLists.filter((l) => l.on).length + " active blocklists.") : "DNS module is turned off." },
      { id: "feeds",    label: "Threat feeds",      name: "Threat feeds",      ok: S.threats, detail: S.threats ? "All threat & telemetry feeds loaded and fresh." : "Threat feeds are turned off." },
      { id: "storage",  label: "Storage & backups", name: "Storage & backups", ok: true, detail: S.storageCfg.on ? ("External SSD mounted (" + S.storageCfg.backups.list.length + " backups kept).") : "Built-in storage healthy (14.2 GB free)." }
    ];
    const okCount = checks.filter((c) => c.ok).length;
    return {
      status: buildStatus(),
      ok: okCount === checks.length,
      healthy: okCount === checks.length,
      score: Math.round((okCount / checks.length) * 100),
      ran_at: t - 90,
      checks,
      multiwan: {
        state: m.state,
        on: S.router_on && m.on,
        enabled: S.router_on && m.enabled,
        mode: m.mode,
        active: m.active,
        primary_ok: m.primary_ok !== false,
        backup_ok: m.backup_ok !== false,
        backup_iface: m.backup_iface || m.backup.port,
        last_probe_at: t - 12,
        last_switch_at: m.last_switch_at || 0,
        failover_count: m.failover_count || 0,
        primary: Object.assign({}, m.primary, { state: m.active === "primary" ? "up" : "standby" }),
        backup:  Object.assign({}, m.backup,  { state: m.active === "backup"  ? "up" : "standby" }),
        wans: [
          { id: "primary", port: m.primary.port, state: m.active === "primary" ? "up" : "standby", ip: m.primary.ip, latency_ms: m.primary.latency_ms },
          { id: "backup",  port: m.backup.port,  state: m.active === "backup"  ? "up" : "standby", ip: m.backup.ip,  latency_ms: m.backup.latency_ms }
        ],
        active_ip: activeWan.ip
      }
    };
  }

  function buildFirewall(withRules) {
    ensureExtendedState();
    const t = now();
    const presets = [
      { id: "relaxed",  name: "Relaxed",  label: "Relaxed",  one_line: "Threat feeds on; minimal restrictions for maximum compatibility.", desc: "Threat feeds on; minimal restrictions.", current: S.preset === "relaxed" },
      { id: "balanced", name: "Balanced", label: "Balanced", one_line: "Blocks threats, Smart TV & IoT telemetry, and risky WAN ports.",  desc: "Blocks threats, Smart TV/IoT telemetry, and risky WAN ports.", current: S.preset === "balanced" },
      { id: "strict",   name: "Strict",   label: "Strict",   one_line: "Adds VPN/DoT bypass blocks and quarantines new devices to LAN.",   desc: "Adds VPN/DoT blocks and quarantines new devices to Local-Only.", current: S.preset === "strict" },
      { id: "fortnox",  name: "Paranoid", label: "Paranoid", one_line: "Maximum lockdown: strict outbound ports, geo-blocking, and IPv6 off.", desc: "Maximum lockdown: strict ports, geo-blocking, IPv6 & bypass blocks.", current: S.preset === "fortnox" }
    ];
    const l2 = [
      { id: "lldp", name: "LLDP", label: "LLDP (Link Layer Discovery)", desc: "Link Layer Discovery Protocol", packets: 14, bytes: 1820, last: t - 45,  blocked: S.l2_block.includes("lldp"), devices: [{ label: "Synology NAS", packets: 14, bytes: 1820, last: t - 45 }] },
      { id: "cdp",  name: "CDP",  label: "CDP (Cisco Discovery)",       desc: "Cisco Discovery Protocol",      packets: 0,  bytes: 0,    last: 0,       blocked: S.l2_block.includes("cdp"),  devices: [] },
      { id: "stp",  name: "STP",  label: "STP (Spanning Tree BPDUs)",   desc: "Spanning Tree BPDUs",           packets: 42, bytes: 2520, last: t - 12,  blocked: S.l2_block.includes("stp"),  devices: [{ label: "Core Switch", packets: 42, bytes: 2520, last: t - 12 }] },
      { id: "wol",  name: "WoL",  label: "WoL (Wake-on-LAN)",           desc: "Wake-on-LAN magic packets",     packets: 2,  bytes: 204,  last: t - 920, blocked: S.l2_block.includes("wol"),  devices: [{ label: "Tony's Workstation", packets: 2, bytes: 204, last: t - 920 }] }
    ];
    const white = S.white.map((e) => ({ entry: e, addresses: 2, site: true, shared_with: [], overridden_by: [] }));
    const black = S.black.map((e) => ({ entry: e, addresses: 4, site: true, shared_with: [], overridden_by: [] }));
    const ruleLines = [
      "table inet foilgateway {",
      "  chain forward {",
      "    type filter hook forward priority 0; policy " + (S.fw_mode === "block_all" ? "drop" : "accept") + ";",
      "    ct state established,related accept"
    ];
    if (S.threats) ruleLines.push('    ip daddr @threats drop comment "Threat feeds"');
    if (S.telemetry_all) ruleLines.push('    ip daddr @telemetry drop comment "Smart TV & IoT telemetry"');
    if (S.block_dot) ruleLines.push('    tcp dport 853 drop comment "Block DoT bypass"');
    if (S.block_vpn) ruleLines.push('    udp dport { 500, 1194, 4500, 51820 } drop comment "Block VPN bypass"');
    if (S.countries.length) ruleLines.push('    ip daddr @geo_' + S.countries.join("_").toLowerCase() + ' drop comment "Country blocks: ' + S.countries.join(", ") + '"');
    S.devices.filter((d) => d.policy === "block" || d.policy === "lan" || d.policy === "lan_only" || (d.paused_until > t)).forEach((d) => {
      ruleLines.push('    ip saddr ' + d.ip + ' oifname "' + S.wan_iface + '" drop comment "' + d.name + ' (' + (d.paused_until > t ? "paused" : d.policy) + ')"');
    });
    ruleLines.push("  }", "}");
    return {
      status: buildStatus(),
      mode: S.fw_mode,
      threats: S.threats,
      telemetry_all: S.telemetry_all,
      telemetry_hosts: 10960,
      strict_ports: 12,
      block_ipv6: S.block_ipv6,
      block_vpn: S.block_vpn,
      block_dot: S.block_dot,
      white_expiry: S.white_expiry,
      dns_proxy: S.dns_proxy,
      sticky_identity: S.sticky_identity,
      deep_detect: S.deep_detect,
      detection: { enabled: S.deep_detect, ok: true, signatures: 1420, inspected: 98420 + S.simTick * 42 },
      peer_filter: S.peer_filter,
      peer_filter_available: true,
      l2,
      l2_block: S.l2_block,
      preset: S.preset,
      preset_chip: (presets.find((p) => p.id === S.preset) || presets[1]).label,
      presets,
      doh_warning: S.threats || S.block_dot,
      rdp_external: false,
      rdp_lan_blocked: true,
      gateway_wan_ports: S.router_on && S.vpnCfg.on ? [{ proto: "udp", port: S.vpnCfg.port, what: "WireGuard VPN", link: "/router/vpn" }] : [],
      white,
      black,
      countries: S.countries,
      all_countries: ALL_COUNTRIES,
      new_devices: S.new_devices,
      feeds: S.feeds,
      geo: { on: S.geo_on, loaded: S.geo_on, ready: S.geo_on, month: "2026-12", size_note: "about 30 MB", error: "", updated: t - 86400, count: Object.keys(ALL_COUNTRIES).length, ip_ranges: 412800 },
      summary: buildSummary(),
      geo_job: null,
      placement: S.placement,
      admin_from: S.admin_from,
      ssh_from: S.ssh_from,
      rules: withRules ? ruleLines.join("\n") : ""
    };
  }

  function buildTroubleshoot(mac, outcome) {
    const devList = S.devices.map(formatDevice);
    const chosen = mac ? (devList.find((d) => d.mac === mac) || null) : null;
    const groups = [];
    if (chosen) {
      const rawDev = S.devices.find((d) => d.mac === chosen.mac) || S.devices[0];
      FLOW_POOL_BLOCKED.forEach((f, idx) => {
        if (S.devices[f.devIdx] && S.devices[f.devIdx].mac === rawDev.mac) {
          const why = evaluateFlowBlockReason(f, rawDev);
          if (why) {
            groups.push({
              reason: why,
              label: f.list || "Firewall rule",
              count: 18 + idx * 14,
              last: now() - (idx + 1) * 35,
              entries: [{
                remote: f.host, addr: f.remote, proto: f.proto, port: f.port, dir: "out",
                count: 18 + idx * 14, last: now() - (idx + 1) * 35, audit: outcome === "audit",
                action: { allow: "Allow This", expires: true },
                info: { desc: (f.list || "Firewall rule") + " blocked " + f.host + " (" + f.proto.toUpperCase() + " " + f.port + ")", list: { list: f.list || "Firewall rule", covers: "Telemetry & threat protection", breaks: "Usually nothing" } }
              }]
            });
          }
        }
      });
      if (!groups.length && outcome !== "audit") {
        const f = FLOW_POOL_BLOCKED[0];
        groups.push({
          reason: "telemetry",
          label: "Smart TV & IoT Telemetry",
          count: 42,
          last: now() - 40,
          entries: [{
            remote: f.host, addr: f.remote, proto: f.proto, port: f.port, dir: "out",
            count: 42, last: now() - 40, audit: false,
            action: { allow: "Allow This", expires: true },
            info: { desc: "Smart TV & IoT Telemetry blocked " + f.host + " (" + f.proto.toUpperCase() + " " + f.port + ")", list: { list: "Smart TV & IoT Telemetry", covers: "Background device tracking", breaks: "Nothing" } }
          }]
        });
      }
    }
    const topEntry = groups.length && groups[0].entries.length ? groups[0].entries[0] : null;
    return {
      status: buildStatus(),
      devices: devList,
      mac: chosen ? chosen.mac : "",
      device: chosen,
      outcome: outcome || "all",
      alerts: [],
      names_seen: true,
      culprit: topEntry ? { what: topEntry.remote, count: topEntry.count, reason: groups[0].reason, remote: topEntry.remote, proto: topEntry.proto, port: topEntry.port, dir: "out" } : null,
      groups,
      total: groups.reduce((a, g) => a + g.count, 0)
    };
  }

  function buildRouter() {
    ensureExtendedState();
    const t = now();
    const downBps = S.fw_mode === "block_all" ? 0 : S.wan_down_bps;
    const upBps = S.fw_mode === "block_all" ? 0 : S.wan_up_bps;
    return {
      status: buildStatus(),
      enabled: S.router_on,
      on: S.router_on,
      placement: S.placement,
      wan: {
        port: S.wanCfg.port,
        mode: S.wanCfg.mode,
        state: "up",
        up: true,
        ip: S.wanCfg.ip,
        cidr: S.wanCfg.ip + "/24",
        gateway: S.wanCfg.gateway,
        dns: S.wanCfg.dns,
        up_secs: 86400 * 14 + (t - START_TS),
        speed: "1000Mb/s",
        ipv6: S.wanCfg.ipv6.mode !== "off"
      },
      lan: {
        port: S.lan_ifaces[0] || "eth1",
        ip: S.dhcpCfg.lan_ip,
        cidr: S.dhcpCfg.lan_ip + "/" + S.dhcpCfg.prefix_len,
        dhcp_on: true,
        range_start: S.dhcpCfg.start,
        range_end: S.dhcpCfg.end
      },
      leases: { used: S.devices.length, size: 170, total: 170 },
      conns: 148 + (S.simTick % 24),
      rate: { down_bps: downBps, up_bps: upBps },
      sqm: { enabled: S.qosCfg.on, on: S.qosCfg.on, tier: S.qosCfg.tier, down_mbps: S.qosCfg.down_mbps, up_mbps: S.qosCfg.up_mbps },
      ports: S.port_defs.map((pd) => ({
        name: pd.name, role: pd.role, link: pd.link, speed: pd.speed, speed_mbps: pd.speed_mbps,
        rx_bps: pd.role === "wan" ? downBps : pd.role === "lan" ? upBps : 0,
        tx_bps: pd.role === "wan" ? upBps   : pd.role === "lan" ? downBps : 0
      })),
      multiwan: buildHealthReport().multiwan,
      events: [
        { t: t - 580,  kind: "dhcp", text: "Assigned 192.168.30.18 to Guest Tablet on VLAN 30" },
        { t: t - 3600, kind: "wan",  text: "WAN link up on eth0 (98.142.64.21, 1000Mb/s)" },
        { t: t - 7200, kind: "vpn",  text: "WireGuard peer Tony's iPhone completed handshake" }
      ]
    };
  }

  function buildSettings() {
    ensureExtendedState();
    return {
      status: buildStatus(),
      version: DEMO_VERSION,
      placement: S.placement,
      timezone: S.timezone,
      timezones: TIMEZONES,
      hour12: S.hour12,
      date_fmt: S.date_fmt,
      theme: S.theme,
      layout: S.layout,
      admin_from: S.admin_from,
      ssh_from: S.ssh_from,
      admin_port: S.admin_port,
      wan: S.wan_iface,
      lan: S.lan_ifaces.slice(),
      wan2: S.wan2_iface,
      safety: S.safety,
      safety_hosts: S.safety_hosts.slice(),
      bridge_ips: [S.address.ip],
      address: Object.assign({}, S.address),
      ip_mode: S.address.mode,
      ip: S.address.ip,
      mask: S.address.mask,
      gateway: S.address.gateway,
      dns: S.address.dns,
      speed: { down_mbps: S.speedState.result.download_mbps, up_mbps: S.speedState.result.upload_mbps },
      log_days: S.log_days,
      log_count: 14820 + S.logRows.length,
      log_oldest: now() - 86400 * Math.min(S.log_days, 14),
      release: { current: DEMO_VERSION, previous: "3.0.0" },
      modules: {
        router: { on: S.router_on, available: true, state: S.router_on ? "running" : "off" },
        dns:    { on: S.dns_on,    available: true, state: S.dns_on ? "running" : "off" }
      },
      geo: { on: S.geo_on, loaded: S.geo_on, ready: S.geo_on, phase: S.geo_on ? 3 : 0, month: "2026-12", size_note: "about 30 MB", error: "", count: Object.keys(ALL_COUNTRIES).length },
      ports: S.port_defs.map((pd) => ({
        name: pd.name, role: pd.role, mac: pd.mac, link: pd.link, speed: pd.speed, speed_mbps: pd.speed_mbps,
        ips: pd.role === "wan" ? [S.router_on ? S.wanCfg.ip + "/24" : S.address.ip + "/24"] : pd.role === "lan" ? [S.dhcpCfg.lan_ip + "/24"] : [],
        here: pd.here, default_route: pd.default_route
      })),
      cfg: {
        placement: S.placement,
        wan: S.wan_iface,
        lan: S.lan_ifaces.slice(),
        wan2: S.wan2_iface || "",
        admin_from: S.admin_from,
        ssh_from: S.ssh_from,
        admin_from_wan: S.admin_from === "both",
        ssh_wan: S.ssh_from === "both",
        timezone: S.timezone,
        rollback_secs: 60
      }
    };
  }

  function buildUsers() {
    ensureExtendedState();
    return {
      status: buildStatus(),
      me: S.user,
      users: S.usersList,
      sessions: S.sessionsList,
      perms: API_PERMS,
      implies: []
    };
  }

  function buildCerts() {
    ensureExtendedState();
    return Object.assign({ status: buildStatus(), notice: S.ca_notice }, S.certState);
  }

  function makeDemoQrSvgDataUrl(label) {
    // Crisp deterministic SVG QR-style matrix for WireGuard peer demo
    const cells = [];
    let seed = 1337;
    for (let i = 0; i < label.length; i++) seed = (seed * 31 + label.charCodeAt(i)) & 0xffff;
    const size = 21;
    const finder = (ox, oy) => {
      for (let y = 0; y < 7; y++) for (let x = 0; x < 7; x++) {
        if (x === 0 || x === 6 || y === 0 || y === 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4)) {
          cells.push('<rect x="' + ((ox + x + 2) * 8) + '" y="' + ((oy + y + 2) * 8) + '" width="8" height="8" fill="#111"/>');
        }
      }
    };
    finder(0, 0); finder(14, 0); finder(0, 14);
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if ((x < 8 && y < 8) || (x >= 13 && y < 8) || (x < 8 && y >= 13)) continue;
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        if ((seed >> 16) % 2 === 0) {
          cells.push('<rect x="' + ((x + 2) * 8) + '" y="' + ((y + 2) * 8) + '" width="8" height="8" fill="#111"/>');
        }
      }
    }
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" width="200" height="200"><rect width="200" height="200" fill="#fff"/>' + cells.join("") + '</svg>';
    return "data:image/svg+xml;base64," + btoa(svg);
  }

  function makeWireGuardConfig(peer) {
    return [
      "[Interface]",
      "# FoilGateway WireGuard Peer: " + peer.name,
      "PrivateKey = DEMO_PRIVATE_KEY_GENERATED_ON_GATEWAY=",
      "Address = " + peer.ip + "/32",
      "DNS = " + S.dhcpCfg.lan_ip,
      "",
      "[Peer]",
      "PublicKey = " + S.vpnCfg.public_key,
      "Endpoint = " + S.vpnCfg.endpoint,
      "AllowedIPs = 0.0.0.0/0, ::/0",
      "PersistentKeepalive = 25"
    ].join("\n");
  }

  function dnsUniqueDomains() {
    return S.dnsLists.filter((l) => l.on).reduce((sum, l) => sum + (Number(l.domains) || 0), 0);
  }

  function buildDnsSettings() {
    ensureExtendedState();
    const t = now();
    const paused = S.dns_paused_until > t;
    const pausedMins = paused ? Math.max(1, Math.ceil((S.dns_paused_until - t) / 60)) : 0;
    return {
      status: buildStatus(),
      enabled: S.dns_on,
      on: S.dns_on,
      router_on: S.router_on,
      service: {
        state: !S.dns_on ? "off" : (paused ? "paused" : "running"),
        paused_minutes: pausedMins,
        paused_until: paused ? S.dns_paused_until : 0,
        listen: S.dhcpCfg.lan_ip + ":53",
        up_secs: 86400 * 14 + (t - START_TS),
        via: S.dns_via
      },
      via: S.dns_via,
      upstreams: S.dnsUpstreams,
      providers: [
        { id: "cloudflare", name: "Cloudflare (1.1.1.1)" },
        { id: "quad9",      name: "Quad9 (9.9.9.9)" },
        { id: "mullvad",    name: "Mullvad DNS" },
        { id: "adguard",    name: "AdGuard DNS" },
        { id: "nextdns",    name: "NextDNS" }
      ],
      cache_on: S.dns_cache_on,
      cache_size: S.dns_cache_size,
      cache_count: S.dns_cache_on ? S.dns_cache_count : 0,
      cache_hit_pct: S.dns_cache_on ? Math.round((S.dns_cached_today / Math.max(1, S.dns_queries_today)) * 100) : 0,
      rate_on: S.dns_rate_on,
      rate_limit: S.dns_rate_limit,
      keep_days: S.dns_keep_days,
      block_dot: S.block_dot,
      rebind_protect: S.dns_rebind_protect,
      rebind_ok: S.dns_rebind_ok.slice(),
      dnssec: S.dns_dnssec,
      encrypted_only: S.dns_encrypted_only,
      order: S.dns_order,
      local_domain: S.dns_local_domain
    };
  }

  // ---------- Mock Router ----------
  async function handleApi(method, urlStr, bodyText) {
    ensureExtendedState();
    const u = new URL(urlStr, window.location.origin);
    const path = u.pathname;
    const qs = u.searchParams;
    let body = {};
    if (bodyText) {
      try { body = JSON.parse(bodyText); } catch (_) { body = {}; }
    }

    // ---- Auth ----
    if (path === "/api/me") {
      if (S.setupMode) return { status: 200, json: { logged_in: false, setup: true, user: "", role: "" } };
      if (!S.loggedIn) return { status: 401, json: { error: "Not signed in." } };
      return { status: 200, json: { logged_in: true, user: S.user, admin: true, role: S.role, perms: API_PERMS.map((p) => p.id), layout: S.layout, theme: S.theme } };
    }
    if (path === "/api/login" && method === "POST") {
      S.loggedIn = true;
      S.user = (body.user || "tony").trim() || "tony";
      return { status: 200, json: { ok: true, user: S.user, role: S.role } };
    }
    if (path === "/api/logout" && method === "POST") {
      S.loggedIn = false;
      return { status: 200, json: { ok: true } };
    }
    if (path === "/api/me/password" && method === "POST") {
      addLog("settings", "Updated password for " + S.user);
      return { status: 200, json: { ok: true, note: "Password updated." } };
    }

    // ---- Setup Wizard ----
    if (path === "/api/setup/info" || (path === "/api/setup" && method === "GET")) {
      return {
        status: 200,
        json: {
          ports: S._wizard.ports,
          here: "eth1",
          client_ip: "192.168.10.10",
          local: true,
          wan_guess: "eth0",
          fallback_addr: "192.168.10.1",
          last_try: "192.168.250.1",
          name: "foilgateway.local",
          wizard: Object.assign({}, S._wizard),
          hostname: "foil-demo",
          port: 8443
        }
      };
    }
    if (path === "/api/setup/state") {
      if (method === "POST") {
        if (body.step) S._wizard.step = body.step;
        if (body.user !== undefined && String(body.user).trim()) S._wizard.user = String(body.user).trim();
        if (body.password) S._wizard.has_password = true;
        if (body.placement) S._wizard.placement = body.placement;
        if (body.wan) S._wizard.wan = body.wan;
        if (body.lan) S._wizard.lan = body.lan;
        if (body.admin_port) S._wizard.admin_port = body.admin_port;
        if (body.safety !== undefined) S._wizard.safety = !!body.safety;
        if (body.safety_hosts !== undefined) S._wizard.safety_hosts = body.safety_hosts;
        if (body.new_devices) S._wizard.new_devices = body.new_devices;
      }
      return { status: 200, json: Object.assign({}, S._wizard) };
    }
    if (path === "/api/setup/blink") {
      return { status: 200, json: { ok: true, port: body.port || body.iface || "eth0" } };
    }
    if (path === "/api/setup/admin" && method === "POST") {
      S._wizard.admin = true;
      S._wizard.user = (body.user || "tony").trim() || "tony";
      S.user = S._wizard.user;
      return { status: 200, json: Object.assign({ ok: true }, S._wizard) };
    }
    if (path === "/api/setup/apply" && method === "POST") {
      S._wizard.step = "Apply";
      S._wizard.applied = { left: 180 };
      S._configured = true;
      return { status: 200, json: { ok: true, secs: 180 } };
    }
    if (path === "/api/setup" && method === "POST") {
      Object.assign(S._wizard, body);
      S.placement = S._wizard.placement || "router_switch";
      S.router_on = S.placement === "internet_switch" || S.placement === "router_wifi";
      S.dns_on = true;
      S.setupMode = false;
      S.setupDone = true;
      S.loggedIn = true;
      addLog("settings", "Completed First Setup Wizard (" + S.placement + ")");
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true, placement: S.placement, ip: "192.168.10.1", done: true, secs: 180 } };
    }
    if (path === "/api/confirm" || path === "/api/setup/confirm") {
      S._configured = true;
      S._wizard.applied = null;
      return { status: 200, json: { ok: true, kept: true, here: "eth1", kept_setup_addr: false, port: S._wizard.admin_port || 8443, ip_mode: "fixed" } };
    }
    if (path === "/api/setup/finish" && method === "POST") {
      S.setupMode = false;
      S.setupDone = true;
      S.loggedIn = true;
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true } };
    }

    // ---- Status & Dashboard ----
    if (path === "/api/bootstrap") {
      return { status: 200, json: { status: buildStatus() } };
    }
    if (path === "/api/status") {
      return { status: 200, json: buildStatus() };
    }
    if (path === "/api/dashboard") {
      const mv = (qs.get("map_view") || "").toLowerCase();
      const blocked = mv === "blocked" || qs.get("blocked") === "1" || qs.get("map") === "blocked";
      const { list, map, blockedMap } = buildConns(null);
      const activeMap = blocked ? blockedMap : map;
      return {
        status: 200,
        json: {
          status: buildStatus(),
          online: S.devices.filter((d) => d.online && (now() - d.last_seen < 120)).length,
          device_count: S.devices.length,
          conns: list,
          countries_now: Object.entries(activeMap.counts || {}).map(([cc, n]) => ({ cc, name: ALL_COUNTRIES[cc] || cc, n })).sort((a, b) => b.n - a.n),
          map: activeMap,
          home: { lat: 47.61, lon: -122.33, city: "Seattle, US" },
          alerts: S.alerts.filter((a) => !a.handled),
          summary: buildSummary(),
          geo: { on: S.geo_on, loaded: S.geo_on, ready: S.geo_on, month: "2026-12", size_note: "about 30 MB", error: "", updated: now() - 86400, count: Object.keys(ALL_COUNTRIES).length },
          telemetry: { enabled_all: S.telemetry_all, attempts_24h: S.telemetry_today, devices_24h: 8 },
          multiwan: buildHealthReport().multiwan
        }
      };
    }

    // ---- Health Check ----
    if (path === "/api/health-report") {
      return { status: 200, json: buildHealthReport() };
    }
    if (path === "/api/health-report/heal" && method === "POST") {
      addLog("settings", "Ran Health Check self-heal — all 5 checks passed");
      return { status: 200, json: { ok: true, healed: false, message: "All 5 checks passed — nothing needed repair." } };
    }

    // ---- Alerts ----
    if (path === "/api/alerts") {
      if (method === "POST") {
        if (body.id) {
          const a = S.alerts.find((x) => x.id === body.id);
          if (a) a.handled = true;
        } else if (body.all || body.action === "clear") {
          S.alerts.forEach((a) => { a.handled = true; });
        }
        emitSse("status", buildStatus());
        return { status: 200, json: { ok: true, alerts: S.alerts.filter((a) => !a.handled) } };
      }
      return { status: 200, json: { status: buildStatus(), alerts: S.alerts.filter((a) => !a.handled) } };
    }

    // ---- Devices ----
    if (path === "/api/devices") {
      const q = (qs.get("q") || "").toLowerCase();
      const filter = qs.get("filter") || "all";
      const openMac = qs.get("mac") || qs.get("open") || "";
      let rows = S.devices.map(formatDevice);
      if (filter === "online") rows = rows.filter((d) => d.online);
      else if (filter === "new") rows = rows.filter((d) => d.new);
      else if (filter === "locked" || filter === "blocked") rows = rows.filter((d) => d.policy === "block" || d.policy === "lan" || d.policy === "lan_only" || d.paused);
      if (q) rows = rows.filter((d) => (d.name + " " + d.hostname + " " + d.ip + " " + d.mac + " " + d.vendor).toLowerCase().includes(q));
      let detail = null;
      if (openMac) {
        const raw = S.devices.find((d) => d.mac === openMac);
        if (raw) {
          const c = buildConns(raw.mac);
          const v = Object.assign(formatDevice(raw), {
            allow: raw.allow.slice(),
            deny: raw.deny.slice(),
            telemetry_mode: raw.telemetry_mode || (raw.telemetry ? "on" : "follow"),
            dns_lists: S.dnsLists.map((l) => ({ id: l.id, name: l.name, on: !!(raw.dns_lists ? raw.dns_lists.includes(l.id) : l.on) })),
            router: S.router_on ? {
              ip: raw.ip,
              reserved: !!raw.reserved,
              vlan_id: raw.vlan_id || 1,
              qos: raw.qos || "normal",
              mac_vlan_supported: true,
              vlans: S.vlans.map((vl) => ({ id: vl.id, name: vl.name }))
            } : null
          });
          const devBlocked = FLOW_POOL_BLOCKED.filter((f) => S.devices[f.devIdx] && S.devices[f.devIdx].mac === raw.mac).map((f, i) => ({
            id: "db-" + raw.mac + "-" + i,
            last: now() - (i + 1) * 45,
            count: 6 + i * 9,
            device: v.label,
            remote: f.host,
            addr: f.remote,
            proto: f.proto,
            port: f.port,
            reason: f.reason || "telemetry",
            desc: (f.list || "Firewall rule") + " blocked " + f.host,
            list: f.list || "Firewall rule"
          }));
          detail = {
            device: v,
            conns: c.list,
            blocked: devBlocked,
            recent_blocks: S.logRows.filter((r) => r.device === raw.mac && r.kind === "block").slice(0, 12),
            recent_dns: S.dnsQueries.filter((r) => r.ip === raw.ip || r.device === raw.name).slice(0, 15)
          };
        }
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          devices: rows,
          total: rows.length,
          all: S.devices.length,
          offset: 0,
          new_devices: S.new_devices,
          detail
        }
      };
    }
    if (path === "/api/device" && method === "POST") {
      if (body.action === "forget" && body.mac) {
        const idx = S.devices.findIndex((d) => d.mac === body.mac);
        if (idx >= 0) {
          const removed = S.devices.splice(idx, 1)[0];
          addLog("device", "Removed device " + removed.name + " (" + removed.mac + ")");
          emitSse("devices", { devices: S.devices.map(formatDevice) });
          emitSse("status", buildStatus());
        }
        return { status: 200, json: { ok: true } };
      }
      const dev = S.devices.find((d) => d.mac === body.mac);
      if (!dev) return { status: 400, json: { error: "Unknown device." } };
      if (body.name !== undefined) {
        dev.name = String(body.name).trim() || dev.hostname;
        addLog("device", "Renamed device " + dev.mac + " to " + dev.name, { device: dev.mac, label: dev.name });
      }
      if (body.policy) {
        dev.policy = body.policy;
        if (dev.policy === "block" || dev.policy === "lan" || dev.policy === "lan_only") {
          dev.down_rate = 0; dev.up_rate = 0;
        } else if (dev.online) {
          dev.down_rate = dev.base_down; dev.up_rate = dev.base_up;
        }
        addLog("policy", dev.name + " policy changed to " + dev.policy, { device: dev.mac, label: dev.name });
      }
      if (body.pause_secs !== undefined) {
        const secs = Number(body.pause_secs) || 0;
        dev.paused_until = secs > 0 ? now() + secs : 0;
        if (secs > 0) { dev.down_rate = 0; dev.up_rate = 0; }
        else if (dev.online) { dev.down_rate = dev.base_down; dev.up_rate = dev.base_up; }
        addLog("policy", secs > 0 ? ("Paused internet for " + dev.name + " (" + Math.round(secs / 60) + " min)") : ("Resumed internet for " + dev.name), { device: dev.mac, label: dev.name });
      }
      if (body.seen) {
        dev.new = false;
        S.alerts.forEach((a) => { if (a.device === dev.mac && a.kind === "device") a.handled = true; });
      }
      if (body.telemetry !== undefined) {
        dev.telemetry = !!body.telemetry;
        dev.telemetry_off = !dev.telemetry;
        dev.telemetry_mode = dev.telemetry ? "on" : "off";
        addLog("policy", dev.name + " telemetry blocking " + (dev.telemetry ? "enabled" : "disabled"), { device: dev.mac, label: dev.name });
      }
      if (body.telemetry_mode) {
        dev.telemetry_mode = body.telemetry_mode;
        dev.telemetry = body.telemetry_mode !== "off";
        dev.telemetry_off = body.telemetry_mode === "off";
        addLog("policy", dev.name + " telemetry mode set to " + body.telemetry_mode, { device: dev.mac, label: dev.name });
      }
      if (body.allow_add && !dev.allow.includes(body.allow_add)) {
        dev.allow.push(String(body.allow_add).trim());
        addLog("policy", "Allowed " + body.allow_add + " for " + dev.name, { device: dev.mac, label: dev.name, remote: body.allow_add });
      }
      if (body.allow_remove) dev.allow = dev.allow.filter((x) => x !== body.allow_remove);
      if (body.deny_add && !dev.deny.includes(body.deny_add)) {
        dev.deny.push(String(body.deny_add).trim());
        addLog("policy", "Blocked " + body.deny_add + " for " + dev.name, { device: dev.mac, label: dev.name, remote: body.deny_add });
      }
      if (body.deny_remove) dev.deny = dev.deny.filter((x) => x !== body.deny_remove);
      if (body.reserved !== undefined) dev.reserved = !!body.reserved;
      if (body.vlan_id !== undefined) dev.vlan_id = Number(body.vlan_id);
      if (body.qos) dev.qos = body.qos;
      if (body.dns_lists !== undefined) dev.dns_lists = body.dns_lists;
      if (body.audit_secs) {
        dev.audit_until = now() + Number(body.audit_secs);
        dev.auditing = true;
        addLog("policy", "Started live audit window on " + dev.name, { device: dev.mac, label: dev.name });
      }
      if (body.audit_stop) {
        dev.audit_until = 0;
        dev.auditing = false;
        addLog("policy", "Stopped audit window on " + dev.name, { device: dev.mac, label: dev.name });
      }
      emitSse("devices", { devices: S.devices.map(formatDevice) });
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true, device: formatDevice(dev) } };
    }

    // ---- Troubleshooter & Allow ----
    if (path === "/api/troubleshoot") {
      return { status: 200, json: buildTroubleshoot(qs.get("mac") || "", qs.get("outcome") || "blocked") };
    }
    if (path === "/api/allow" && method === "POST") {
      const target = String(body.remote || body.entry || body.domain || "").trim();
      if (target) {
        if (body.mac) {
          const dev = S.devices.find((d) => d.mac === body.mac);
          if (dev && !dev.allow.includes(target)) dev.allow.push(target);
        }
        if (!S.white.includes(target)) S.white.push(target);
        S.black = S.black.filter((x) => x !== target);
        addLog("policy", "Allowed " + target + " (added to whitelist)", { remote: target });
      }
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true, allowed: target } };
    }

    // ---- Firewall, Audit, Coach, Lists ----
    if (path === "/api/firewall") {
      if (method === "POST") {
        if (body.mode) {
          S.fw_mode = body.mode;
          addLog("policy", "Firewall mode changed to " + body.mode);
        }
        if (body.preset) {
          S.preset = body.preset;
          if (body.preset === "relaxed") {
            S.threats = true; S.telemetry_all = false; S.block_dot = false; S.block_vpn = false; S.block_ipv6 = false; S.deep_detect = false;
          } else if (body.preset === "balanced") {
            S.threats = true; S.telemetry_all = true; S.block_dot = true; S.block_vpn = false; S.block_ipv6 = false; S.deep_detect = true;
          } else if (body.preset === "strict") {
            S.threats = true; S.telemetry_all = true; S.block_dot = true; S.block_vpn = true; S.block_ipv6 = false; S.deep_detect = true; S.new_devices = "lan_only";
          } else if (body.preset === "fortnox") {
            S.threats = true; S.telemetry_all = true; S.block_dot = true; S.block_vpn = true; S.block_ipv6 = true; S.deep_detect = true; S.new_devices = "block";
            if (!S.countries.includes("CN")) S.countries.push("CN");
            if (!S.countries.includes("RU")) S.countries.push("RU");
          }
          addLog("policy", "Applied firewall profile: " + body.preset);
        }
        if (body.threats !== undefined) { S.threats = !!body.threats; addLog("policy", "Threat feeds " + (S.threats ? "enabled" : "disabled")); }
        if (body.telemetry_all !== undefined) { S.telemetry_all = !!body.telemetry_all; addLog("policy", "Smart TV & IoT telemetry blocking " + (S.telemetry_all ? "enabled" : "disabled")); }
        if (body.block_ipv6 !== undefined) S.block_ipv6 = !!body.block_ipv6;
        if (body.block_vpn !== undefined) S.block_vpn = !!body.block_vpn;
        if (body.block_dot !== undefined) S.block_dot = !!body.block_dot;
        if (body.dns_proxy !== undefined) S.dns_proxy = !!body.dns_proxy;
        if (body.sticky_identity !== undefined) S.sticky_identity = !!body.sticky_identity;
        if (body.deep_detect !== undefined) S.deep_detect = !!body.deep_detect;
        if (body.peer_filter !== undefined) S.peer_filter = !!body.peer_filter;
        if (body.white_expiry !== undefined) S.white_expiry = Number(body.white_expiry) || 0;
        if (body.new_devices) S.new_devices = body.new_devices;
        if (Array.isArray(body.countries)) {
          S.countries = body.countries.slice();
          addLog("policy", "Updated blocked countries: " + (S.countries.length ? S.countries.join(", ") : "none"));
        }
        if (Array.isArray(body.l2_block)) S.l2_block = body.l2_block.slice();
        if (body.action === "feed_toggle" && body.id) {
          const f = S.feeds.find((x) => x.id === body.id);
          if (f) { f.off = !f.off; f.used = !f.off; }
        }
        if (body.action === "feed_refresh") {
          S.feeds.forEach((f) => { f.fetched_at = now(); });
          addLog("settings", "Refreshed threat and telemetry feeds");
        }
        emitSse("status", buildStatus());
        return { status: 200, json: Object.assign({ ok: true }, buildFirewall(false)) };
      }
      return { status: 200, json: buildFirewall(qs.get("rules") === "1") };
    }
    if (path === "/api/firewall/telemetry") {
      const rows = FLOW_POOL_BLOCKED.filter((f) => f.reason === "telemetry").map((f, i) => {
        const d = S.devices[f.devIdx] || S.devices[0];
        const stillBlocked = !!evaluateFlowBlockReason(f, d);
        return {
          ts: now() - (i + 1) * 45, last: now() - (i + 1) * 45,
          device: d.name, mac: d.mac, label: d.name, ip: d.ip,
          remote: f.host, host: f.host, addr: f.remote,
          ports: f.proto + " " + f.port, list: f.list, service: f.list,
          count: 14 + i * 19, attempts: 14 + i * 19,
          why: stillBlocked ? "Telemetry list" : "Allowed by exception"
        };
      });
      return {
        status: 200,
        json: {
          status: buildStatus(), range: qs.get("range") || "24h", rows, total: rows.length,
          attempts: S.telemetry_today, devices: new Set(rows.map((r) => r.mac)).size,
          names: rows.length, shared_blocked: 3,
          exceptions: S.white.slice(),
          categories: [
            {
              id: "smart_tv", title: "Smart TV ACR & Tracking", blocked: 468,
              why: "Automatic Content Recognition & TV ad beacons",
              entries: rows.filter((r) => /samsung|tv|roku|lg/i.test(r.device + " " + r.remote)).map((r) => ({ device: r.device, target: r.remote, count: r.count, why: "Smart TV ACR telemetry" }))
            },
            {
              id: "iot", title: "IoT & Camera Phone-Home", blocked: 241,
              why: "Cloud telemetry from smart-home devices",
              entries: rows.filter((r) => !/samsung|tv|roku|lg/i.test(r.device + " " + r.remote)).map((r) => ({ device: r.device, target: r.remote, count: r.count, why: "IoT background telemetry" }))
            }
          ].map((c) => {
            if (!c.entries.length && rows.length) c.entries = [{ device: rows[0].device, target: rows[0].remote, count: rows[0].count, why: c.why }];
            return c;
          }),
          by_service: [], by_device: []
        }
      };
    }
    if (path === "/api/list" && method === "POST") {
      const arr = body.list === "white" ? S.white : S.black;
      const other = body.list === "white" ? S.black : S.white;
      if (body.add) {
        const v = String(body.add).trim();
        if (v && !arr.includes(v)) arr.push(v);
        const oi = other.indexOf(v);
        if (oi >= 0) other.splice(oi, 1);
        addLog("policy", "Added " + v + " to " + (body.list === "white" ? "whitelist" : "blacklist"), { remote: v });
      }
      if (body.remove) {
        const idx = arr.indexOf(body.remove);
        if (idx >= 0) arr.splice(idx, 1);
        addLog("policy", "Removed " + body.remove + " from " + (body.list === "white" ? "whitelist" : "blacklist"), { remote: body.remove });
      }
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true, white: S.white, black: S.black } };
    }
    if (path === "/api/audit") {
      if (method === "POST") {
        S.auditRows.forEach((r) => {
          if (r.device === body.mac && (!body.remote || r.remote === body.remote)) r.handled = true;
        });
        if (body.allow && body.remote && !S.white.includes(body.remote)) S.white.push(body.remote);
        return { status: 200, json: { ok: true, handled: 1 } };
      }
      const openRows = S.auditRows.filter((r) => !r.handled);
      return {
        status: 200,
        json: {
          status: buildStatus(),
          rows: openRows,
          total: openRows.length,
          mode: S.fw_mode,
          auditing: S.devices.filter((d) => d.audit_until > now()).map((d) => ({
            mac: d.mac, label: d.name, until: d.audit_until,
            culprit: { what: "acr.samsungcloudsolution.com tcp/443", count: 48, remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443, reason: "telemetry", dir: "out" }
          })),
          offset: -28800
        }
      };
    }
    if (path === "/api/coach") {
      if (method === "POST" && body.id) {
        if (!S.coachDismissed.includes(body.id)) S.coachDismissed.push(body.id);
        if (body.id === "c3") {
          const guest = S.devices.find((d) => d.new);
          if (guest) guest.new = false;
        }
        emitSse("status", buildStatus());
      }
      const hasNew = S.devices.some((d) => d.new);
      const items = [
        { id: "c1", ok: S.threats && S.telemetry_all, title: "Threat & telemetry feeds active", detail: "Blocking known malware C2 hosts and Smart TV/IoT phone-home." },
        { id: "c2", ok: true, title: "RDP (TCP 3389) blocked everywhere", detail: "Stops ransomware lateral movement and WAN scans." },
        { id: "c3", ok: !hasNew || S.coachDismissed.includes("c3"), title: hasNew ? "Review 1 new device (Guest Tablet)" : "All devices reviewed", detail: hasNew ? "Confirm Guest Tablet belongs on your network or move it to Local-Only." : "Every device on the network has been acknowledged.", link: "/devices" }
      ];
      const okCount = items.filter((i) => i.ok).length;
      return { status: 200, json: { status: buildStatus(), score: Math.round(70 + (okCount / items.length) * 30), items } };
    }
    if (path === "/api/profile" && method === "POST") {
      if (body.preset) S.preset = body.preset;
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true, preset: S.preset } };
    }

    // ---- Ports (Global + Per-Device) ----
    if (path === "/api/ports") {
      if (method === "POST") {
        if (body.action === "add" && body.port) {
          const portNum = Number(body.port);
          const proto = body.proto || "tcp";
          if (!S.ports.some((x) => x.proto === proto && Number(x.port) === portNum)) {
            S.ports.push({
              proto, port: portNum, label: body.label || (proto.toUpperCase() + " " + portNum),
              name: body.name || ("Custom " + proto.toUpperCase() + "/" + portNum),
              risk: "medium", direction: "both", choice: body.choice || "block_wan",
              set: true, new: false, hits: 0, own_devices: []
            });
            addLog("policy", "Added port rule " + proto.toUpperCase() + "/" + portNum);
          }
        } else if (body.action === "remove" && body.port) {
          S.ports = S.ports.filter((x) => !(x.proto === body.proto && Number(x.port) === Number(body.port)));
          addLog("policy", "Removed custom port rule " + body.proto + "/" + body.port);
        } else {
          const p = S.ports.find((x) => x.proto === body.proto && Number(x.port) === Number(body.port));
          if (p) {
            if (body.mac) {
              if (body.choice === "global" || body.action === "clear") {
                p.own_devices = p.own_devices.filter((o) => o.mac !== body.mac);
              } else if (body.choice) {
                const ex = p.own_devices.find((o) => o.mac === body.mac);
                if (ex) ex.choice = body.choice;
                else {
                  const dv = S.devices.find((d) => d.mac === body.mac);
                  p.own_devices.push({ mac: body.mac, label: dv ? dv.name : body.mac, choice: body.choice });
                }
              }
              addLog("policy", "Updated per-device port rule " + p.proto + "/" + p.port + " for " + body.mac);
            } else {
              if (body.choice) { p.choice = body.choice; p.set = body.choice !== "default"; addLog("policy", "Port " + p.proto + "/" + p.port + " set to " + body.choice); }
              if (body.action === "seen") p.new = false;
            }
          }
        }
        emitSse("status", buildStatus());
        return { status: 200, json: { ok: true } };
      }
      const tab = qs.get("tab") || "global";
      const known = S.ports.map((p) => ({ proto: p.proto, port: p.port, label: p.label, name: p.name }));
      if (tab === "devices") {
        const openMac = qs.get("mac") || qs.get("open") || "";
        const q = (qs.get("q") || "").toLowerCase();
        const show = qs.get("show") || "";
        let devs = S.devices.map((d) => {
          const ownCount = S.ports.filter((p) => p.own_devices.some((o) => o.mac === d.mac)).length;
          const item = {
            mac: d.mac,
            label: d.name || d.hostname || d.mac,
            ip: d.ip,
            shut: (d.policy === "block" || d.policy === "lan" || d.policy === "lan_only") ? d.policy : null,
            own: ownCount
          };
          if (d.mac === openMac) {
            item.ports = S.ports.map((p) => {
              const mine = p.own_devices.find((o) => o.mac === d.mac);
              return {
                proto: p.proto, port: p.port, label: p.label, name: p.name, risk: p.risk,
                direction: p.direction, new: p.new,
                choice: mine ? mine.choice : "global",
                global: (p.choice === "default" ? "allow" : (["allow","block_wan","block_lan","block_both"].includes(p.choice) ? p.choice : "block_wan")),
                note: mine ? "Device override active" : null,
                note_warn: false
              };
            });
          }
          return item;
        });
        if (show === "own") devs = devs.filter((d) => d.own > 0);
        if (show === "none") devs = devs.filter((d) => d.own === 0);
        if (q) devs = devs.filter((d) => (d.label + " " + d.ip + " " + d.mac).toLowerCase().includes(q));
        return {
          status: 200,
          json: {
            status: buildStatus(), tab: "devices", total: devs.length, offset: 0,
            devices: devs, known,
            with_own: S.devices.filter((d) => S.ports.some((p) => p.own_devices.some((o) => o.mac === d.mac))).length,
            mode: S.fw_mode
          }
        };
      }
      return { status: 200, json: { status: buildStatus(), tab: "global", total: S.ports.length, ports: S.ports, known, mode: S.fw_mode } };
    }

    // ---- Capture Log ----
    if (path === "/api/log") {
      const kind = qs.get("kind") || "";
      const q = (qs.get("q") || "").toLowerCase();
      let rows = S.logRows.slice();
      if (kind && kind !== "all") rows = rows.filter((r) => r.kind === kind);
      if (q) rows = rows.filter((r) => (r.text + " " + r.label + " " + r.remote).toLowerCase().includes(q));
      return { status: 200, json: { status: buildStatus(), rows, total: rows.length, offset: 0 } };
    }
    if (path === "/api/log.txt") {
      const txt = S.logRows.map((r) => new Date(r.ts * 1000).toISOString() + " [" + r.kind + "] " + r.text).join("\n");
      return { status: 200, text: txt };
    }

    // ---- Router Module ----
    if (path === "/api/router") {
      if (method === "POST") {
        if (body.enabled !== undefined) S.router_on = !!body.enabled;
        if (body.on !== undefined) S.router_on = !!body.on;
        addLog("settings", "Router module " + (S.router_on ? "enabled" : "disabled"));
        emitSse("status", buildStatus());
        return { status: 200, json: Object.assign({ ok: true }, buildRouter()) };
      }
      return { status: 200, json: buildRouter() };
    }
    if (path === "/api/router/check") {
      return { status: 200, json: { ok: true, wan_up: true, latency_ms: 8, ip: S.wanCfg.ip, message: "Internet reachable (8 ms to 1.1.1.1)." } };
    }
    if (path === "/api/router/wan") {
      if (method === "POST") {
        if (body.section === "ipv6") {
          if (body.mode) S.wanCfg.ipv6.mode = body.mode;
          if (body.pd_len) S.wanCfg.ipv6.pd_len = Number(body.pd_len);
          if (S.wanCfg.ipv6.mode !== "off") {
            S.wanCfg.ipv6.prefix = "2601:647:4b00:1a00::/56";
            S.wanCfg.ipv6.addr = "2601:647:4b00:1a00::1";
          } else {
            S.wanCfg.ipv6.prefix = ""; S.wanCfg.ipv6.addr = "";
          }
          addLog("settings", "Updated WAN IPv6 mode to " + S.wanCfg.ipv6.mode);
        } else if (body.action === "retry") {
          addLog("settings", "Renewed WAN DHCP lease (" + S.wanCfg.ip + ")");
        } else {
          if (body.mode) S.wanCfg.mode = body.mode;
          if (body.mtu) S.wanCfg.mtu = Number(body.mtu);
          if (body.mac_clone !== undefined) S.wanCfg.mac_clone = String(body.mac_clone || "");
          if (body.fixed) {
            Object.assign(S.wanCfg.fixed, body.fixed);
            if (body.fixed.ip) S.wanCfg.ip = body.fixed.ip;
            if (body.fixed.gateway) S.wanCfg.gateway = body.fixed.gateway;
          }
          if (body.pppoe) Object.assign(S.wanCfg.pppoe, body.pppoe);
          addLog("settings", "Saved WAN settings (" + S.wanCfg.mode + ", MTU " + S.wanCfg.mtu + ")");
        }
        emitSse("status", buildStatus());
      }
      return {
        status: 200,
        json: Object.assign({ status: buildStatus(), enabled: S.router_on }, S.wanCfg, {
          up: true,
          wan_ports: ["eth0", "eth2"]
        })
      };
    }
    if (path === "/api/router/dhcp" || path === "/api/router/lan") {
      if (method === "POST") {
        if (body.action === "reserve" && body.mac) {
          const dv = S.devices.find((d) => d.mac === body.mac);
          if (dv) {
            dv.reserved = body.reserved !== undefined ? !!body.reserved : !dv.reserved;
            if (body.ip) dv.ip = body.ip;
            addLog("settings", (dv.reserved ? "Reserved IP " : "Released reservation ") + dv.ip + " for " + dv.name);
          }
        } else {
          if (body.lan_ip) S.dhcpCfg.lan_ip = body.lan_ip;
          if (body.prefix_len) S.dhcpCfg.prefix_len = Number(body.prefix_len);
          if (body.start) S.dhcpCfg.start = body.start;
          if (body.end) S.dhcpCfg.end = body.end;
          if (body.lease_secs) S.dhcpCfg.lease_secs = Number(body.lease_secs);
          if (body.dns) S.dhcpCfg.dns = Object.assign({}, S.dhcpCfg.dns, body.dns);
          addLog("settings", "Saved DHCP & LAN settings (" + S.dhcpCfg.start + "–" + S.dhcpCfg.end + ")");
        }
        emitSse("status", buildStatus());
      }
      const leases = S.devices.map((d) => ({
        mac: d.mac, ip: d.ip, name: d.name, hostname: d.hostname, label: d.name,
        expires: now() + S.dhcpCfg.lease_secs / 2,
        reserved: !!d.reserved, static: !!d.reserved
      }));
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.router_on,
          lan_ip: S.dhcpCfg.lan_ip,
          prefix_len: S.dhcpCfg.prefix_len,
          start: S.dhcpCfg.start,
          end: S.dhcpCfg.end,
          lease_secs: S.dhcpCfg.lease_secs,
          dns_ip: S.dhcpCfg.dns_ip,
          dns: S.dhcpCfg.dns,
          lan_ports: S.lan_ifaces.slice(),
          used: leases.length,
          size: 170,
          leases
        }
      };
    }
    if (path === "/api/router/vlans") {
      if (method === "POST") {
        if (body.action === "remove" && body.id != null) {
          S.vlans = S.vlans.filter((v) => Number(v.id) !== Number(body.id));
          addLog("settings", "Removed VLAN " + body.id);
        } else if (body.action === "edit" && body.id != null) {
          const v = S.vlans.find((x) => Number(x.id) === Number(body.id));
          if (v) {
            if (body.name) v.name = body.name;
            if (body.cidr) v.cidr = body.cidr;
            if (body.isolate !== undefined) v.isolate = !!body.isolate;
            if (body.internet !== undefined) v.internet = !!body.internet;
            addLog("settings", "Updated VLAN " + v.id + " (" + v.name + ")");
          }
        } else if (body.action === "rules" && Array.isArray(body.rules)) {
          S.vlanRules = body.rules.slice();
          addLog("policy", "Updated inter-VLAN routing rules");
        } else if (body.action === "dns_lists" && body.id != null) {
          S.vlanDnsChoice[String(body.id)] = body.choice || "global";
          addLog("settings", "Updated DNS blocklist policy for VLAN " + body.id);
        } else if (body.name) {
          const tag = Number(body.tag || body.id || (40 + S.vlans.length * 10));
          S.vlans.push({
            id: tag, tag, name: body.name, untagged: false,
            cidr: body.cidr || ("192.168." + tag + ".0/24"),
            gateway: body.gateway || ("192.168." + tag + ".1"),
            dhcp: body.dhcp !== false, isolate: !!body.isolate, internet: body.internet !== false, devices: 0
          });
          addLog("settings", "Created VLAN " + tag + " (" + body.name + ")");
        }
      }
      const vlansWithCounts = S.vlans.map((v) => Object.assign({}, v, {
        devices: S.devices.filter((d) => d.vlan_id === v.id).length
      }));
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.router_on,
          vlans: vlansWithCounts,
          rules: S.vlanRules,
          dns_on_lists: S.dnsLists.filter((l) => l.on).map((l) => l.name),
          dns_choice: S.vlanDnsChoice,
          mac_vlan_supported: true
        }
      };
    }
    if (path === "/api/router/forwards") {
      if (method === "POST") {
        if (body.action === "remove" || body.action === "delete") {
          S.forwards = S.forwards.filter((f) => f.id !== body.id);
          addLog("policy", "Removed port forward " + body.id);
        } else if (body.action === "edit" && body.id) {
          const fw = S.forwards.find((f) => f.id === body.id);
          if (fw) {
            Object.assign(fw, body);
            addLog("policy", "Updated port forward " + fw.name);
          }
        } else if (body.action === "upnp") {
          S.upnpCfg.on = !!body.on;
          addLog("policy", "UPnP " + (S.upnpCfg.on ? "enabled" : "disabled"));
        } else if (body.action === "upnp_remove" && body.id) {
          S.upnpCfg.mappings = S.upnpCfg.mappings.filter((m) => m.id !== body.id);
          addLog("policy", "Removed UPnP mapping " + body.id);
        } else if (body.action === "loopback") {
          S.natLoopback = !!body.on;
          addLog("settings", "NAT loopback " + (S.natLoopback ? "enabled" : "disabled"));
        } else if (body.name || body.ext_from) {
          const dev = S.devices.find((d) => d.mac === body.device_id || d.ip === body.int_ip) || S.devices[2];
          S.forwards.push({
            id: "fwd-" + Date.now().toString(36),
            name: body.name || ("Forward " + (body.ext_from || 8080)),
            proto: body.proto || "tcp",
            ext_from: Number(body.ext_from || 8080),
            ext_to: Number(body.ext_to || body.ext_from || 8080),
            int_ip: body.int_ip || dev.ip,
            int_port: Number(body.int_port || body.ext_from || 8080),
            device_id: dev.mac,
            device_name: dev.name,
            enabled: body.enabled !== false,
            state: "working"
          });
          addLog("policy", "Added port forward " + (body.name || body.ext_from) + " -> " + (body.int_ip || dev.ip));
        }
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.router_on,
          wan: S.wanCfg.ip,
          upnp: S.upnpCfg,
          loopback: S.natLoopback,
          forwards: S.forwards,
          devices: S.devices.map((d) => ({ id: d.mac, name: d.name, ip: d.ip }))
        }
      };
    }
    if (path === "/api/router/vpn") {
      if (method === "POST") {
        if (body.action === "settings") {
          if (body.on !== undefined) S.vpnCfg.on = !!body.on;
          if (body.port) { S.vpnCfg.port = Number(body.port); S.vpnCfg.endpoint = S.wanCfg.ip + ":" + S.vpnCfg.port; }
          if (body.subnet) S.vpnCfg.subnet = body.subnet;
          addLog("settings", "WireGuard VPN " + (S.vpnCfg.on ? ("saved (UDP " + S.vpnCfg.port + ")") : "turned off"));
          emitSse("status", buildStatus());
        } else if (body.action === "add") {
          const nextOctet = 2 + S.vpnCfg.peers.length;
          const peer = {
            id: "p-" + Date.now().toString(36),
            name: (body.name || ("Device " + nextOctet)).trim(),
            ip: "10.66.0." + nextOctet,
            pubkey: "wG" + Math.random().toString(36).slice(2, 12) + "9xK2L4pQ8vR1nT5wY0zC3bN6jH8sD=",
            last_handshake: 0, rx_bytes: 0, tx_bytes: 0, active: false
          };
          S.vpnCfg.peers.push(peer);
          addLog("settings", "Added WireGuard peer " + peer.name + " (" + peer.ip + ")");
          return {
            status: 200,
            json: {
              ok: true,
              peer: Object.assign({}, peer, { qr_png: makeDemoQrSvgDataUrl(peer.name), config: makeWireGuardConfig(peer) })
            }
          };
        } else if (body.action === "remove" && body.id) {
          S.vpnCfg.peers = S.vpnCfg.peers.filter((p) => p.id !== body.id);
          addLog("settings", "Removed WireGuard peer " + body.id);
        } else if (body.action === "qr" && body.id) {
          const peer = S.vpnCfg.peers.find((p) => p.id === body.id) || S.vpnCfg.peers[0];
          return { status: 200, json: { ok: true, qr_png: makeDemoQrSvgDataUrl(peer ? peer.name : "peer"), name: peer ? peer.name : "peer" } };
        } else if (body.action === "config" && body.id) {
          const peer = S.vpnCfg.peers.find((p) => p.id === body.id) || S.vpnCfg.peers[0];
          return { status: 200, json: { ok: true, config: makeWireGuardConfig(peer), filename: (peer.name.toLowerCase().replace(/[^a-z0-9]+/g, "-") || "foil-vpn") + ".conf" } };
        }
      }
      return {
        status: 200,
        json: Object.assign({ status: buildStatus(), enabled: S.vpnCfg.on }, S.vpnCfg)
      };
    }
    if (path === "/api/router/qos") {
      if (method === "POST") {
        if (body.action === "save" || body.on !== undefined || body.down_mbps !== undefined) {
          if (body.on !== undefined) S.qosCfg.on = !!body.on;
          if (body.down_mbps) S.qosCfg.down_mbps = Number(body.down_mbps);
          if (body.up_mbps) S.qosCfg.up_mbps = Number(body.up_mbps);
          if (body.auto_tune !== undefined) S.qosCfg.auto_tune = !!body.auto_tune;
          S.qosCfg.latency.grade = S.qosCfg.on ? "A+" : "C";
          S.qosCfg.latency.loaded_ms = S.qosCfg.on ? 9.1 : 48.6;
          addLog("settings", "SQM QoS " + (S.qosCfg.on ? ("saved (" + S.qosCfg.down_mbps + "/" + S.qosCfg.up_mbps + " Mbps)") : "turned off"));
        } else if (body.action === "setup" || body.action === "retry") {
          S.qosCfg.on = true;
          S.qosCfg.down_mbps = Math.round(S.speedState.result.download_mbps * 0.92);
          S.qosCfg.up_mbps = Math.round(S.speedState.result.upload_mbps * 0.92);
          S.qosCfg.latency = { idle_ms: 7.4, loaded_ms: 8.8, grade: "A+" };
          addLog("settings", "Auto-tuned SQM CAKE to " + S.qosCfg.down_mbps + "/" + S.qosCfg.up_mbps + " Mbps");
        }
      }
      return { status: 200, json: Object.assign({ status: buildStatus(), enabled: S.qosCfg.on }, S.qosCfg) };
    }
    if (path === "/api/router/multiwan" || path === "/api/router/dualwan") {
      if (method === "POST") {
        if (body.enabled !== undefined) { S.multiwanCfg.on = !!body.enabled; S.multiwanCfg.enabled = S.multiwanCfg.on; }
        if (body.on !== undefined) { S.multiwanCfg.on = !!body.on; S.multiwanCfg.enabled = S.multiwanCfg.on; }
        if (body.mode) S.multiwanCfg.mode = body.mode;
        if (body.backup_iface) S.multiwanCfg.backup.port = body.backup_iface;
        if (body.backup_port) S.multiwanCfg.backup.port = body.backup_port;
        addLog("settings", "Saved Multi-WAN settings (" + S.multiwanCfg.mode + ")");
      }
      const mw = buildHealthReport().multiwan;
      return {
        status: 200,
        json: Object.assign({}, mw, {
          status: buildStatus(),
          config: {
            enabled: mw.enabled,
            backup_iface: S.multiwanCfg.backup.port || "eth2",
            backup_mode: "dhcp",
            backup_ip: S.multiwanCfg.backup.ip || "",
            backup_prefix: 24,
            backup_gateway: "",
            probe_targets: ["1.1.1.1:53", "9.9.9.9:53"],
            probe_interval_secs: 5,
            fail_threshold: 3,
            recover_threshold: 5,
            auto_failback: true
          },
          state: {
            enabled: mw.enabled,
            active: mw.active,
            primary_ok: true,
            backup_ok: true,
            backup_iface: S.multiwanCfg.backup.port || "eth2",
            manual_override: "",
            failover_count: 0,
            last_switch_at: 0,
            last_probe_at: now() - 4
          }
        })
      };
    }
    if (path === "/api/router/multiwan/switch" && method === "POST") {
      const target = body.target || body.wan || (S.multiwanCfg.active === "primary" ? "backup" : "primary");
      S.multiwanCfg.active = (target === "backup" || target === "wan2") ? "backup" : "primary";
      addLog("settings", "Switched active WAN to " + (S.multiwanCfg.active === "backup" ? S.multiwanCfg.backup.name : S.multiwanCfg.primary.name));
      emitSse("status", buildStatus());
      return { status: 200, json: Object.assign({ ok: true }, buildHealthReport().multiwan) };
    }

    // ---- DNS Module ----
    if (path === "/api/dns" || path === "/api/dns/") {
      const range = qs.get("range") || "24h";
      const mult = range === "1h" ? 0.08 : range === "7d" ? 6.4 : range === "30d" ? 26.5 : 1;
      const qTotal = Math.max(120, Math.round(S.dns_queries_today * mult));
      const bTotal = Math.max(24, Math.round(S.dns_blocked_today * mult));
      const cPct = S.dns_cache_on ? Math.round((S.dns_cached_today / Math.max(1, S.dns_queries_today)) * 100) : 0;
      const chart = Array.from({ length: 24 }, (_, idx) => {
        const w = 0.65 + 0.45 * Math.sin((idx + S.simTick) * 0.45);
        return {
          allowed: Math.round((qTotal - bTotal) / 24 * w),
          blocked: Math.round(bTotal / 24 * (0.7 + 0.4 * Math.cos(idx * 0.6)))
        };
      });
      const onLists = S.dnsLists.filter((l) => l.on).length;
      const ds = buildDnsSettings();
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.dns_on,
          cache_on: S.dns_cache_on,
          service: ds.service,
          totals: { queries: qTotal, blocked: bTotal, cached_pct: cPct, avg_ms: 9 },
          lists: { fetched: true, domains: dnsUniqueDomains(), on: onLists },
          chart,
          bar_label: range === "1h" ? "Per 2.5 min" : range === "7d" ? "Per 7 hours" : range === "30d" ? "Per day" : "Per hour",
          top_domains: [
            { name: "api.github.com", n: Math.round(1420 * mult) },
            { name: "icloud.com", n: Math.round(1180 * mult) },
            { name: "youtubei.googleapis.com", n: Math.round(980 * mult) },
            { name: "store.steampowered.com", n: Math.round(740 * mult) },
            { name: "nas.home.lan", n: Math.round(620 * mult) }
          ],
          top_blocked: [
            { name: "acr.samsungcloudsolution.com", n: Math.round(1840 * mult) },
            { name: "vortex.data.microsoft.com", n: Math.round(920 * mult) },
            { name: "metrics.icloud.com", n: Math.round(640 * mult) },
            { name: "doubleclick.net", n: Math.round(510 * mult) },
            { name: "p2p-cn.reolink.com", n: Math.round(430 * mult) }
          ],
          top_clients: S.devices.slice(0, 6).map((d, idx) => ({
            label: d.name, ip: d.ip, n: Math.round((4800 - idx * 620) * mult)
          })),
          queries_today: S.dns_queries_today,
          blocked_today: S.dns_blocked_today,
          cached_today: S.dns_cached_today,
          block_pct: Math.round((S.dns_blocked_today / Math.max(1, S.dns_queries_today)) * 1000) / 10,
          cache_pct: cPct,
          upstreams: S.dnsUpstreams,
          local_domain: S.dns_local_domain,
          rebind_protect: S.dns_rebind_protect,
          dnssec: S.dns_dnssec,
          queries: S.dnsQueries.slice(0, 40)
        }
      };
    }
    if (path === "/api/dns/pause" && method === "POST") {
      if (body.action === "resume" || !body.minutes) {
        S.dns_paused_until = 0;
        addLog("policy", "Resumed DNS blocklists");
      } else {
        const mins = Number(body.minutes) || 15;
        S.dns_paused_until = now() + mins * 60;
        addLog("policy", "Paused DNS blocklists for " + mins + " minutes");
      }
      emitSse("dns", { paused_until: S.dns_paused_until });
      emitSse("status", buildStatus());
      return { status: 200, json: Object.assign({ ok: true }, buildDnsSettings()) };
    }
    if (path === "/api/dns/flush" && method === "POST") {
      S.dns_cache_count = 0;
      addLog("settings", "Flushed DNS cache");
      emitSse("dns", { flushed: true });
      return { status: 200, json: Object.assign({ ok: true }, buildDnsSettings()) };
    }
    if (path === "/api/dns/lists") {
      if (method === "POST") {
        const act = body.action || "";
        if (act === "list_toggle" || (body.id && (body.on !== undefined || body.enabled !== undefined))) {
          const l = S.dnsLists.find((x) => x.id === body.id);
          if (l) {
            const next = body.on !== undefined ? !!body.on : (body.enabled !== undefined ? !!body.enabled : !l.on);
            l.on = next; l.enabled = next;
            addLog("policy", "DNS blocklist " + l.name + (next ? " enabled" : " disabled"));
          }
        } else if (act === "list_add" && body.url) {
          const id = "custom-" + Date.now().toString(36);
          const name = (body.name || body.url.replace(/^https?:\/\//, "").split("/")[0]).trim();
          S.dnsLists.push({ id, name, url: body.url.trim(), on: true, enabled: true, domains: 14250, fetched_at: now(), starter: false });
          addLog("policy", "Added DNS blocklist " + name);
        } else if (act === "list_remove" && body.id) {
          S.dnsLists = S.dnsLists.filter((x) => x.id !== body.id);
          addLog("policy", "Removed DNS blocklist " + body.id);
        } else if (act === "update" || act === "list_update" || act === "list_update_all") {
          const t = now();
          S.dnsLists.forEach((l) => { if (!body.id || l.id === body.id) l.fetched_at = t; });
          addLog("settings", "Updated DNS blocklists (" + dnsUniqueDomains().toLocaleString() + " domains)");
        } else if (act === "starter_set") {
          S.dnsLists.forEach((l) => { l.on = !!l.starter; l.enabled = l.on; });
          addLog("policy", "Applied starter DNS blocklist set");
        }
        emitSse("dns", { lists_updated: true });
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.dns_on,
          update_time: S.dns_update_time,
          unique_domains: dnsUniqueDomains(),
          lists: S.dnsLists
        }
      };
    }
    if (path === "/api/dns/records" || path === "/api/dns/local") {
      if (method === "POST") {
        const act = body.action || "";
        if (act === "record_add" && body.name && body.answer) {
          S.dnsRecords.push({ id: "rec-" + Date.now().toString(36), name: body.name.trim(), type: body.type || "A", answer: body.answer.trim() });
          addLog("settings", "Added local DNS record " + body.name + " -> " + body.answer);
        } else if (act === "record_remove" && body.id) {
          S.dnsRecords = S.dnsRecords.filter((r) => r.id !== body.id);
          addLog("settings", "Removed local DNS record " + body.id);
        } else if (act === "forward_add" && body.match && body.to) {
          S.dnsForwards.push({ id: "dfwd-" + Date.now().toString(36), match: body.match.trim(), to: body.to.trim() });
          addLog("settings", "Added conditional DNS forward " + body.match + " -> " + body.to);
        } else if (act === "forward_remove" && body.id) {
          S.dnsForwards = S.dnsForwards.filter((f) => f.id !== body.id);
          addLog("settings", "Removed conditional DNS forward " + body.id);
        }
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          domain: S.dns_local_domain,
          records: S.dnsRecords,
          forwards: S.dnsForwards
        }
      };
    }
    if (path === "/api/dns/settings") {
      if (method === "POST") {
        const act = body.action || "";
        if (act === "upstream_toggle" && body.id) {
          const u = S.dnsUpstreams.find((x) => x.id === body.id);
          if (u) u.on = body.on !== undefined ? !!body.on : !u.on;
          addLog("settings", "Toggled DNS upstream " + body.id);
        } else if (act === "upstream_add" && (body.addr || body.provider || body.ip)) {
          const provMap = {
            cloudflare: { name: "Cloudflare", dot: "tls://1.1.1.1:853 (cloudflare-dns.com)", doh: "https://cloudflare-dns.com/dns-query", plain: "1.1.1.1:53" },
            quad9:      { name: "Quad9",      dot: "tls://9.9.9.9:853 (dns.quad9.net)",      doh: "https://dns.quad9.net/dns-query",      plain: "9.9.9.9:53" },
            mullvad:    { name: "Mullvad",    dot: "tls://dns.mullvad.net:853",              doh: "https://dns.mullvad.net/dns-query",    plain: "194.242.2.2:53" },
            adguard:    { name: "AdGuard",    dot: "tls://dns.adguard-dns.com:853",          doh: "https://dns.adguard-dns.com/dns-query",plain: "94.140.14.14:53" },
            nextdns:    { name: "NextDNS",    dot: "tls://dns.nextdns.io:853",               doh: "https://dns.nextdns.io",               plain: "45.90.28.0:53" }
          };
          const pr = body.proto || "dot";
          const pm = provMap[body.provider];
          const addr = body.addr ? body.addr.trim() : pm ? (pm[pr] || pm.dot) : ((body.ip || "1.1.1.1").trim() + (body.tls_name ? " (" + body.tls_name.trim() + ")" : ""));
          const nm = body.name ? body.name.trim() : pm ? pm.name : ("Custom (" + (body.ip || addr) + ")");
          S.dnsUpstreams.push({
            id: "up-" + Date.now().toString(36),
            name: nm,
            addr,
            address: addr,
            proto: pr,
            on: true, ok: true, state: "ok", ms: 12
          });
          addLog("settings", "Added DNS upstream " + nm);
        } else if (act === "upstream_remove" && body.id) {
          S.dnsUpstreams = S.dnsUpstreams.filter((x) => x.id !== body.id);
          addLog("settings", "Removed DNS upstream " + body.id);
        } else if (act === "restart" || act === "retry") {
          addLog("settings", "Restarted FoilGateway DNS resolver");
        } else {
          if (body.via) S.dns_via = body.via;
          if (body.cache_on !== undefined) S.dns_cache_on = !!body.cache_on;
          if (body.cache_size) S.dns_cache_size = Number(body.cache_size);
          if (body.rate_on !== undefined) S.dns_rate_on = !!body.rate_on;
          if (body.rate_limit) S.dns_rate_limit = Number(body.rate_limit);
          if (body.keep_days) S.dns_keep_days = Number(body.keep_days);
          if (body.block_dot !== undefined) S.block_dot = !!body.block_dot;
          if (body.rebind_protect !== undefined) S.dns_rebind_protect = !!body.rebind_protect;
          if (Array.isArray(body.rebind_ok)) S.dns_rebind_ok = body.rebind_ok.slice();
          if (body.dnssec !== undefined) S.dns_dnssec = !!body.dnssec;
          if (body.encrypted_only !== undefined) S.dns_encrypted_only = !!body.encrypted_only;
          if (body.order) S.dns_order = body.order;
          if (body.local_domain) S.dns_local_domain = body.local_domain;
          addLog("settings", "Saved DNS settings");
        }
        emitSse("dns", { settings_updated: true });
        emitSse("status", buildStatus());
      }
      return { status: 200, json: buildDnsSettings() };
    }
    if (path === "/api/dns/queries" || path === "/api/dns/log") {
      const qf = (qs.get("q") || "").toLowerCase();
      const df = qs.get("device") || "";
      const rf = qs.get("result") || "";
      let rows = S.dnsQueries.slice();
      if (qf) rows = rows.filter((r) => r.domain.toLowerCase().includes(qf) || r.device.toLowerCase().includes(qf));
      if (df) rows = rows.filter((r) => r.device === df || r.ip === df);
      if (rf) rows = rows.filter((r) => r.result === rf);
      return {
        status: 200,
        json: {
          status: buildStatus(),
          rows, queries: rows, total: rows.length,
          total_today: S.dns_queries_today,
          keep_days: S.dns_keep_days,
          devices: S.devices.map((d) => ({ id: d.name, label: d.name }))
        }
      };
    }

    // ---- Modules toggle ----
    if (path === "/api/modules" && method === "POST") {
      if (body.module === "router" || body.router !== undefined) S.router_on = body.on !== undefined ? !!body.on : !!body.router;
      if (body.module === "dns" || body.dns !== undefined) S.dns_on = body.on !== undefined ? !!body.on : !!body.dns;
      addLog("settings", "Updated modules (Router: " + (S.router_on ? "on" : "off") + ", DNS: " + (S.dns_on ? "on" : "off") + ")");
      emitSse("status", buildStatus());
      return { status: 200, json: Object.assign({ ok: true }, buildSettings()) };
    }

    // ---- Settings, Users, Certs, Notify, Reference, Storage, Updates, Speed Test ----
    if (path === "/api/settings") {
      if (method === "POST") {
        if (body.theme) S.theme = body.theme;
        if (body.layout) S.layout = body.layout;
        if (body.timezone) S.timezone = body.timezone;
        if (body.hour12 !== undefined) S.hour12 = !!body.hour12;
        if (body.date_fmt) S.date_fmt = body.date_fmt;
        if (body.log_days) S.log_days = Number(body.log_days);
        if (body.admin_from) S.admin_from = body.admin_from;
        if (body.ssh_from) S.ssh_from = body.ssh_from;
        if (body.ssh_from_wan !== undefined) S.ssh_from = body.ssh_from_wan ? "both" : "lan";
        if (body.admin_port) S.admin_port = Number(body.admin_port);
        if (body.safety !== undefined) S.safety = !!body.safety;
        if (Array.isArray(body.safety_hosts)) S.safety_hosts = body.safety_hosts.slice();
        if (body.router_on !== undefined) S.router_on = !!body.router_on;
        if (body.dns_on !== undefined) S.dns_on = !!body.dns_on;
        if (body.geo !== undefined) S.geo_on = !!body.geo;
        if (body.geo_on !== undefined) S.geo_on = !!body.geo_on;
        if (body.action === "geo_on") S.geo_on = true;
        if (body.action === "geo_off") S.geo_on = false;
        if (body.cards && typeof body.cards === "object") Object.assign(S.cards, body.cards);
        if (body.address && typeof body.address === "object") Object.assign(S.address, body.address);
        if (body.ip_mode) S.address.mode = body.ip_mode;
        if (body.ip) S.address.ip = body.ip;
        if (body.wan) S.wan_iface = body.wan;
        if (Array.isArray(body.lan)) S.lan_ifaces = body.lan.slice();
        if (body.action === "rerun_setup") {
          S.setupMode = true;
          document.body.dataset.page = "setup";
        }
        addLog("settings", "Saved gateway settings");
        emitSse("status", buildStatus());
        return { status: 200, json: Object.assign({ ok: true }, buildSettings()) };
      }
      return { status: 200, json: buildSettings() };
    }
    if (path === "/api/users") {
      if (method === "POST") {
        const act = body.action || "";
        if (act === "save" && body.name) {
          const oldName = body.old_name || "";
          let u = S.usersList.find((x) => x.name === (oldName || body.name));
          if (u) {
            u.name = body.name.trim();
            u.role = body.role || u.role;
            u.perms = u.role === "admin" ? API_PERMS.map((p) => p.id) : (body.perms || []);
            if (body.web !== undefined) u.web = !!body.web;
          } else {
            S.usersList.push({
              name: body.name.trim(),
              role: body.role || "viewer",
              web: body.web !== false,
              api: true,
              has_key: false,
              key_hint: "",
              key_used: 0,
              key_from: "",
              perms: body.role === "admin" ? API_PERMS.map((p) => p.id) : (body.perms || ["status"])
            });
          }
          addLog("settings", "Saved user " + body.name.trim());
        } else if (act === "delete" && body.name) {
          S.usersList = S.usersList.filter((x) => x.name !== body.name);
          S.sessionsList = S.sessionsList.filter((s) => s.user !== body.name);
          addLog("settings", "Removed user " + body.name);
        } else if (act === "end_session" && body.id) {
          S.sessionsList = S.sessionsList.filter((s) => s.id !== body.id);
          addLog("settings", "Ended session " + body.id);
        } else if (act === "new_key" && body.name) {
          const u = S.usersList.find((x) => x.name === body.name);
          const key = "fgk_demo_" + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10);
          if (u) {
            u.has_key = true;
            u.key_hint = key.slice(0, 8) + "…" + key.slice(-4);
            u.key_used = now();
            u.key_from = "192.168.10.10";
          }
          addLog("settings", "Generated new API key for " + body.name);
          return { status: 200, json: Object.assign({ ok: true, key }, buildUsers()) };
        } else if (act === "revoke_key" && body.name) {
          const u = S.usersList.find((x) => x.name === body.name);
          if (u) { u.has_key = false; u.key_hint = ""; }
          addLog("settings", "Revoked API key for " + body.name);
        }
      }
      return { status: 200, json: buildUsers() };
    }
    if (path === "/api/certs") {
      if (method === "POST") {
        if (body.action === "new" || body.action === "regenerate") {
          const hex = () => Math.floor(Math.random() * 256).toString(16).toUpperCase().padStart(2, "0");
          S.certState.server.sha256 = Array.from({ length: 20 }, hex).join(":");
          S.certState.server.valid_from = "2026-12-25";
          S.certState.server.valid_to = "2027-12-25";
          addLog("settings", "Regenerated local HTTPS server certificate");
        }
        if (body.action === "seen") S.ca_notice = false;
      }
      return { status: 200, json: buildCerts() };
    }
    if (path === "/api/certs/foilgateway-ca.crt" || path === "/api/certs/foilgateway-ca.cer") {
      return { status: 200, text: "-----BEGIN CERTIFICATE-----\nFOILGATEWAY-DEMO-LOCAL-ROOT-CA\nCN=FoilGateway Local Root CA\nSHA256=" + S.certState.ca.sha256 + "\n-----END CERTIFICATE-----\n" };
    }
    if (path === "/api/notify") {
      if (method === "POST") {
        const act = body.action || "";
        if (act === "save" && body.name) {
          const existing = body.id ? S.notifyDests.find((d) => d.id === body.id) : null;
          const secret = "fg_whsec_" + Math.random().toString(36).slice(2, 14);
          if (existing) {
            existing.name = body.name.trim();
            existing.url = body.url || existing.url;
            existing.pin = body.pin || "";
            existing.events = Array.isArray(body.events) ? body.events.slice() : existing.events;
            existing.local_ok = !!body.local_ok;
          } else {
            S.notifyDests.push({
              id: "n-" + Date.now().toString(36),
              name: body.name.trim(),
              url: body.url || "https://ntfy.sh/foil-demo",
              pin: body.pin || "",
              events: Array.isArray(body.events) ? body.events.slice() : ["new_device", "look", "settings"],
              local_ok: !!body.local_ok,
              secret_made: now(),
              last_sent: 0,
              last_result: ""
            });
          }
          addLog("settings", "Saved notification destination " + body.name.trim());
          return { status: 200, json: { ok: true, secret, status: buildStatus(), dests: S.notifyDests, recent: S.notifyRecent, events: NOTIFY_EVENTS } };
        }
        if (act === "test" && body.id) {
          const dest = S.notifyDests.find((d) => d.id === body.id);
          if (dest) {
            dest.last_sent = now();
            dest.last_result = "delivered";
            S.notifySeq += 1;
            S.notifyRecent.unshift({ seq: S.notifySeq, at: now(), to: dest.name, what: { type: "test" }, result: "delivered", error: "" });
            if (S.notifyRecent.length > 30) S.notifyRecent.length = 30;
            addLog("settings", "Sent test notification to " + dest.name + " (delivered)");
          }
        }
        if (act === "rotate" && body.id) {
          const dest = S.notifyDests.find((d) => d.id === body.id);
          if (dest) dest.secret_made = now();
          const secret = "fg_whsec_" + Math.random().toString(36).slice(2, 14);
          return { status: 200, json: { ok: true, secret, status: buildStatus(), dests: S.notifyDests, recent: S.notifyRecent, events: NOTIFY_EVENTS } };
        }
        if (act === "delete" && body.id) {
          S.notifyDests = S.notifyDests.filter((d) => d.id !== body.id);
          addLog("settings", "Removed notification destination " + body.id);
        }
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          dests: S.notifyDests,
          recent: S.notifyRecent,
          events: NOTIFY_EVENTS
        }
      };
    }
    if (path === "/api/reference") {
      return { status: 200, json: { auth: "Send the key in the Authorization header: Bearer fgk_...", perms: API_PERMS, routes: API_ROUTES } };
    }
    if (path === "/api/storage") {
      if (method === "POST") {
        const act = body.action || "";
        if (act === "on") { S.storageCfg.on = true; S.storageCfg.state = "choose"; }
        else if (act === "off") { S.storageCfg.on = false; S.storageCfg.dest = { logs: "builtin", backups: "builtin" }; }
        else if (act === "choose") { S.storageCfg.state = "choose"; }
        else if (act === "use" || act === "format") {
          const drv = S.storageCfg.drives.find((x) => x.uuid === body.uuid) || S.storageCfg.drives[0];
          if (drv) { drv.fs = "ext4"; S.storageCfg.drive = drv; S.storageCfg.state = "using"; S.storageCfg.on = true; S.storageCfg.dest = { logs: "drive", backups: "drive" }; }
          addLog("settings", "Mounted external storage: " + (drv ? drv.name : "drive"));
        } else if (act === "schedule") {
          if (body.on !== undefined) S.storageCfg.schedule.on = !!body.on;
          if (body.every) S.storageCfg.schedule.every = body.every;
          if (Array.isArray(body.days)) S.storageCfg.schedule.days = body.days.slice();
          if (body.keep) {
            S.storageCfg.schedule.keep = Number(body.keep);
            if (S.storageCfg.backups.list.length > S.storageCfg.schedule.keep) {
              S.storageCfg.backups.list.length = S.storageCfg.schedule.keep;
            }
          }
          addLog("settings", "Saved backup schedule (" + S.storageCfg.schedule.every + ", keep " + S.storageCfg.schedule.keep + ")");
        } else if (act === "backup_now") {
          const t = now();
          S.storageCfg.backups.list.unshift({ id: "bkp-" + Date.now().toString(36), at: t, size: 332 * 1024, kind: "manual", label: "Manual backup" });
          S.storageCfg.backups.last = { at: t, ok: true };
          addLog("settings", "Created manual configuration backup");
        } else if (act === "restore" && body.id) {
          const b = S.storageCfg.backups.list.find((x) => x.id === body.id);
          S.storageCfg.backups.restore = { state: "done", from: b ? b.at : now() - 86400 };
          addLog("settings", "Restored configuration from backup " + body.id);
        } else if (act === "restore_clear") {
          S.storageCfg.backups.restore = null;
        } else if (act === "delete" && body.id) {
          S.storageCfg.backups.list = S.storageCfg.backups.list.filter((x) => x.id !== body.id);
          addLog("settings", "Removed backup " + body.id);
        }
      }
      return {
        status: 200,
        json: Object.assign({
          status: buildStatus(),
          used_mb: 2104, total_mb: 16384, free_mb: 14280,
          log_mb: 48, db_mb: 18,
          snapshots: S.snapshots
        }, S.storageCfg)
      };
    }
    if (path === "/api/snapshots") {
      return { status: 200, json: { status: buildStatus(), snapshots: S.snapshots } };
    }
    if (path === "/api/snapshots/restore" && method === "POST") {
      const sn = S.snapshots.find((x) => x.id === body.id);
      addLog("settings", "Restored snapshot: " + (sn ? sn.label : body.id));
      return { status: 200, json: { ok: true, restored: body.id } };
    }
    if (path === "/api/backup" || path === "/api/storage/backup") {
      const snap = JSON.stringify({
        foilgateway_demo_backup: true,
        version: DEMO_VERSION,
        exported_at: new Date().toISOString(),
        placement: S.placement,
        firewall: { mode: S.fw_mode, preset: S.preset, countries: S.countries, white: S.white, black: S.black },
        devices: S.devices.length,
        vlans: S.vlans.length,
        dns_lists: S.dnsLists.filter((l) => l.on).length
      }, null, 2);
      return { status: 200, text: snap };
    }
    if (path === "/api/restore") {
      addLog("settings", "Validated and applied configuration backup");
      return { status: 200, json: { ok: true } };
    }
    if (path === "/api/updates" || path === "/api/updates/check") {
      return {
        status: 200,
        json: {
          status: buildStatus(),
          installed: DEMO_VERSION, current: DEMO_VERSION, latest: DEMO_VERSION,
          available: false, checked_at: now() - 420, last_checked: now() - 420,
          published_at: "2026-12-20T18:30:00Z",
          notes: "You are running the latest FoilGateway v3.0.1 release."
        }
      };
    }
    if (path === "/api/updates/progress") {
      return { status: 200, json: { running: false, pct: 100, step: "Idle" } };
    }
    if (path === "/api/updates/ack" || path === "/api/update-pending" || path === "/api/ping") {
      return { status: 200, json: { ok: true, pending: false, pong: true } };
    }
    if (path === "/api/speed-test") {
      if (method === "POST") {
        if (body.action === "cancel") {
          S.speedState.state = "cancelled";
          return { status: 200, json: Object.assign({ ok: true, status: buildStatus() }, S.speedState) };
        }
        S.speedState.state = "running";
        S.speedState.progress = 15;
        const runId = Date.now();
        S._speedRunId = runId;
        setTimeout(() => { if (S._speedRunId === runId && S.speedState.state === "running") S.speedState.progress = 55; }, 600);
        setTimeout(() => {
          if (S._speedRunId !== runId || S.speedState.state !== "running") return;
          const res = {
            at: now(),
            download_mbps: Math.round((922 + Math.random() * 28) * 10) / 10,
            upload_mbps: Math.round((396 + Math.random() * 24) * 10) / 10,
            ping_ms: Math.round((7.2 + Math.random() * 1.9) * 10) / 10,
            jitter_ms: Math.round((0.7 + Math.random() * 0.6) * 10) / 10,
            server: "Seattle, WA (Demo)"
          };
          S.speedState.state = "done";
          S.speedState.progress = 100;
          S.speedState.result = res;
          S.speedState.history.unshift(res);
          if (S.speedState.history.length > 12) S.speedState.history.length = 12;
          addLog("settings", "Speed test complete: " + res.download_mbps + " Mbps down / " + res.upload_mbps + " Mbps up (" + res.ping_ms + " ms)");
        }, 1500);
        return { status: 200, json: Object.assign({ ok: true, status: buildStatus() }, S.speedState) };
      }
      return { status: 200, json: Object.assign({ status: buildStatus() }, S.speedState) };
    }
    if (path === "/api/restart") {
      S.daemon_start_ts = now();
      S.daemon_uptime_base = 0;
      addLog("settings", "Reloaded FoilGateway services cleanly");
      emitSse("status", buildStatus());
      return { status: 200, json: { ok: true } };
    }
    if (path === "/api/updates/install" || path === "/api/rollback-version") {
      addLog("settings", "Verified signed release v" + DEMO_VERSION);
      return { status: 200, json: { ok: true } };
    }
    if (path === "/api/hold") {
      return { status: 200, json: { ok: true, held: false, why: "" } };
    }

    // ---- Fallback ----
    return { status: 200, json: { ok: true, status: buildStatus() } };
  }

  // ---------- Intercept window.fetch ----------
  const realFetch = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    const urlStr = typeof input === "string" ? input : (input && input.url) || "";
    const u = new URL(urlStr, window.location.origin);
    if (u.pathname.startsWith("/api/")) {
      const method = ((init && init.method) || (input && input.method) || "GET").toUpperCase();
      const bodyText = init && typeof init.body === "string" ? init.body : "";
      const res = await handleApi(method, u.pathname + u.search, bodyText);
      if (res.text !== undefined) {
        return new Response(res.text, { status: res.status, headers: { "Content-Type": "text/plain; charset=utf-8" } });
      }
      return new Response(JSON.stringify(res.json), { status: res.status, headers: { "Content-Type": "application/json" } });
    }
    return realFetch(input, init);
  };

  // ---------- Intercept EventSource (/api/events) ----------
  const sseListeners = [];
  window.EventSource = function DemoEventSource(url) {
    this.url = url;
    this.readyState = 1;
    this._ls = {};
    this.addEventListener = (type, fn) => {
      (this._ls[type] = this._ls[type] || []).push(fn);
    };
    this.removeEventListener = (type, fn) => {
      if (!this._ls[type]) return;
      this._ls[type] = this._ls[type].filter((f) => f !== fn);
    };
    this.close = () => { this.readyState = 2; };
    sseListeners.push(this);
    setTimeout(() => { if (typeof this.onopen === "function") this.onopen({ type: "open" }); }, 50);
  };
  function emitSse(type, payload) {
    const data = JSON.stringify(payload);
    sseListeners.forEach((es) => {
      if (es.readyState !== 1) return;
      const evt = { type, data };
      (es._ls[type] || []).forEach((fn) => { try { fn(evt); } catch (_) {} });
      if (type === "message" && typeof es.onmessage === "function") { try { es.onmessage(evt); } catch (_) {} }
    });
  }

  // ---------- Live Traffic Simulator (runs every 2.5s, respects ALL user rules) ----------
  setInterval(() => {
    ensureExtendedState();
    S.simTick += 1;
    const t = now();

    // Update active device rates & cumulative bytes respecting policy, pause, and block_all
    let totalDown = 0;
    let totalUp = 0;
    S.devices.forEach((d, idx) => {
      if (!d.online || isDeviceBlockedFromInternet(d)) {
        d.down_rate = 0;
        d.up_rate = 0;
        if (d.online) d.last_seen = t - (idx % 4);
        return;
      }
      const wave = 0.7 + 0.55 * Math.abs(Math.sin((S.simTick + idx * 1.9) * 0.52));
      d.down_rate = Math.max(18000, Math.round(d.base_down * wave));
      d.up_rate   = Math.max(8000,  Math.round(d.base_up * (0.75 + 0.4 * Math.abs(Math.cos((S.simTick + idx) * 0.45)))));
      d.down += Math.round(d.down_rate * 0.32);
      d.up   += Math.round(d.up_rate * 0.32);
      d.last_seen = t - (idx % 4);
      totalDown += d.down_rate;
      totalUp   += d.up_rate;
    });
    S.wan_down_bps = S.fw_mode === "block_all" ? 0 : Math.max(totalDown, 1200000);
    S.wan_up_bps   = S.fw_mode === "block_all" ? 0 : Math.max(totalUp, 380000);

    // Live DNS query (respects DNS on/off, pause, blocklists, whitelist/blacklist, and device state)
    if (S.dns_on) {
      const dq = DNS_SIM_POOL[S.simTick % DNS_SIM_POOL.length];
      const ddev = S.devices[dq.devIdx] || S.devices[0];
      if (ddev.online) {
        const domain = dq.q || dq.domain || "api.github.com";
        const dnsPaused = S.dns_paused_until > t;
        const anyListOn = S.dnsLists.some((l) => l.on);
        let result = dq.action || "allowed";
        let why = dq.list || (result === "cached" ? "cache" : "upstream");
        if (hostInList(domain, S.white) || hostInList(domain, ddev.allow)) {
          result = "allowed"; why = "whitelist";
        } else if (hostInList(domain, S.black) || hostInList(domain, ddev.deny)) {
          result = "blocked"; why = "blacklist";
        } else if (result === "blocked" && (dnsPaused || !anyListOn)) {
          result = "allowed"; why = dnsPaused ? "paused" : "upstream";
        } else if (result === "cached" && !S.dns_cache_on) {
          result = "allowed"; why = "upstream";
        }
        S.dns_queries_today += 2;
        if (result === "blocked") S.dns_blocked_today += 1;
        if (result === "cached") { S.dns_cached_today += 1; S.dns_cache_count = Math.min(S.dns_cache_size, S.dns_cache_count + 1); }
        const qRow = {
          t, device: ddev.name, ip: ddev.ip,
          domain, type: dq.qtype || "A",
          result, why, ms: result === "cached" ? 1 : (dq.ms || 9)
        };
        S.dnsQueries.unshift(qRow);
        if (S.dnsQueries.length > 100) S.dnsQueries.length = 100;
        emitSse("dns", qRow);
      }
    }

    // Alternate between realistic allowed & blocked traffic in Capture Log
    if (S.simTick % 2 === 0) {
      const bf = FLOW_POOL_BLOCKED[S.simTick % FLOW_POOL_BLOCKED.length];
      const bdev = S.devices[bf.devIdx] || S.devices[0];
      const why = evaluateFlowBlockReason(bf, bdev);
      if (why) {
        S.blocked_today += 1;
        if (why === "telemetry") {
          S.telemetry_today += 1;
          bdev.telemetry_blocked_count = (bdev.telemetry_blocked_count || 0) + 1;
        }
        addLog("block", "Blocked (" + why + ") — " + bdev.name + " -> " + bf.host + ":" + bf.port, {
          device: bdev.mac, label: bdev.name, remote: bf.host, proto: bf.proto, port: bf.port, reason: why
        });
      } else {
        addLog("allow", "Allowed — " + bdev.name + " -> " + bf.host + ":" + bf.port, {
          device: bdev.mac, label: bdev.name, remote: bf.host, proto: bf.proto, port: bf.port, reason: "allowed"
        });
      }
    } else {
      const af = FLOW_POOL_ALLOWED[S.simTick % FLOW_POOL_ALLOWED.length];
      const adev = S.devices[af.devIdx] || S.devices[0];
      if (adev.online) {
        const why = evaluateFlowBlockReason(af, adev);
        if (why) {
          S.blocked_today += 1;
          addLog("block", "Blocked (" + why + ") — " + adev.name + " -> " + af.host + ":" + af.port, {
            device: adev.mac, label: adev.name, remote: af.host, proto: af.proto, port: af.port, reason: why
          });
        } else {
          addLog("allow", "Connected — " + adev.name + " -> " + af.host + ":" + af.port + " (" + (af.city || af.cc) + ")", {
            device: adev.mac, label: adev.name, remote: af.host, proto: af.proto, port: af.port, reason: "allowed"
          });
        }
      }
    }

    emitSse("status", buildStatus());
    if (S.simTick % 2 === 0) emitSse("devices", { devices: S.devices.map(formatDevice) });
  }, 2500);

  // ---------- SPA Navigation & /api/* Download Intercept (never escape /demo/) ----------
  document.addEventListener("click", (e) => {
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a) return;
    const href = a.getAttribute("href") || "";
    if (href.startsWith("/api/")) {
      e.preventDefault();
      e.stopImmediatePropagation();
      window.__demoDownload(href);
      return;
    }
    if (href === "/login" || href === "/setup") {
      e.preventDefault();
      e.stopImmediatePropagation();
      if (href === "/setup") {
        S.setupMode = true;
        document.body.dataset.page = "setup";
      } else {
        S.loggedIn = true;
        S.setupMode = false;
        document.body.dataset.page = "dashboard";
      }
      if (typeof window.__fgNavigate === "function") {
        window.__fgNavigate(href === "/setup" ? "/setup" : "/", true);
      } else {
        window.__demoPush(href === "/setup" ? "/setup" : "/", true);
        window.dispatchEvent(new PopStateEvent("popstate"));
      }
    }
  }, true);

  // ---------- Initial Body Page ----------
  if (S.setupMode) {
    document.body.dataset.page = "setup";
  } else {
    document.body.dataset.page = "dashboard";
  }

  // ---------- Demo Banner + Zero-Cutoff Viewport CSS ----------
  function mountDemoBar() {
    const style = document.createElement("style");
    style.id = "fg-demo-style";
    style.textContent = `
      :root { --demo-bar-h: 40px; }
      html, body { height: 100% !important; margin: 0 !important; }
      body { padding-top: var(--demo-bar-h) !important; box-sizing: border-box !important; }
      .shell, aside, main, .solo, body.layout-v3 .shell {
        height: calc(100vh - var(--demo-bar-h)) !important;
        height: calc(100dvh - var(--demo-bar-h)) !important;
        max-height: calc(100dvh - var(--demo-bar-h)) !important;
        box-sizing: border-box !important;
      }
      .map-panel.full, .overlay, .v3-qf-overlay, .v3-drawer-bg {
        top: var(--demo-bar-h) !important;
        height: calc(100vh - var(--demo-bar-h)) !important;
        height: calc(100dvh - var(--demo-bar-h)) !important;
        box-sizing: border-box !important;
      }
      #fg-demo-bar {
        position: fixed; top: 0; left: 0; right: 0; height: var(--demo-bar-h);
        z-index: 99999; display: flex; align-items: center; gap: 10px;
        padding: 0 14px; background: #0f172a; color: #e2e8f0;
        border-bottom: 1px solid #334155; font: 12.5px/1.2 system-ui, -apple-system, sans-serif;
        box-sizing: border-box;
      }
      #fg-demo-bar .fg-badge {
        background: #22c55e22; color: #4ade80; border: 1px solid #22c55e55;
        padding: 2px 8px; border-radius: 999px; font-weight: 600; white-space: nowrap;
      }
      #fg-demo-bar select, #fg-demo-bar button {
        background: #1e293b; color: #f8fafc; border: 1px solid #475569;
        border-radius: 6px; padding: 4px 8px; font-size: 12px; cursor: pointer;
      }
      #fg-demo-bar a { color: #38bdf8; text-decoration: none; margin-left: auto; white-space: nowrap; }
      #fg-demo-bar a:hover { text-decoration: underline; }
      #fg-demo-modal {
        position: fixed; inset: 0; top: var(--demo-bar-h); z-index: 100000;
        background: rgba(2, 6, 23, 0.72); display: flex; align-items: center; justify-content: center;
        padding: 16px;
      }
      .fg-dm-card {
        background: #0f172a; color: #e2e8f0; border: 1px solid #334155; border-radius: 12px;
        max-width: 460px; width: 100%; padding: 18px 20px; box-shadow: 0 20px 50px rgba(0,0,0,0.5);
        font: 13.5px/1.5 system-ui, -apple-system, sans-serif;
      }
      .fg-dm-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; font-size: 15px; }
      .fg-dm-x { background: transparent; border: 0; color: #94a3b8; cursor: pointer; font-size: 16px; }
      .fg-dm-why, .fg-dm-real { margin: 8px 0; color: #cbd5e1; }
      .fg-dm-foot { margin-top: 14px; text-align: right; }
      .fg-dm-ok { background: #2563eb; color: #fff; border: 0; border-radius: 7px; padding: 6px 14px; cursor: pointer; font-weight: 600; }
    `;
    document.head.appendChild(style);

    const bar = document.createElement("div");
    bar.id = "fg-demo-bar";
    bar.innerHTML =
      '<span class="fg-badge">LIVE SIMULATED DEMO</span>' +
      '<label style="display:flex;align-items:center;gap:6px;">Mode: ' +
        '<select id="fg-demo-mode">' +
          Object.keys(MODES).map((k) => '<option value="' + k + '"' + (k === S.modeKey ? ' selected' : '') + '>' + MODES[k].label + '</option>').join("") +
        '</select>' +
      '</label>' +
      '<button type="button" id="fg-demo-reset">Reset demo</button>' +
      '<span style="color:#94a3b8;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">Simulated traffic active — click any device, map, port, or setting</span>' +
      '<a href="../">← Back to ibgeek.me</a>';
    document.body.prepend(bar);

    document.getElementById("fg-demo-mode").addEventListener("change", (e) => {
      const next = e.target.value;
      const base = document.querySelector("base") ? document.querySelector("base").getAttribute("href") : "./";
      window.location.href = base + "?mode=" + encodeURIComponent(next);
    });
    document.getElementById("fg-demo-reset").addEventListener("click", () => {
      const base = document.querySelector("base") ? document.querySelector("base").getAttribute("href") : "./";
      window.location.href = base + "?mode=" + encodeURIComponent(S.modeKey);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountDemoBar);
  } else {
    mountDemoBar();
  }
})();
