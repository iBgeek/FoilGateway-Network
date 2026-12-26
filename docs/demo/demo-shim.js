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
      { mac: "64:16:66:c1:88:3f", name: "Living Room TV",     hostname: "samsung-tv",  ip: "192.168.20.41", vendor: "Samsung",       policy: "normal",  telemetry: true,  telemetry_off: false, telemetry_mode: "on",  first_seen: t - 86400 * 50, last_seen: t - 3,    new: false, up_rate: 260000,  down_rate: 18200000, up: 120000000,  down: 22400000000, online: true,  audit_until: t + 1800, auditing: true, telemetry_blocked_count: 412, vlan: 20, allow: [], deny: ["acr.samsungcloudsolution.com"] },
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
      admin_from: "both",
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
        { id: 301, key: "a301", ts: t - 120,  last: t - 120,  device: "Living Room TV",     mac: "64:16:66:c1:88:3f", label: "Living Room TV",     remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443, count: 48, reason: "telemetry", why: "telemetry", dir: "out", handled: false },
        { id: 302, key: "a302", ts: t - 420,  last: t - 420,  device: "Living Room TV",     mac: "64:16:66:c1:88:3f", label: "Living Room TV",     remote: "osb-kr.samsungqbe.com",        proto: "tcp", port: 443, count: 19, reason: "telemetry", why: "telemetry", dir: "out", handled: false },
        { id: 303, key: "a303", ts: t - 780,  last: t - 780,  device: "Front Porch Camera", mac: "ec:71:db:04:7a:51", label: "Front Porch Camera", remote: "47.88.59.142",                 proto: "tcp", port: 443, count: 27, reason: "lan_only",  why: "local-only",dir: "out", handled: false },
        { id: 304, key: "a304", ts: t - 1320, last: t - 1320, device: "Guest Tablet",       mac: "7c:2e:bd:63:40:98", label: "Guest Tablet",       remote: "log-ingestion.tiktokv.com",    proto: "tcp", port: 443, count: 11, reason: "telemetry", why: "telemetry", dir: "out", handled: false }
      ],

      logRows: [
        { id: 401, ts: t - 12,  kind: "block",   device: "64:16:66:c1:88:3f", label: "Living Room TV",     remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443,  reason: "telemetry", text: "Blocked Smart TV Telemetry from Living Room TV to acr.samsungcloudsolution.com:443" },
        { id: 402, ts: t - 35,  kind: "block",   device: "ec:71:db:04:7a:51", label: "Front Porch Camera", remote: "47.88.59.142",                 proto: "tcp", port: 443,  reason: "lan_only",  text: "Blocked Front Porch Camera (Local-Only) attempting outbound 47.88.59.142:443" },
        { id: 403, ts: t - 78,  kind: "block",   device: "",                  label: "WAN",                remote: "91.214.124.88",                proto: "tcp", port: 23,   reason: "geo",       text: "Blocked inbound Telnet scan from 91.214.124.88 (RU)" },
        { id: 404, ts: t - 140, kind: "block",   device: "00:11:32:9e:44:7c", label: "Synology NAS",       remote: "194.26.135.72",                proto: "tcp", port: 3389, reason: "threat",    text: "Blocked threat-feed host 194.26.135.72 probing RDP (TCP 3389)" },
        { id: 405, ts: t - 260, kind: "device",  device: "7c:2e:bd:63:40:98", label: "Guest Tablet",       remote: "192.168.30.18",                proto: "",    port: 0,    reason: "new",       text: "New device Guest Tablet (Apple) appeared at 192.168.30.18" },
        { id: 406, ts: t - 410, kind: "setting", device: "",                  label: "tony",               remote: "",                             proto: "",    port: 0,    reason: "setting",   text: "tony updated Threat & Telemetry feeds (HaGeZi + OISD + Spamhaus DROP)." }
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
        { id: 1,  tag: 1,  name: "Home LAN", untagged: true,  cidr: "192.168.10.0/24", gateway: "192.168.10.1", dhcp: true, isolate: false, internet: true,  devices: 5 },
        { id: 20, tag: 20, name: "IoT & TV", untagged: false, cidr: "192.168.20.0/24", gateway: "192.168.20.1", dhcp: true, isolate: true,  internet: true,  devices: 4 },
        { id: 30, tag: 30, name: "Guest",    untagged: false, cidr: "192.168.30.0/24", gateway: "192.168.30.1", dhcp: true, isolate: true,  internet: true,  devices: 1 }
      ],

      forwards: [
        { id: "fwd-1", name: "WireGuard VPN", proto: "udp", ext_from: 51820, ext_to: 51820, int_ip: "192.168.10.20", int_port: 51820, device_id: "00:11:32:9e:44:7c", device_name: "Synology NAS", enabled: true, state: "working" },
        { id: "fwd-2", name: "Home Assistant (TLS)", proto: "tcp", ext_from: 8443, ext_to: 8443, int_ip: "192.168.10.25", int_port: 8123, device_id: "dc:a6:32:77:10:a9", device_name: "Home Assistant", enabled: false, state: "paused" }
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

  function buildConns(onlyIp) {
    const t = now();
    const list = [];
    const arcs = [];
    const countries = {};
    FLOW_POOL_ALLOWED.forEach((f, i) => {
      const dev = S.devices[f.devIdx] || S.devices[0];
      if (onlyIp && dev.ip !== onlyIp) return;
      const pulse = 1 + 0.35 * Math.sin((S.simTick + i) * 0.9);
      const bps = Math.round((180000 + (i * 97000)) * pulse);
      const dir = i % 3 === 0 ? "out" : "in";
      const countryName = ALL_COUNTRIES[f.cc] || f.cc;
      const key = [dev.mac, dir, f.remote, f.proto, f.port].join("|");
      list.push({
        key,
        device: dev.name,
        mac: dev.mac,
        src: dev.ip,
        dst: f.remote,
        remote: f.remote,
        host: f.host,
        domain: f.host,
        owner: f.owner || "",
        what: f.what || (f.port === 443 ? "HTTPS" : ""),
        proto: f.proto,
        port: f.port,
        cc: f.cc,
        country: countryName,
        city: f.city,
        place: { country: countryName, city: f.city, cc: f.cc, lat: f.lat, lon: f.lon },
        dir,
        bytes: bps * 14,
        rate: bps,
        last: t - (i % 5)
      });
      arcs.push({
        cc: f.cc,
        country: ALL_COUNTRIES[f.cc] || f.cc,
        city: f.city,
        lat: f.lat,
        lon: f.lon,
        count: 1 + ((S.simTick + i) % 4),
        bytes: bps * 14,
        dir: i % 3 === 0 ? "out" : "in",
        blocked: false,
        devices: [dev.name],
        hosts: [f.host]
      });
      countries[f.cc] = (countries[f.cc] || 0) + 1;
    });
    return { list, map: { arcs, points: arcs, countries: Object.keys(countries), counts: countries, blocked: false } };
  }

  function buildBlockedMap() {
    const arcs = [];
    const countries = {};
    FLOW_POOL_BLOCKED.forEach((f, i) => {
      const dev = S.devices[f.devIdx] || S.devices[0];
      arcs.push({
        cc: f.cc,
        country: ALL_COUNTRIES[f.cc] || f.cc,
        city: f.city,
        lat: f.lat,
        lon: f.lon,
        count: 4 + ((S.simTick + i * 3) % 19),
        bytes: 42000 * (i + 1),
        dir: f.reason === "geo" ? "in" : "out",
        blocked: true,
        reason: f.reason,
        devices: [dev.name],
        hosts: [f.host]
      });
      countries[f.cc] = (countries[f.cc] || 0) + 1;
    });
    return { arcs, points: arcs, countries: Object.keys(countries), counts: countries, blocked: true };
  }

  function buildStatus() {
    const t = now();
    const onlineCount = S.devices.filter((d) => t - d.last_seen < 120).length;
    const newCount = S.devices.filter((d) => d.new).length;
    const unhandledAlerts = S.alerts.filter((a) => !a.handled).length;
    const auditing = S.devices.filter((d) => d.audit_until > t).map((d) => ({ mac: d.mac, label: d.name, until: d.audit_until }));
    const uptime = 86400 * 14 + (t - START_TS);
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
      wan_bps: [S.wan_down_bps, S.wan_up_bps],
      lan_bps: [S.wan_up_bps, S.wan_down_bps],
      telemetry_all: S.telemetry_all,
      telemetry_hosts: 12480,
      strict_ports: 12,
      preset_chip: S.preset,
      wan: { name: "eth0", link: true, speed: "1000Mb/s", mac: "e4:5f:01:10:00:01", ips: [S.router_on ? "98.142.64.21/24" : "192.168.10.1/24"] },
      lan: { name: "eth1", link: true, speed: "1000Mb/s", mac: "e4:5f:01:10:00:02", ips: ["192.168.10.1/24"] },
      wan_name: "eth0",
      lan_name: "eth1",
      lans: ["eth1"],
      filtering: true,
      bridge: !S.router_on,
      uptime,
      uptime_secs: uptime,
      daemon_uptime: uptime,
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
      cards: {},
      new_devices: newCount,
      pending: null,
      safety: true,
      now: t,
      offset: -28800,
      timezone: S.timezone,
      hour12: true,
      date_fmt: "mdy",
      rollback_secs: 180,
      admin_from: S.admin_from,
      admin_nudge: false,
      ca_notice: false,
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
      out.router = { wan_up: true, wan_ip: "98.142.64.21", leases: S.devices.length, vpn_peers: 1 };
    }
    return out;
  }

  function buildHealthReport() {
    const t = now();
    const checks = [
      { id: "firewall_rules", label: "Firewall rules", ok: true, detail: "Rules loaded cleanly (nftables active).", action: "" },
      { id: "network_path", label: "Network ports", ok: true, detail: S.router_on ? "WAN (eth0) and LAN (eth1) both up at 1000Mb/s." : "Bridge ports eth0 and eth1 both up at 1000Mb/s.", action: "" },
      { id: "disk_space", label: "Storage space", ok: true, detail: "14,280 MB free of 16,384 MB (87% free).", action: "" },
      { id: "dns_resolver", label: "DNS resolver", ok: true, detail: S.dns_on ? ("Active with 2 upstreams, " + S.dns_queries_today.toLocaleString() + " queries today.") : "DNS module is off.", action: "" },
      { id: "qos_kernel", label: "QoS kernel support", ok: true, detail: "Active QoS tier: cake (bufferbloat protection ready).", action: "" }
    ];
    return {
      healthy: true,
      score: 100,
      version: DEMO_VERSION,
      uptime_secs: 86400 * 14 + (t - START_TS),
      watchdog: { active: true, heartbeats: 12040 + S.simTick },
      memory: { rss_bytes: 34 * 1024 * 1024 },
      disk: { used_bytes: 2104 * 1024 * 1024, total_bytes: 16384 * 1024 * 1024, free_bytes: 14280 * 1024 * 1024 },
      dns: { enabled: S.dns_on, upstreams: 2, queries_today: S.dns_queries_today },
      safe_apply: { active: false, pending: false, seconds_left: 0, secs_left: 0, kind: "" },
      multiwan: { enabled: false, active: "wan1", mode: "failover", wans: [{ id: "wan1", port: "eth0", state: "up", ip: "98.142.64.21", latency_ms: 8 }] },
      kernel: { qos_tier: "cake", has_tc: true, has_nft: true, sch_cake: true, sch_htb: true, sch_tbf: true, sch_fq_codel: true, ifb: true },
      checks,
      status: buildStatus()
    };
  }

  function buildSummary() {
    return {
      blocked_today: S.blocked_today,
      telemetry_today: S.telemetry_today,
      threats_today: Math.round(S.blocked_today * 0.22),
      geo_today: Math.round(S.blocked_today * 0.14),
      dns_blocked_today: S.dns_blocked_today
    };
  }

  function buildFirewall(withRules) {
    const t = now();
    const presets = [
      { id: "relaxed",  name: "Relaxed",  desc: "Threat feeds on; minimal friction for guests and gaming.", active: S.preset === "relaxed" },
      { id: "balanced", name: "Balanced", desc: "Blocks threats, Smart TV & IoT telemetry, and high-risk inbound ports.", active: S.preset === "balanced" },
      { id: "strict",   name: "Strict",   desc: "Default-deny outbound telemetry, DoT/VPN blocked, new devices held.", active: S.preset === "strict" },
      { id: "fortnox",  name: "FortNox",  desc: "Ultra-paranoid lockdown: allowlist-first, full geo-block, deep detect.", active: S.preset === "fortnox" }
    ];
    const feeds = [
      { id: "spamhaus_drop", name: "Spamhaus DROP",        entries: 1420,  updated: t - 5400, fetched_at: t - 5400, ok: true, used: S.threats,       kind: "threat" },
      { id: "et_compromised",name: "Emerging Threats",     entries: 2810,  updated: t - 5400, fetched_at: t - 5400, ok: true, used: S.threats,       kind: "threat" },
      { id: "smart_tv_tel",  name: "Smart TV Telemetry",   entries: 4120,  updated: t - 3600, fetched_at: t - 3600, ok: true, used: S.telemetry_all, kind: "telemetry" },
      { id: "iot_tel",       name: "IoT & Camera Phone-Home", entries: 6840, updated: t - 3600, fetched_at: t - 3600, ok: true, used: S.telemetry_all, kind: "telemetry" }
    ];
    const l2 = [
      { id: "lldp", name: "LLDP", desc: "Link Layer Discovery Protocol", packets: 14, bytes: 1820, last: t - 45,  blocked: S.l2_block.includes("lldp"), devices: [{ label: "Synology NAS", packets: 14, bytes: 1820, last: t - 45 }] },
      { id: "cdp",  name: "CDP",  desc: "Cisco Discovery Protocol",      packets: 0,  bytes: 0,    last: 0,       blocked: S.l2_block.includes("cdp"),  devices: [] },
      { id: "stp",  name: "STP",  desc: "Spanning Tree BPDUs",           packets: 42, bytes: 2520, last: t - 12,  blocked: S.l2_block.includes("stp"),  devices: [{ label: "Core Switch", packets: 42, bytes: 2520, last: t - 12 }] },
      { id: "wol",  name: "WoL",  desc: "Wake-on-LAN magic packets",     packets: 2,  bytes: 204,  last: t - 920, blocked: S.l2_block.includes("wol"),  devices: [{ label: "Tony's Workstation", packets: 2, bytes: 204, last: t - 920 }] }
    ];
    const white = S.white.map((e) => ({ entry: e, addresses: 2, site: true, shared_with: [], overridden_by: [] }));
    const black = S.black.map((e) => ({ entry: e, addresses: 4, site: true, shared_with: [], overridden_by: [] }));
    return {
      status: buildStatus(),
      mode: S.fw_mode,
      threats: S.threats,
      telemetry_all: S.telemetry_all,
      telemetry_hosts: 12480,
      strict_ports: 12,
      preset_chip: S.preset,
      block_ipv6: S.block_ipv6,
      block_vpn: S.block_vpn,
      block_dot: S.block_dot,
      white_expiry: S.white_expiry,
      dns_proxy: S.dns_proxy,
      sticky_identity: S.sticky_identity,
      deep_detect: S.deep_detect,
      detection: { enabled: S.deep_detect, ok: true, signatures: 1420, inspected: 98420 + S.simTick * 42 },
      peer_filter: S.peer_filter,
      peer_filter_available: false,
      l2,
      l2_block: S.l2_block,
      preset: S.preset,
      preset_chip: { id: S.preset, name: (presets.find((p) => p.id === S.preset) || presets[1]).name, custom: false },
      presets,
      doh_warning: S.threats || S.block_dot,
      rdp_external: false,
      rdp_lan_blocked: true,
      gateway_wan_ports: S.router_on ? [{ proto: "udp", port: 51820, what: "WireGuard VPN", link: "/router/forwards" }] : [],
      white,
      black,
      countries: S.countries,
      all_countries: ALL_COUNTRIES,
      new_devices: S.new_devices,
      feeds,
      telemetry_hosts: 10960,
      geo: { on: true, loaded: true, ready: true, month: "2026-12", size_note: "about 30 MB", error: "", updated: t - 86400, count: Object.keys(ALL_COUNTRIES).length, ip_ranges: 412800 },
      summary: buildSummary(),
      geo_job: null,
      placement: S.placement,
      admin_from: S.admin_from,
      ssh_from: S.ssh_from,
      rules: withRules ? [
        "table inet foilgateway {",
        "  chain forward {",
        "    type filter hook forward priority 0; policy accept;",
        "    ct state established,related accept",
        "    ip daddr @threats drop comment \"Threat feeds\"",
        "    ip daddr @telemetry drop comment \"Smart TV & IoT telemetry\"",
        "    ip saddr 192.168.20.61 oifname \"eth0\" drop comment \"Front Porch Camera LAN-only\"",
        "  }",
        "}"
      ].join("\n") : ""
    };
  }

  function buildTroubleshoot(mac, outcome) {
    const devList = S.devices.map(formatDevice);
    const chosen = mac ? (devList.find((d) => d.mac === mac) || devList[4]) : devList[4];
    const groups = [];
    if (chosen.mac === "64:16:66:c1:88:3f") {
      groups.push({
        reason: "telemetry",
        label: "Telemetry blocklist",
        count: 412,
        entries: [
          { remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443, count: 318, last: now() - 12, audit: false, info: { desc: "Samsung Automatic Content Recognition (viewing habits)" } },
          { remote: "osb-kr.samsungqbe.com", proto: "tcp", port: 443, count: 94, last: now() - 68, audit: true, info: { desc: "Samsung Smart Hub ad telemetry" } }
        ]
      });
    } else if (chosen.mac === "ec:71:db:04:7a:51") {
      groups.push({
        reason: "lan_only",
        label: "Local-Only device policy",
        count: 289,
        entries: [
          { remote: "47.88.59.142", proto: "tcp", port: 443, count: 214, last: now() - 35, audit: false, info: { desc: "Camera cloud relay in Shenzhen (blocked while LAN access stays open)" } },
          { remote: "p2p-cn.reolink.com", proto: "udp", port: 9999, count: 75, last: now() - 90, audit: false, info: { desc: "P2P cloud heartbeat" } }
        ]
      });
    } else {
      groups.push({
        reason: "dns",
        label: "DNS ad & tracker filter",
        count: chosen.telemetry_blocked_count || 9,
        entries: [
          { remote: "doubleclick.net", proto: "tcp", port: 443, count: Math.max(3, Math.floor((chosen.telemetry_blocked_count || 9) / 2)), last: now() - 45, audit: false, info: { desc: "Ad network tracker blocked by OISD Big" } },
          { remote: "metrics.icloud.com", proto: "tcp", port: 443, count: 4, last: now() - 190, audit: false, info: { desc: "Analytics endpoint blocked by HaGeZi Multi Pro" } }
        ]
      });
    }
    return {
      status: buildStatus(),
      devices: devList,
      device: chosen,
      outcome: outcome || "blocked",
      groups,
      alerts: S.alerts.filter((a) => !a.handled && a.device === chosen.mac),
      culprit: groups[0] ? { what: groups[0].entries[0].remote + " tcp/443", count: groups[0].entries[0].count, reason: groups[0].reason } : null,
      names_seen: true
    };
  }

  function buildRouter() {
    const t = now();
    return {
      status: buildStatus(),
      enabled: S.router_on,
      wan: {
        state: "up",
        port: "eth0",
        mode: "dhcp",
        ip: "98.142.64.21",
        cidr: "98.142.64.21/24",
        gateway: "98.142.64.1",
        dns: ["1.1.1.1", "9.9.9.9"],
        up_secs: 86400 * 14 + (t - START_TS),
        speed: "1000Mb/s",
        ipv6: false
      },
      lan: {
        port: "eth1",
        ip: "192.168.10.1",
        cidr: "192.168.10.1/24",
        dhcp_on: true,
        range_start: "192.168.10.50",
        range_end: "192.168.10.220"
      },
      leases: { used: S.devices.length, total: 170 },
      conns: 148 + (S.simTick % 24),
      rate: { down_bps: S.wan_down_bps, up_bps: S.wan_up_bps },
      sqm: { enabled: true, tier: "cake", down_mbps: 900, up_mbps: 400 },
      ports: [
        { name: "eth0", role: "wan", link: true,  speed: "1000Mb/s", speed_mbps: 1000, rx_bps: S.wan_down_bps, tx_bps: S.wan_up_bps },
        { name: "eth1", role: "lan", link: true,  speed: "1000Mb/s", speed_mbps: 1000, rx_bps: S.wan_up_bps,   tx_bps: S.wan_down_bps },
        { name: "eth2", role: "unused", link: false, speed: "—", speed_mbps: 0, rx_bps: 0, tx_bps: 0 }
      ],
      multiwan: { enabled: false, active: "wan1", mode: "failover", wans: [{ id: "wan1", port: "eth0", state: "up", ip: "98.142.64.21", latency_ms: 8 }] }
    };
  }

  function buildSettings() {
    return {
      status: buildStatus(),
      version: DEMO_VERSION,
      placement: S.placement,
      timezone: S.timezone,
      timezones: TIMEZONES,
      hour12: true,
      date_fmt: "ymd",
      theme: S.theme,
      layout: S.layout,
      admin_from: S.admin_from,
      ssh_from: S.ssh_from,
      admin_port: 8443,
      wan: "eth0",
      lan: ["eth1"],
      wan2: "",
      safety: true,
      safety_hosts: ["192.168.10.10"],
      bridge_ips: ["192.168.10.1"],
      address: { mode: "dhcp", ip: "192.168.10.1", mask: "255.255.255.0", gateway: "192.168.10.1", dns: "1.1.1.1, 9.9.9.9" },
      ip_mode: "dhcp",
      ip: "192.168.10.1",
      mask: "255.255.255.0",
      gateway: "192.168.10.1",
      dns: "1.1.1.1, 9.9.9.9",
      speed: { down_mbps: 940, up_mbps: 420 },
      log_days: 30,
      log_count: 14820,
      log_oldest: now() - 86400 * 14,
      release: { current: DEMO_VERSION, previous: "3.0.0" },
      modules: {
        router: { on: S.router_on, available: true, state: S.router_on ? "running" : "off" },
        dns:    { on: S.dns_on,    available: true, state: S.dns_on ? "running" : "off" }
      },
      geo: { on: true, loaded: true, ready: true, phase: 3, month: "2026-12", size_note: "about 30 MB", error: "", count: Object.keys(ALL_COUNTRIES).length },
      ports: [
        { name: "eth0", role: "wan", mac: "e4:5f:01:10:00:01", link: true,  speed: "1000Mb/s", speed_mbps: 1000, ips: [S.router_on ? "98.142.64.21/24" : "192.168.10.1/24"], here: false, default_route: true },
        { name: "eth1", role: "lan", mac: "e4:5f:01:10:00:02", link: true,  speed: "1000Mb/s", speed_mbps: 1000, ips: ["192.168.10.1/24"], here: true, default_route: false },
        { name: "eth2", role: "unused", mac: "e4:5f:01:10:00:03", link: false, speed: "—", speed_mbps: 0, ips: [], here: false, default_route: false }
      ],
      cfg: {
        placement: S.placement,
        admin_from_wan: S.admin_from === "both",
        ssh_wan: S.ssh_from === "both",
        timezone: S.timezone,
        rollback_secs: 60
      }
    };
  }

  function buildUsers() {
    const t = now();
    return {
      status: buildStatus(),
      me: S.user,
      users: [
        { name: "tony", role: "admin", web: true, api: true, has_key: true, key_hint: "fgk_9a2c…e81f", key_used: t - 320, key_from: "192.168.10.10", perms: API_PERMS.map((p) => p.id) },
        { name: "ha-monitor", role: "viewer", web: false, api: true, has_key: true, key_hint: "fgk_41b0…c309", key_used: t - 45, key_from: "192.168.10.25", perms: ["status", "devices", "alerts"] }
      ],
      sessions: [
        { id: "sess-demo-1", user: "tony", ip: "192.168.10.10", started: START_TS, current: true },
        { id: "sess-demo-2", user: "tony", ip: "192.168.10.14", started: t - 7200, current: false }
      ],
      perms: API_PERMS
    };
  }

  function buildCerts() {
    return {
      status: buildStatus(),
      ca_installed: true,
      ca_thumbprint: "9F:3A:81:C4:22:7B:E0:19:4D:82:11:0A:55:F2:C8:3E:71:99:4B:D0",
      ca: {
        subject: "CN=FoilGateway Local Root CA",
        issuer: "CN=FoilGateway Local Root CA",
        valid_from: "2026-01-01",
        valid_to: "2036-01-01",
        sha256: "9F:3A:81:C4:22:7B:E0:19:4D:82:11:0A:55:F2:C8:3E:71:99:4B:D0"
      },
      server: {
        subject: "CN=foil.home.lan",
        sans: ["foil.home.lan", "192.168.10.1", "localhost"],
        valid_from: "2026-11-01",
        valid_to: "2027-11-01",
        sha256: "4B:12:9C:AA:08:3F:D1:77:2E:64:10:88:3A:E5:0C:91:22:7F:1A:44"
      },
      notice: false
    };
  }

  // ---------- Mock Router ----------
  async function handleApi(method, urlStr, bodyText) {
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
      return { status: 200, json: { ok: true, note: "Password updated (in-browser demo)." } };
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
    if ((path === "/api/setup" && method === "POST") || path === "/api/setup/apply") {
      S._wizard.step = "Apply";
      S._wizard.applied = { left: 180 };
      S._configured = true;
      return { status: 200, json: { ok: true, secs: 180 } };
    }
    if (path === "/api/confirm" || path === "/api/setup/confirm") {
      S._configured = true;
      S._wizard.applied = null;
      return { status: 200, json: { ok: true, kept: true, here: "eth1", kept_setup_addr: false, port: S._wizard.admin_port || 8443, ip_mode: "fixed" } };
    }
    if (path === "/api/setup/admin" && method === "POST") {
      S._wizard.admin = true;
      S._wizard.user = (body.user || "tony").trim() || "tony";
      S.user = S._wizard.user;
      return { status: 200, json: Object.assign({ ok: true }, S._wizard) };
    }
    if (path === "/api/setup/confirm" && method === "POST") {
      Object.assign(S._wizard, body);
      S._wizard.ip_mode = body.ip_mode || "fixed";
      return { status: 200, json: Object.assign({ ok: true }, S._wizard) };
    }
    if (path === "/api/setup" && method === "POST") {
      Object.assign(S._wizard, body);
      S.placement = S._wizard.placement || "router_switch";
      S.router_on = S.placement === "internet_switch" || S.placement === "router_wifi";
      S.dns_on = true;
      S.setupMode = false;
      S.setupDone = true;
      S.loggedIn = true;
      return { status: 200, json: { ok: true, placement: S.placement, ip: "192.168.10.1", done: true } };
    }
    if (path === "/api/setup/done" && method === "POST") {
      S.setupMode = false;
      S.setupDone = true;
      S.loggedIn = true;
      return { status: 200, json: { ok: true } };
    }

    // ---- Status & Dashboard ----
    if (path === "/api/status") {
      return { status: 200, json: buildStatus() };
    }
    if (path === "/api/dashboard") {
      const blocked = qs.get("blocked") === "1" || qs.get("map") === "blocked";
      const { list, map } = buildConns(null);
      return {
        status: 200,
        json: {
          status: buildStatus(),
          online: S.devices.filter((d) => now() - d.last_seen < 120).length,
          device_count: S.devices.length,
          conns: list,
          countries_now: map.countries,
          map: blocked ? buildBlockedMap() : map,
          home: { lat: 47.61, lon: -122.33, city: "Seattle, US" },
          alerts: S.alerts.filter((a) => !a.handled),
          summary: buildSummary(),
          geo: { on: true, loaded: true, ready: true, month: "2026-12", size_note: "about 30 MB", error: "", updated: now() - 86400, count: Object.keys(ALL_COUNTRIES).length },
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
      return {
        status: 200,
        json: {
          ok: true,
          healed: false,
          message: "All 5 checks passed — nothing needed repair.",
          actions: ["Verified nftables rule table", "Confirmed eth0/eth1 carrier up", "Confirmed DNS resolver responding (11 ms)"],
          health: buildHealthReport()
        }
      };
    }

    // ---- Alerts ----
    if (path === "/api/alert" && method === "POST") {
      const id = Number(body.id);
      const a = S.alerts.find((x) => x.id === id);
      if (a) a.handled = true;
      return { status: 200, json: { ok: true, id } };
    }
    if (path === "/api/alerts/clear" && method === "POST") {
      const ids = Array.isArray(body.ids) ? body.ids.map(Number) : null;
      S.alerts.forEach((a) => { if (!ids || ids.includes(a.id)) a.handled = true; });
      return { status: 200, json: { ok: true } };
    }

    // ---- Devices & Device Detail ----
    if (path === "/api/devices") {
      const q = (qs.get("q") || "").toLowerCase();
      const filter = qs.get("filter") || "";
      const sort = qs.get("sort") || "name";
      const mac = qs.get("mac") || "";
      let rows = S.devices.map(formatDevice);
      if (q) rows = rows.filter((d) => (d.label + " " + d.ip + " " + d.vendor + " " + d.mac).toLowerCase().includes(q));
      if (filter === "online") rows = rows.filter((d) => d.online);
      else if (filter === "new") rows = rows.filter((d) => d.new);
      else if (filter === "blocked") rows = rows.filter((d) => d.policy === "block" || d.policy === "lan");
      else if (filter === "trusted") rows = rows.filter((d) => d.policy === "trusted");
      if (sort === "traffic") rows.sort((a, b) => (b.up + b.down) - (a.up + a.down));
      else if (sort === "seen") rows.sort((a, b) => b.last_seen - a.last_seen);
      else if (sort === "ip") rows.sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
      else rows.sort((a, b) => a.label.localeCompare(b.label));

      let detail = null;
      if (mac) {
        const picked = S.devices.find((d) => d.mac === mac);
        if (picked) {
          const fd = formatDevice(picked);
          fd.router = {
            vlan: picked.vlan || 1,
            vlan_name: (S.vlans.find((v) => v.tag === (picked.vlan || 1)) || S.vlans[0]).name,
            lease_expires: now() + 43200,
            static_ip: picked.policy === "trusted",
            qos_priority: picked.policy === "trusted" ? "high" : "normal"
          };
          fd.dns_lists = S.dnsLists.map((l) => ({ id: l.id, name: l.name, on: l.enabled }));
          const c = buildConns(picked.ip).list;
          const blockedRows = S.logRows.filter((r) => r.kind === "block" && r.device === picked.mac);
          detail = {
            profiles: [
              { id: "trusted", name: "Trusted",    desc: "Full access, high QoS priority",        ports: ["TCP 443", "TCP 22"], discovery: [],       risky: [] },
              { id: "normal",  name: "Normal",     desc: "Standard threat & telemetry filtering", ports: ["TCP 443", "UDP 443"], discovery: ["mDNS"], risky: [] },
              { id: "lan",     name: "Local Only", desc: "Can talk to LAN devices; no Internet",  ports: ["TCP 554"],            discovery: [],       risky: [] },
              { id: "block",   name: "Blocked",    desc: "All traffic stopped",                   ports: [],                     discovery: [],       risky: [] }
            ],
            device: fd,
            conns: c,
            blocked: blockedRows,
            culprit: fd.auditing ? { what: "acr.samsungcloudsolution.com tcp/443", count: 48, remote: "acr.samsungcloudsolution.com", proto: "tcp", port: 443, reason: "telemetry", dir: "out" } : null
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
      const dev = S.devices.find((d) => d.mac === body.mac);
      if (!dev) return { status: 400, json: { error: "Unknown device." } };
      if (body.name !== undefined) dev.name = String(body.name);
      if (body.policy) dev.policy = body.policy;
      if (body.seen) dev.new = false;
      if (body.telemetry !== undefined) {
        dev.telemetry = !!body.telemetry;
        dev.telemetry_off = !dev.telemetry;
        dev.telemetry_mode = dev.telemetry ? "on" : "off";
      }
      if (body.audit_secs) {
        dev.audit_until = now() + Number(body.audit_secs);
        dev.auditing = true;
      }
      if (body.audit_stop) {
        dev.audit_until = 0;
        dev.auditing = false;
      }
      return { status: 200, json: { ok: true, device: formatDevice(dev) } };
    }

    // ---- Troubleshooter & Allow ----
    if (path === "/api/troubleshoot") {
      return { status: 200, json: buildTroubleshoot(qs.get("mac") || "", qs.get("outcome") || "blocked") };
    }
    if (path === "/api/allow" && method === "POST") {
      const target = body.remote || body.entry || "destination";
      if (target && !S.white.includes(target)) S.white.push(target);
      return { status: 200, json: { ok: true, allowed: target } };
    }

    // ---- Firewall, Audit, Coach, Lists ----
    if (path === "/api/firewall") {
      if (method === "POST") {
        if (body.mode) S.fw_mode = body.mode;
        if (body.preset) S.preset = body.preset;
        if (body.threats !== undefined) S.threats = !!body.threats;
        if (body.telemetry_all !== undefined) S.telemetry_all = !!body.telemetry_all;
        if (body.block_ipv6 !== undefined) S.block_ipv6 = !!body.block_ipv6;
        if (body.block_vpn !== undefined) S.block_vpn = !!body.block_vpn;
        if (body.block_dot !== undefined) S.block_dot = !!body.block_dot;
        if (body.dns_proxy !== undefined) S.dns_proxy = !!body.dns_proxy;
        if (body.sticky_identity !== undefined) S.sticky_identity = !!body.sticky_identity;
        if (body.deep_detect !== undefined) S.deep_detect = !!body.deep_detect;
        if (body.new_devices) S.new_devices = body.new_devices;
        if (Array.isArray(body.countries)) S.countries = body.countries;
        if (Array.isArray(body.l2_block)) S.l2_block = body.l2_block;
        return { status: 200, json: Object.assign({ ok: true }, buildFirewall(false)) };
      }
      return { status: 200, json: buildFirewall(qs.get("rules") === "1") };
    }
    if (path === "/api/firewall/telemetry") {
      const rows = FLOW_POOL_BLOCKED.filter((f) => f.reason === "telemetry").map((f, i) => {
        const d = S.devices[f.devIdx] || S.devices[0];
        return { ts: now() - (i + 1) * 45, last: now() - (i + 1) * 45, device: d.name, mac: d.mac, label: d.name, ip: d.ip, remote: f.host, host: f.host, addr: f.remote, ports: f.proto + " " + f.port, list: f.list, service: f.list, count: 14 + i * 19, attempts: 14 + i * 19, why: "Telemetry list" };
      });
      return { status: 200, json: { status: buildStatus(), range: qs.get("range") || "24h", rows, total: rows.length, attempts: S.telemetry_today, devices: new Set(rows.map((r) => r.mac)).size, names: rows.length, shared_blocked: 3, exceptions: [], categories: [], by_service: [], by_device: [] } };
    }
    if (path === "/api/list" && method === "POST") {
      const arr = body.list === "white" ? S.white : S.black;
      if (body.add && !arr.includes(body.add)) arr.push(body.add);
      if (body.remove) {
        const idx = arr.indexOf(body.remove);
        if (idx >= 0) arr.splice(idx, 1);
      }
      return { status: 200, json: { ok: true, white: S.white, black: S.black } };
    }
    if (path === "/api/audit") {
      if (method === "POST") {
        S.auditRows.forEach((r) => {
          if (r.device === body.mac && (!body.remote || r.remote === body.remote)) r.handled = true;
        });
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
      return {
        status: 200,
        json: {
          status: buildStatus(),
          score: 92,
          items: [
            { id: "c1", ok: true,  title: "Threat & telemetry feeds active", detail: "Blocking known malware C2 hosts and Smart TV/IoT phone-home." },
            { id: "c2", ok: true,  title: "RDP (TCP 3389) blocked everywhere", detail: "Stops ransomware lateral movement and WAN scans." },
            { id: "c3", ok: false, title: "Review 1 new device (Guest Tablet)", detail: "Confirm Guest Tablet belongs on your network or move it to Local-Only.", link: "/devices" }
          ]
        }
      };
    }
    if (path === "/api/profile" && method === "POST") {
      if (body.preset) S.preset = body.preset;
      return { status: 200, json: { ok: true, preset: S.preset } };
    }

    // ---- Ports (Global + Per-Device) ----
    if (path === "/api/ports") {
      if (method === "POST") {
        const p = S.ports.find((x) => x.proto === body.proto && Number(x.port) === Number(body.port));
        if (p) {
          if (body.choice) { p.choice = body.choice; p.set = body.choice !== "default"; }
          if (body.action === "seen") p.new = false;
        }
        return { status: 200, json: { ok: true } };
      }
      const tab = qs.get("tab") || "global";
      const known = S.ports.map((p) => ({ proto: p.proto, port: p.port, label: p.label, name: p.name }));
      if (tab === "devices") {
        const openMac = qs.get("open") || "";
        const q = (qs.get("q") || "").toLowerCase();
        const show = qs.get("show") || "";
        let devs = S.devices.map((d) => {
          const ownCount = S.ports.filter((p) => p.own_devices.some((o) => o.mac === d.mac)).length;
          const item = {
            mac: d.mac,
            label: d.name || d.hostname || d.mac,
            ip: d.ip,
            shut: (d.policy === "block" || d.policy === "lan_only") ? d.policy : null,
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
            status: buildStatus(),
            tab: "devices",
            total: devs.length,
            offset: 0,
            devices: devs,
            known,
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
      showDemoNotice(
        "Capture Log Export (Demo Mode)",
        "Browser sandboxes don't write real gateway log archives to disk.",
        "Clicking Download exports your filtered Capture Log as a plain-text timestamped .txt file straight from the box's SQLite log."
      );
      return { status: 200, text: S.logRows.map((r) => new Date(r.ts * 1000).toISOString() + " [" + r.kind + "] " + r.text).join("\n") };
    }

    // ---- Router Module ----
    if (path === "/api/router") {
      if (method === "POST") {
        if (body.enabled !== undefined) S.router_on = !!body.enabled;
        return { status: 200, json: Object.assign({ ok: true }, buildRouter()) };
      }
      return { status: 200, json: buildRouter() };
    }
    if (path === "/api/router/check") {
      return { status: 200, json: { ok: true, wan_up: true, latency_ms: 8, ip: "98.142.64.21", message: "Internet reachable (8 ms to 1.1.1.1)." } };
    }
    if (path === "/api/router/vlans") {
      if (method === "POST" && body.name) {
        const tag = Number(body.tag || body.id || 40);
        S.vlans.push({ id: tag, tag, name: body.name, untagged: false, cidr: body.cidr || ("192.168." + tag + ".0/24"), gateway: "192.168." + tag + ".1", dhcp: true, isolate: !!body.isolate, internet: true, devices: 0 });
      }
      return { status: 200, json: { status: buildStatus(), enabled: S.router_on, vlans: S.vlans } };
    }
    if (path === "/api/router/forwards") {
      if (method === "POST") {
        if (body.action === "delete") S.forwards = S.forwards.filter((f) => f.id !== body.id);
        else if (body.name) {
          S.forwards.push({
            id: "fwd-" + (S.forwards.length + 1),
            name: body.name, proto: body.proto || "tcp",
            ext_from: Number(body.ext_from || 8080), ext_to: Number(body.ext_to || body.ext_from || 8080),
            int_ip: body.int_ip || "192.168.10.20", int_port: Number(body.int_port || 8080),
            device_id: "00:11:32:9e:44:7c", device_name: "Synology NAS", enabled: true, state: "working"
          });
        }
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.router_on,
          upnp: false,
          loopback: true,
          forwards: S.forwards,
          devices: S.devices.map(formatDevice)
        }
      };
    }
    if (path === "/api/router/dhcp" || path === "/api/router/lan") {
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.router_on,
          cidr: "192.168.10.1/24",
          range_start: "192.168.10.50",
          range_end: "192.168.10.220",
          lease_secs: 86400,
          leases: S.devices.map((d) => ({ mac: d.mac, ip: d.ip, hostname: d.hostname, label: d.name, expires: now() + 43200, static: d.policy === "trusted" }))
        }
      };
    }
    if (path === "/api/router/vpn") {
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: true,
          listen_port: 51820,
          public_key: "fG7kM9x2L4pQ8vR1nT5wY0zC3bN6jH8sD2aE4uI7mK0=",
          endpoint: "98.142.64.21:51820",
          subnet: "10.66.0.1/24",
          peers: [
            { id: "p1", name: "Tony's iPhone (Road Warrior)", ip: "10.66.0.2", last_handshake: now() - 42, rx_bytes: 18400000, tx_bytes: 6200000, active: true },
            { id: "p2", name: "Travel Laptop", ip: "10.66.0.3", last_handshake: now() - 86400 * 2, rx_bytes: 94000000, tx_bytes: 21000000, active: false }
          ]
        }
      };
    }
    if (path === "/api/router/qos") {
      return { status: 200, json: { status: buildStatus(), enabled: true, tier: "cake", down_mbps: 900, up_mbps: 400, grade: "A+" } };
    }
    if (path === "/api/router/multiwan" || path === "/api/router/dualwan") {
      return { status: 200, json: Object.assign({ status: buildStatus() }, buildHealthReport().multiwan) };
    }
    if (path === "/api/router/multiwan/switch" && method === "POST") {
      return { status: 200, json: { ok: true, active: body.wan || "wan1" } };
    }

    // ---- DNS Module ----
    if (path === "/api/dns" || path === "/api/dns/") {
      const range = qs.get("range") || "24h";
      const mult = range === "1h" ? 0.08 : range === "7d" ? 6.4 : range === "30d" ? 26.5 : 1;
      const qTotal = Math.max(120, Math.round(S.dns_queries_today * mult));
      const bTotal = Math.max(24, Math.round(S.dns_blocked_today * mult));
      const cPct = Math.round((S.dns_cached_today / Math.max(1, S.dns_queries_today)) * 100);
      const chart = Array.from({ length: 24 }, (_, idx) => {
        const w = 0.65 + 0.45 * Math.sin((idx + S.simTick) * 0.45);
        return {
          allowed: Math.round((qTotal - bTotal) / 24 * w),
          blocked: Math.round(bTotal / 24 * (0.7 + 0.4 * Math.cos(idx * 0.6)))
        };
      });
      const onLists = S.dnsLists.filter((l) => l.enabled).length;
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.dns_on,
          cache_on: true,
          service: { state: S.dns_on ? "running" : "off", via: "dot" },
          totals: { queries: qTotal, blocked: bTotal, cached_pct: cPct, avg_ms: 9 },
          lists: { fetched: true, domains: 184920, on: onLists },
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
          cache_pct: Math.round((S.dns_cached_today / Math.max(1, S.dns_queries_today)) * 1000) / 10,
          upstreams: [
            { name: "Cloudflare DoT", addr: "1.1.1.1:853", proto: "dot", ok: true, ms: 9 },
            { name: "Quad9 DoT",      addr: "9.9.9.9:853", proto: "dot", ok: true, ms: 14 }
          ],
          local_domain: "home.lan",
          rebind_protect: true,
          dnssec: true,
          queries: S.dnsQueries.slice(0, 40)
        }
      };
    }
    if (path === "/api/dns/lists") {
      if (method === "POST" && body.id) {
        const l = S.dnsLists.find((x) => x.id === body.id);
        if (l && body.enabled !== undefined) l.enabled = !!body.enabled;
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          enabled: S.dns_on,
          update_time: "03:30",
          unique_domains: 184920,
          lists: S.dnsLists
        }
      };
    }
    if (path === "/api/dns/queries" || path === "/api/dns/log") {
      const qf = (qs.get("q") || "").toLowerCase();
      const df = qs.get("device") || "";
      const rf = qs.get("result") || "";
      let rows = S.dnsQueries.map((r) => ({
        t: r.t || r.ts || now(),
        device: r.device || r.client || "Unknown",
        ip: r.ip || "",
        domain: r.domain || "",
        type: r.type || r.qtype || "A",
        result: r.result || r.action || "allowed",
        why: r.why || r.reason || (r.result === "blocked" ? "blocklist" : "upstream"),
        ms: r.ms != null ? r.ms : 8
      }));
      if (qf) rows = rows.filter((r) => r.domain.toLowerCase().includes(qf) || r.device.toLowerCase().includes(qf));
      if (df) rows = rows.filter((r) => r.device === df || r.ip === df);
      if (rf) rows = rows.filter((r) => r.result === rf);
      return {
        status: 200,
        json: {
          status: buildStatus(),
          rows,
          queries: rows,
          total: rows.length,
          total_today: S.dns_queries_today,
          keep_days: 7,
          devices: S.devices.map((d) => ({ id: d.name, label: d.name }))
        }
      };
    }
    if (path === "/api/dns/records" || path === "/api/dns/local") {
      return {
        status: 200,
        json: {
          status: buildStatus(),
          domain: "home.lan",
          records: [
            { name: "foil.home.lan", type: "A", value: "192.168.10.1" },
            { name: "nas.home.lan",  type: "A", value: "192.168.10.20" },
            { name: "ha.home.lan",   type: "A", value: "192.168.10.25" }
          ]
        }
      };
    }

    // ---- Settings, Users, Certs, Notify, Reference, Storage, Updates, Speed Test ----
    if (path === "/api/settings") {
      if (method === "POST") {
        if (body.theme) S.theme = body.theme;
        if (body.layout) S.layout = body.layout;
        if (body.timezone) S.timezone = body.timezone;
        if (body.admin_from) S.admin_from = body.admin_from;
        if (body.ssh_from) S.ssh_from = body.ssh_from;
        if (body.router_on !== undefined) S.router_on = !!body.router_on;
        if (body.dns_on !== undefined) S.dns_on = !!body.dns_on;
        return { status: 200, json: Object.assign({ ok: true }, buildSettings()) };
      }
      return { status: 200, json: buildSettings() };
    }
    if (path === "/api/users") {
      return { status: 200, json: buildUsers() };
    }
    if (path === "/api/certs") {
      return { status: 200, json: buildCerts() };
    }
    if (path === "/api/certs/foilgateway-ca.crt" || path === "/api/certs/foilgateway-ca.cer") {
      showDemoNotice(
        "Local CA Certificate Download (Demo Mode)",
        "This browser demo does not generate a private root key for your LAN.",
        "On your real FoilGateway box, this downloads your unique local Root CA certificate so browsers trust https://foil.home.lan with zero warnings."
      );
      return { status: 200, text: "-----BEGIN CERTIFICATE-----\nDEMO-ONLY-PLACEHOLDER\n-----END CERTIFICATE-----\n" };
    }
    if (path === "/api/notify") {
      if (method === "POST" && body.action === "save" && body.name) {
        S.notifyDests.push({ id: "n" + (S.notifyDests.length + 1), name: body.name, url: body.url || "https://ntfy.sh/demo", events: body.events || ["alert"], secret_made: true, last_sent: now(), last_result: "200 OK (demo)" });
      }
      if (method === "POST" && body.action === "delete") {
        S.notifyDests = S.notifyDests.filter((d) => d.id !== body.id);
      }
      return {
        status: 200,
        json: {
          status: buildStatus(),
          dests: S.notifyDests,
          recent: [{ ts: now() - 580, dest: "Home Pushover / ntfy", event: "new_device", ok: true, result: "200 OK" }],
          events: NOTIFY_EVENTS
        }
      };
    }
    if (path === "/api/reference") {
      return {
        status: 200,
        json: {
          auth: "Send the key in the Authorization header: Bearer fgk_...",
          perms: API_PERMS,
          routes: API_ROUTES
        }
      };
    }
    if (path === "/api/storage") {
      return {
        status: 200,
        json: {
          status: buildStatus(),
          used_mb: 2104, total_mb: 16384, free_mb: 14280,
          log_mb: 48, db_mb: 18,
          snapshots: [
            { id: "snap-1", ts: now() - 86400, label: "Before v3.0.1 upgrade", size_kb: 312 },
            { id: "snap-2", ts: now() - 86400 * 7, label: "Weekly auto-snapshot", size_kb: 298 }
          ]
        }
      };
    }
    if (path === "/api/updates" || path === "/api/updates/check") {
      return {
        status: 200,
        json: {
          status: buildStatus(),
          installed: DEMO_VERSION,
          current: DEMO_VERSION,
          latest: DEMO_VERSION,
          available: false,
          checked_at: now(),
          notes: "You are running the latest FoilGateway v3.0.1 release."
        }
      };
    }
    if (path === "/api/updates/progress") {
      return { status: 200, json: { running: false, pct: 100, step: "Idle" } };
    }
    if (path === "/api/updates/ack" || path === "/api/update-pending" || path === "/api/confirm" || path === "/api/ping") {
      return { status: 200, json: { ok: true, pending: false, pong: true } };
    }
    if (path === "/api/speed-test") {
      if (method === "POST" && body.action === "run") {
        S.speedRunning = true;
        setTimeout(() => {
          S.speedRunning = false;
          S.speedHistory.unshift({
            ts: now(),
            down_mbps: Math.round((925 + Math.random() * 25) * 10) / 10,
            up_mbps: Math.round((398 + Math.random() * 22) * 10) / 10,
            ping_ms: Math.round((7.4 + Math.random() * 1.8) * 10) / 10,
            jitter_ms: Math.round((0.8 + Math.random() * 0.6) * 10) / 10,
            server: "Seattle, WA (Simulated)"
          });
        }, 1800);
        return { status: 200, json: { ok: true, running: true } };
      }
      return { status: 200, json: { status: buildStatus(), running: S.speedRunning, latest: S.speedHistory[0], history: S.speedHistory } };
    }

    // ---- Hardware-Only Actions (Clear Demo Explanation) ----
    if (path === "/api/restart") {
      showDemoNotice(
        "Gateway Restart (Demo Mode)",
        "This interactive demo runs inside your web browser rather than on a physical Linux box.",
        "Clicking Restart gracefully reloads FoilGateway services (or reboots the appliance) while keeping your firewall rules intact during boot."
      );
      return { status: 200, json: { ok: true, demo_notice: true } };
    }
    if (path === "/api/backup" || path === "/api/storage/backup") {
      showDemoNotice(
        "Encrypted Config Backup (Demo Mode)",
        "Browser demo state lives only in temporary memory and resets when you reload.",
        "On a real FoilGateway box, this downloads a single portable backup archive containing your devices, firewall policy, VLANs, DNS lists, and WireGuard keys."
      );
      return { status: 200, json: { ok: true, demo_notice: true } };
    }
    if (path === "/api/restore" || path === "/api/snapshots/restore") {
      showDemoNotice(
        "Restore Configuration (Demo Mode)",
        "No disk or hardware config is modified in the browser demo.",
        "On a real FoilGateway box, restoring a backup or snapshot validates the config, applies it with a 60-second safety rollback timer, and reverts automatically if you lose connection."
      );
      return { status: 200, json: { ok: true, demo_notice: true } };
    }
    if (path === "/api/updates/install" || path === "/api/rollback-version") {
      showDemoNotice(
        "Signed Firmware Update / Rollback (Demo Mode)",
        "The browser demo is pinned to the live v3.0.1 UI bundle.",
        "On a real FoilGateway box, updates verify the Ed25519 signature before swapping the binary and keep the previous version one click away for instant rollback."
      );
      return { status: 200, json: { ok: true, demo_notice: true } };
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

  // ---------- Live Traffic Simulator (runs every 2.5s) ----------
  setInterval(() => {
    S.simTick += 1;
    const t = now();
    // Vary live WAN throughput smoothly
    const wave = Math.sin(S.simTick * 0.65);
    S.wan_down_bps = Math.round(36000000 + wave * 18000000 + Math.random() * 9000000);
    S.wan_up_bps   = Math.round(8500000  + Math.cos(S.simTick * 0.5) * 4200000 + Math.random() * 2500000);

    // Vary active device rates & cumulative bytes; keep offline devices genuinely inactive
    S.devices.forEach((d, idx) => {
      if (!d.online) {
        d.down_rate = 0;
        d.up_rate = 0;
        return;
      }
      const f = 0.75 + 0.55 * Math.abs(Math.sin((S.simTick + idx * 2) * 0.5));
      d.down_rate = Math.max(12000, Math.round(d.down_rate * 0.65 + (d.down_rate * f) * 0.35));
      d.up_rate   = Math.max(6000,  Math.round(d.up_rate * 0.65 + (d.up_rate * f) * 0.35));
      d.down += Math.round(d.down_rate * 0.3);
      d.up   += Math.round(d.up_rate * 0.3);
      d.last_seen = t - (idx % 5);
    });

    // Append realistic DNS query
    const dq = DNS_SIM_POOL[S.simTick % DNS_SIM_POOL.length];
    const ddev = S.devices[dq.devIdx] || S.devices[0];
    S.dns_queries_today += 3;
    if (dq.action === "blocked") S.dns_blocked_today += 1;
    if (dq.action === "cached")  S.dns_cached_today  += 1;
    S.dnsQueries.unshift({
      ts: t, client: ddev.ip, device: ddev.name,
      q: dq.q, qtype: dq.qtype, action: dq.action,
      answer: dq.answer, ms: dq.ms, list: dq.list || ""
    });
    if (S.dnsQueries.length > 80) S.dnsQueries.length = 80;

    // Every other tick, append a realistic firewall/telemetry block event
    if (S.simTick % 2 === 0) {
      const bf = FLOW_POOL_BLOCKED[S.simTick % FLOW_POOL_BLOCKED.length];
      const bdev = S.devices[bf.devIdx] || S.devices[0];
      S.blocked_today += 1;
      if (bf.reason === "telemetry") {
        S.telemetry_today += 1;
        bdev.telemetry_blocked_count = (bdev.telemetry_blocked_count || 0) + 1;
      }
      S.nextLogId += 1;
      S.logRows.unshift({
        id: S.nextLogId, ts: t, kind: "block",
        device: bdev.mac, label: bdev.name,
        remote: bf.host, proto: bf.proto, port: bf.port,
        reason: bf.reason,
        text: "Blocked " + bf.list + " — " + bdev.name + " -> " + bf.host + ":" + bf.port
      });
      if (S.logRows.length > 100) S.logRows.length = 100;
    }

    emitSse("status", buildStatus());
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
