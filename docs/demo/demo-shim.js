(function () {
  "use strict";

  const NOW = () => Math.floor(Date.now() / 1000);
  const START_TS = NOW();

  // Virtual hash-based router so GitHub Pages /demo/ never 404s
  function parseVirtual(raw) {
    let s = raw || "";
    if (s.startsWith("#")) s = s.slice(1);
    if (!s.startsWith("/")) s = "/" + s;
    const qIdx = s.indexOf("?");
    const p = (qIdx >= 0 ? s.slice(0, qIdx) : s).replace(/\/+$/, "") || "/";
    const qs = qIdx >= 0 ? s.slice(qIdx) : "";
    return { path: p, search: qs, full: p + qs };
  }

  // Initial mode from URL query (?mode=setup|bridge|bridge-dns|router|allinone)
  const initQP = new URLSearchParams(location.search);
  const initMode = (initQP.get("mode") || "allinone").toLowerCase();

  let currentVirtual = parseVirtual(location.hash || (initMode === "setup" ? "#/setup" : "#/"));
  if (!location.hash) {
    history.replaceState(null, "", location.pathname + location.search + "#" + currentVirtual.full);
  }

  window.__demoPath = () => parseVirtual(location.hash || "#/").path;
  window.__demoFull = () => parseVirtual(location.hash || "#/").full;
  window.__demoPush = (url, push) => {
    const v = parseVirtual(url);
    currentVirtual = v;
    const target = location.pathname + location.search + "#" + v.full;
    if (push) history.pushState(null, "", target);
    else history.replaceState(null, "", target);
    updateDemoBar();
  };
  window.__demoReplace = (url) => {
    const v = parseVirtual(url);
    currentVirtual = v;
    history.replaceState(null, "", location.pathname + location.search + "#" + v.full);
    updateDemoBar();
  };

  function demoPageForPath(p) {
    if (p === "/" || p === "/health") return "dashboard";
    if (p === "/devices" || p === "/troubleshoot") return "devices";
    if (p === "/firewall" || p.startsWith("/firewall/")) return "firewall";
    if (p === "/router" || p.startsWith("/router/")) return "router";
    if (p === "/dns" || p.startsWith("/dns/")) return "dns";
    if (p === "/ports") return "ports";
    if (p === "/log") return "log";
    if (p === "/settings" || p.startsWith("/settings/") || p === "/updates") return "settings";
    if (p === "/login") return "login";
    if (p === "/setup") return "setup";
    return "dashboard";
  }
  if (document.body) document.body.dataset.page = demoPageForPath(window.__demoPath());


  // Seeded realistic FoilGateway v3.0.1 state
  function makeInitialState(modePreset) {
    const routerOn = modePreset === "router" || modePreset === "allinone";
    const dnsOn = modePreset === "bridge-dns" || modePreset === "allinone";
    const isSetup = modePreset === "setup";
    const t = NOW();

    return {
      modePreset: isSetup ? "allinone" : modePreset,
      configured: !isSetup,
      user: "tony",
      role: "admin",
      hostname: "foilgateway",
      admin_port: 8443,
      version: "3.0.1",
      uptime_base: 4 * 86400 + 11 * 3600 + 22 * 60,
      wan_iface: "eth0",
      lan_iface: "eth1",
      opt_iface: "eth2",
      blinking: null,
      fw_mode: "normal",
      preset: "normal",
      telemetry_all: true,
      threats: true,
      strict_outbound: false,
      block_ipv6: false,
      block_vpn: false,
      block_dot: true,
      white_expiry: 0,
      dns_proxy: dnsOn,
      sticky_identity: true,
      deep_detect: true,
      peer_filter: false,
      l2_block: [],
      new_devices: "normal",
      countries: ["RU", "KP", "IR"],
      white: ["github.com", "home-assistant.io"],
      black: ["doubleclick.net", "telemetry.smarttv.example"],
      alerts: [
        {
          id: "al-1",
          ts: t - 420,
          level: "warn",
          kind: "telemetry",
          title: "Smart TV tried calling home 48 times",
          detail: "Living Room LG OLED (44:1c:a8:11:20:04) hit blocked telemetry domains — blocked automatically.",
          mac: "44:1c:a8:11:20:04",
          link: "/devices",
        },
        {
          id: "al-2",
          ts: t - 1800,
          level: "info",
          kind: "new_device",
          title: "New device joined Guest Wi-Fi",
          detail: "Guest iPad (a2:4f:19:88:3c:10) assigned 192.168.30.14 on VLAN 30 (isolated from Main LAN).",
          mac: "a2:4f:19:88:3c:10",
          link: "/devices",
        },
      ],
      devices: [
        { mac: "d8:5e:d3:9a:11:01", ip: "192.168.10.10", name: "Work MacBook Pro", vendor: "Apple, Inc.", kind: "laptop", policy: "trusted", telemetry: false, online: true, last_seen: t - 4, rx_bps: 1420000, tx_bps: 310000, rx_bytes: 18420000000, tx_bytes: 4210000000, blocked: 2, allowed: 18420, vlan: 1, allow: [], deny: [], note: "Admin workstation" },
        { mac: "74:56:3c:42:08:99", ip: "192.168.10.15", name: "Gaming PC", vendor: "ASUS", kind: "desktop", policy: "normal", telemetry: true, online: true, last_seen: t - 2, rx_bps: 3840000, tx_bps: 640000, rx_bytes: 94100000000, tx_bytes: 9120000000, blocked: 19, allowed: 41200, vlan: 1, allow: ["steampowered.com"], deny: [], note: "" },
        { mac: "b8:27:eb:61:44:20", ip: "192.168.10.20", name: "Home Assistant", vendor: "Raspberry Pi", kind: "server", policy: "trusted", telemetry: false, online: true, last_seen: t - 1, rx_bps: 92000, tx_bps: 48000, rx_bytes: 3120000000, tx_bytes: 1420000000, blocked: 0, allowed: 9810, vlan: 1, allow: [], deny: [], note: "Local automation hub" },
        { mac: "00:11:32:aa:77:05", ip: "192.168.10.25", name: "Synology NAS", vendor: "Synology Inc.", kind: "nas", policy: "lan_only", telemetry: true, online: true, last_seen: t - 8, rx_bps: 610000, tx_bps: 1120000, rx_bytes: 42000000000, tx_bytes: 68000000000, blocked: 14, allowed: 220, vlan: 1, allow: [], deny: [], note: "LAN-only backups" },
        { mac: "44:1c:a8:11:20:04", ip: "192.168.20.11", name: "Living Room LG OLED", vendor: "LG Electronics", kind: "tv", policy: "normal", telemetry: true, online: true, last_seen: t - 3, rx_bps: 18500000, tx_bps: 120000, rx_bytes: 128000000000, tx_bytes: 820000000, blocked: 312, allowed: 8410, vlan: 20, allow: [], deny: ["lgad.cjpowercast.com"], note: "IoT VLAN" },
        { mac: "ec:71:db:05:91:c2", ip: "192.168.20.22", name: "Front Porch Camera", vendor: "Reolink", kind: "camera", policy: "lan_only", telemetry: true, online: true, last_seen: t - 1, rx_bps: 42000, tx_bps: 4100000, rx_bytes: 910000000, tx_bytes: 51000000000, blocked: 89, allowed: 0, vlan: 20, allow: [], deny: [], note: "No cloud access" },
        { mac: "f0:18:98:7c:33:b1", ip: "192.168.10.31", name: "Tony's iPhone", vendor: "Apple, Inc.", kind: "phone", policy: "trusted", telemetry: true, online: true, last_seen: t - 6, rx_bps: 420000, tx_bps: 88000, rx_bytes: 6400000000, tx_bytes: 1200000000, blocked: 41, allowed: 11200, vlan: 1, allow: [], deny: [], note: "" },
        { mac: "a2:4f:19:88:3c:10", ip: "192.168.30.14", name: "Guest iPad", vendor: "Apple, Inc.", kind: "tablet", policy: "normal", telemetry: true, online: true, last_seen: t - 15, rx_bps: 810000, tx_bps: 95000, rx_bytes: 1900000000, tx_bytes: 240000000, blocked: 27, allowed: 2340, vlan: 30, allow: [], deny: [], note: "Guest VLAN" },
      ],
      modules: {
        router: { on: routerOn, available: true, note: routerOn ? "Routing, NAT, DHCP, VLANs, WireGuard, SQM active" : "Transparent firewall bridge mode" },
        dns: { on: dnsOn, available: true, note: dnsOn ? (routerOn ? "Handed out by DHCP + port 53 catch" : "Catching LAN port 53 transparently") : "DNS passthrough" },
      },
      router: {
        on: routerOn,
        wan: {
          mode: "dhcp",
          iface: "eth0",
          ip: "98.142.64.21",
          mask: "255.255.252.0",
          gateway: "98.142.64.1",
          dns: ["9.9.9.9", "1.1.1.1"],
          link: "up",
          speed: "2500Mb/s",
          mtu: 1500,
          ipv6_mode: "dhcpv6-pd",
          ipv6_prefix: "2605:59c8:4120::/56",
          pppoe_user: "",
          static_ip: "",
          static_gw: "",
        },
        multiwan: {
          on: true,
          mode: "failover",
          primary: { iface: "eth0", label: "Starlink / Primary", state: "up", ip: "98.142.64.21", rtt_ms: 28, loss_pct: 0 },
          backup: { iface: "eth2", label: "LTE Backup", state: "standby", ip: "172.20.10.2", rtt_ms: 54, loss_pct: 0 },
          check_targets: ["1.1.1.1", "9.9.9.9"],
          fail_after: 3,
          recover_after: 5,
        },
        lan: { ip: "192.168.10.1", prefix: 24, iface: "eth1" },
        dhcp: {
          on: true,
          start: "192.168.10.100",
          end: "192.168.10.240",
          lease_secs: 86400,
          domain: "local",
          reservations: [
            { mac: "b8:27:eb:61:44:20", ip: "192.168.10.20", name: "homeassistant" },
            { mac: "00:11:32:aa:77:05", ip: "192.168.10.25", name: "nas" },
          ],
        },
        vlans: [
          { id: 1, name: "Main LAN", subnet: "192.168.10.1/24", dhcp: true, isolate: false, devices: 5 },
          { id: 20, name: "IoT Devices", subnet: "192.168.20.1/24", dhcp: true, isolate: true, devices: 2 },
          { id: 30, name: "Guest Wi-Fi", subnet: "192.168.30.1/24", dhcp: true, isolate: true, devices: 1 },
        ],
        forwards: [
          { id: "pf-1", name: "WireGuard VPN", proto: "udp", ext_port: 51820, int_ip: "192.168.10.1", int_port: 51820, on: true },
          { id: "pf-2", name: "Home Assistant (TLS)", proto: "tcp", ext_port: 8123, int_ip: "192.168.10.20", int_port: 8123, on: false },
        ],
        vpn: {
          on: true,
          port: 51820,
          subnet: "10.66.0.1/24",
          endpoint: "vpn.ibgeek.me:51820",
          pubkey: "fG3xK9mP2vQ8wR5tN1bL4cY7hJ0sD6aZ9eU2iO4pM3s=",
          peers: [
            { id: "wg-1", name: "Tony's iPhone (Road)", ip: "10.66.0.2/32", pubkey: "aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1uV2wX3yZ4aB5c=", last_handshake: t - 190, rx_bytes: 412000000, tx_bytes: 98000000, on: true, full_tunnel: true },
            { id: "wg-2", name: "Travel Laptop", ip: "10.66.0.3/32", pubkey: "zY9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7zY6x=", last_handshake: t - 86400 * 2, rx_bytes: 120000000, tx_bytes: 34000000, on: true, full_tunnel: false },
          ],
        },
        qos: {
          on: true,
          algo: "cake",
          down_mbps: 240,
          up_mbps: 35,
          overhead: 18,
          ecn: true,
          note: "CAKE SQM keeps video calls and gaming under 15ms jitter even under full download load.",
        },
      },
      dns: {
        on: dnsOn,
        paused_until: 0,
        via: routerOn ? "both" : "catch",
        dnssec: true,
        encrypted_only: true,
        order: "parallel",
        cache_on: true,
        cache_size: 10000,
        cache_count: 3428,
        rate_on: true,
        rate_limit: 120,
        keep_days: 7,
        rebind_protect: true,
        rebind_ok: ["plex.direct"],
        upstreams: [
          { id: "up-1", name: "Quad9 (DoT)", address: "tls://dns.quad9.net", proto: "dot", on: true, state: "ok", ms: 16, since: t - 86400 * 4 },
          { id: "up-2", name: "Cloudflare (DoH)", address: "https://cloudflare-dns.com/dns-query", proto: "doh", on: true, state: "ok", ms: 12, since: t - 86400 * 4 },
          { id: "up-3", name: "Mullvad Adblock (DoT)", address: "tls://adblock.dns.mullvad.net", proto: "dot", on: false, state: "unchecked", ms: null, since: null },
        ],
        lists: [
          { id: "hagezi-pro", name: "HaGeZi Multi PRO", category: "ads", on: true, domains: 194820, updated: t - 7200, ok: true, url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt" },
          { id: "oisd-small", name: "OISD Small", category: "ads", on: true, domains: 58410, updated: t - 7200, ok: true, url: "https://small.oisd.nl/domainswild" },
          { id: "urlhaus", name: "URLhaus Malware", category: "malware", on: true, domains: 32190, updated: t - 3600, ok: true, url: "https://urlhaus.abuse.ch/downloads/hostfile/" },
          { id: "smarttv", name: "Smart TV Telemetry", category: "telemetry", on: true, domains: 1284, updated: t - 7200, ok: true, url: "https://v.firebog.net/hosts/Easyprivacy.txt" },
        ],
        records: [
          { id: "rec-1", name: "foilgateway.local", type: "A", value: "192.168.10.1", ttl: 300 },
          { id: "rec-2", name: "homeassistant.local", type: "A", value: "192.168.10.20", ttl: 300 },
          { id: "rec-3", name: "nas.local", type: "A", value: "192.168.10.25", ttl: 300 },
        ],
        queries: [
          { ts: t - 5, client: "192.168.20.11", device: "Living Room LG OLED", domain: "lgad.cjpowercast.com", qtype: "A", action: "blocked", reason: "Smart TV Telemetry", ms: 0 },
          { ts: t - 11, client: "192.168.10.10", device: "Work MacBook Pro", domain: "api.github.com", qtype: "AAAA", action: "cached", reason: "cache", ms: 1 },
          { ts: t - 18, client: "192.168.10.15", device: "Gaming PC", domain: "telemetry.nvidia.com", qtype: "A", action: "blocked", reason: "HaGeZi Multi PRO", ms: 0 },
          { ts: t - 26, client: "192.168.10.20", device: "Home Assistant", domain: "homeassistant.local", qtype: "A", action: "local", reason: "Local record", ms: 0 },
          { ts: t - 34, client: "192.168.10.31", device: "Tony's iPhone", domain: "metrics.icloud.com", qtype: "A", action: "blocked", reason: "OISD Small", ms: 0 },
          { ts: t - 42, client: "192.168.20.22", device: "Front Porch Camera", domain: "p2p.reolink.com", qtype: "A", action: "blocked", reason: "LAN-Only Policy", ms: 0 },
          { ts: t - 55, client: "192.168.30.14", device: "Guest iPad", domain: "pagead2.googlesyndication.com", qtype: "A", action: "blocked", reason: "HaGeZi Multi PRO", ms: 0 },
          { ts: t - 68, client: "192.168.10.10", device: "Work MacBook Pro", domain: "ibgeek.me", qtype: "A", action: "allowed", reason: "Quad9 (DoT)", ms: 14 },
        ],
      },
      users: [
        { name: "tony", role: "admin", created: t - 86400 * 30, last_login: t - 600, mfa: true },
        { name: "viewer", role: "viewer", created: t - 86400 * 12, last_login: t - 86400 * 2, mfa: false },
      ],
      snapshots: [
        { id: "snap-20261224", ts: t - 86400, label: "Before v3.0.1 upgrade", size: 42810, auto: true },
        { id: "snap-20261220", ts: t - 86400 * 5, label: "Clean VLAN + WireGuard setup", size: 41200, auto: false },
      ],
      log_rows: [
        { ts: t - 3, action: "block", proto: "tcp", src: "192.168.20.11", src_port: 51920, dst: "34.117.59.81", dst_port: 443, host: "lgad.cjpowercast.com", country: "US", device: "Living Room LG OLED", mac: "44:1c:a8:11:20:04", reason: "telemetry" },
        { ts: t - 7, action: "allow", proto: "tcp", src: "192.168.10.10", src_port: 54102, dst: "140.82.114.4", dst_port: 443, host: "github.com", country: "US", device: "Work MacBook Pro", mac: "d8:5e:d3:9a:11:01", reason: "whitelist" },
        { ts: t - 12, action: "block", proto: "udp", src: "192.168.20.22", src_port: 40112, dst: "185.220.101.4", dst_port: 9000, host: "p2p.reolink.com", country: "DE", device: "Front Porch Camera", mac: "ec:71:db:05:91:c2", reason: "lan_only" },
        { ts: t - 19, action: "block", proto: "tcp", src: "192.168.10.15", src_port: 61204, dst: "91.215.85.142", dst_port: 443, host: "ru-tracker.example", country: "RU", device: "Gaming PC", mac: "74:56:3c:42:08:99", reason: "geo_block" },
        { ts: t - 27, action: "allow", proto: "udp", src: "192.168.10.31", src_port: 55110, dst: "17.253.144.10", dst_port: 443, host: "apple.com", country: "US", device: "Tony's iPhone", mac: "f0:18:98:7c:33:b1", reason: "normal" },
        { ts: t - 39, action: "allow", proto: "tcp", src: "192.168.10.15", src_port: 58901, dst: "155.133.248.34", dst_port: 443, host: "steampowered.com", country: "US", device: "Gaming PC", mac: "74:56:3c:42:08:99", reason: "normal" },
      ],
    };
  }

  let S = makeInitialState(initMode);

  function statusObj() {
    const t = NOW();
    const jitter = Math.sin(t / 3) * 0.12 + 1;
    const wanRx = Math.round(24800000 * jitter);
    const wanTx = Math.round(6200000 * jitter);
    const dnsState = !S.modules.dns.on ? "off" : (S.dns.paused_until > t ? "paused" : "running");
    const routerState = S.modules.router.on ? "running" : "off";
    const out = {
      user: S.user,
      admin: true,
      perms: ["status", "devices", "alerts", "firewall", "router", "dns", "ports", "log", "settings", "users", "updates"],
      role: S.role,
      version: S.version,
      os: "linux",
      arch: "x86_64",
      board: "Mini PC (Intel N100 · Dual 2.5GbE)",
      host: S.hostname,
      hostname: S.hostname,
      in_path: true,
      path_note: "Inline between WAN and LAN",
      mode: S.fw_mode,
      preset: S.preset,
      preset_chip: S.preset === "fortnox" ? "FortNox" : S.preset === "normal" ? "Normal" : "Custom",
      auditing: [],
      wan_bps: [wanRx, wanTx],
      lan_bps: [wanTx, wanRx],
      telemetry_all: S.telemetry_all,
      wan: { name: "eth0", link: true, speed: 2500, duplex: "full", mac: "00:e0:4c:68:01:a0", ip: S.router.wan.ip },
      lan: { name: "eth1", link: true, speed: 2500, duplex: "full", mac: "00:e0:4c:68:01:a1", ip: S.router.lan.ip },
      wan_name: "eth0",
      lan_name: "eth1",
      lans: ["eth1"],
      filtering: true,
      bridge: !S.modules.router.on,
      uptime: S.uptime_base + (t - START_TS),
      daemon_uptime: S.uptime_base + (t - START_TS),
      cpu: 7,
      temp: 41.2,
      mem_used: 980 * 1024 * 1024,
      mem_total: 4096 * 1024 * 1024,
      disk_used: 1840 * 1024 * 1024,
      disk_total: 10240 * 1024 * 1024,
      blocked_today: 504 + Math.floor((t - START_TS) / 12),
      blocked_usual: 460,
      blocked_alarm_today: 19,
      blocked_alarm_usual: 15,
      alarm_quiet: false,
      cards: {},
      new_devices: 1,
      pending: null,
      safety: "lan",
      now: t,
      offset: -28800,
      timezone: "America/Los_Angeles",
      hour12: true,
      date_fmt: "mdy",
      rollback_secs: 180,
      admin_from: "lan",
      admin_nudge: false,
      ca_notice: false,
      hold: null,
      white_expiry: S.white_expiry,
      update_available: null,
      alerts: S.alerts.length,
      configured: S.configured,
      modules: {
        dns: { on: S.modules.dns.on, state: dnsState, via: S.dns.via, paused_until: S.dns.paused_until },
        router: { on: S.modules.router.on, state: routerState },
      },
      demo: true,
    };
    if (S.modules.router.on) {
      out.router = {
        wan_ip: S.router.wan.ip,
        wan_up: true,
        lan_ip: S.router.lan.ip,
        leases: S.devices.length,
        vlans: S.router.vlans.length,
        vpn_on: S.router.vpn.on,
        vpn_peers: S.router.vpn.peers.length,
      };
    }
    return out;
  }

  function makeBars(n, base, blockedBase) {
    const arr = [];
    for (let i = 0; i < n; i++) {
      const wave = Math.sin(i * 0.6) * 0.35 + 1;
      arr.push({
        label: n === 24 ? String(i).padStart(2, "0") + ":00" : "D" + (i + 1),
        total: Math.round(base * wave),
        blocked: Math.round(blockedBase * wave),
      });
    }
    return arr;
  }

  function handleApi(method, urlStr, bodyText) {
    const u = new URL(urlStr, "https://demo.local");
    const p = u.pathname;
    let body = {};
    if (bodyText) {
      try { body = JSON.parse(bodyText); } catch (_) {}
    }
    const t = NOW();

    if (p === "/api/status") return statusObj();
    if (p === "/api/bootstrap") return { status: statusObj(), alerts: S.alerts };

    // --- Setup Wizard ---
    function defaultWizard() {
      return {
        step: "Welcome",
        first: true,
        user: "admin",
        has_password: true,
        placement: "router_switch",
        wan: "eth0",
        lan: ["eth1"],
        admin_port: 8443,
        safety: true,
        safety_hosts: "192.168.10.10",
        new_devices: "normal",
        note: "",
        applied: null,
      };
    }
    if (p === "/api/setup/info") {
      if (!S._wizard) S._wizard = defaultWizard();
      return {
        ports: [
          { name: "eth0", mac: "00:e0:4c:68:01:a0", speed: 2500, link: true, carrier: true, ips: ["98.142.64.21/22"], leased: ["98.142.64.21"], default_route: true, here: false, blinking: S.blinking === "eth0", no_blink: false, driver: "igc", kind: "eth" },
          { name: "eth1", mac: "00:e0:4c:68:01:a1", speed: 2500, link: true, carrier: true, ips: ["192.168.10.1/24"], leased: [], default_route: false, here: true, blinking: S.blinking === "eth1", no_blink: false, driver: "igc", kind: "eth" },
          { name: "eth2", mac: "00:e0:4c:68:01:a2", speed: 1000, link: true, carrier: true, ips: [], leased: [], default_route: false, here: false, blinking: S.blinking === "eth2", no_blink: false, driver: "e1000e", kind: "eth" },
        ],
        here: "eth1",
        client_ip: "192.168.10.10",
        local: "192.168.10.1",
        wan_guess: "eth0",
        fallback_addr: "192.168.254.254",
        last_try: "10.99.99.1",
        name: "foilgateway.local",
        hostname: S.hostname,
        port: S.admin_port,
        wizard: Object.assign({}, S._wizard),
      };
    }
    if (p === "/api/setup/state") {
      if (!S._wizard) S._wizard = defaultWizard();
      if (body.step) S._wizard.step = body.step;
      if (body.user !== undefined && String(body.user).trim()) S._wizard.user = String(body.user).trim();
      if (body.password) S._wizard.has_password = true;
      if (body.placement) S._wizard.placement = body.placement;
      if (body.wan !== undefined) S._wizard.wan = body.wan;
      if (body.lan) S._wizard.lan = Array.isArray(body.lan) ? body.lan : [body.lan];
      if (body.admin_port) S._wizard.admin_port = Number(body.admin_port) || 8443;
      if (body.safety !== undefined) S._wizard.safety = !!body.safety;
      if (body.safety_hosts !== undefined) S._wizard.safety_hosts = body.safety_hosts;
      if (body.new_devices) S._wizard.new_devices = body.new_devices;
      return Object.assign({}, S._wizard);
    }
    if (p === "/api/setup/blink") {
      S.blinking = body.port || body.iface || "eth0";
      setTimeout(() => { S.blinking = null; }, 4000);
      return { ok: true, port: S.blinking };
    }
    if (p === "/api/setup" || p === "/api/setup/apply") {
      if (!S._wizard) S._wizard = defaultWizard();
      S.configured = true;
      S.user = S._wizard.user || S.user;
      S.admin_port = S._wizard.admin_port || 8443;
      S.modules.router.on = S._wizard.placement === "internet_switch";
      S.router.on = S.modules.router.on;
      S._wizard.step = "Apply";
      S._wizard.applied = { left: 180 };
      return { ok: true, secs: 180 };
    }
    if (p === "/api/confirm" || p === "/api/setup/confirm") {
      S.configured = true;
      if (S._wizard) S._wizard.applied = null;
      return { ok: true, kept: true, here: "eth1", kept_setup_addr: false, port: S.admin_port, ip_mode: "fixed" };
    }

    // --- Auth ---
    if (p === "/api/login") {
      S.user = body.username || "tony";
      return { ok: true, user: S.user, role: "admin" };
    }
    if (p === "/api/logout") {
      return { ok: true, redirect: "/login" };
    }

    // --- Dashboard ---
    if (p === "/api/dashboard") {
      const blockedOnly = u.searchParams.get("blocked") === "1";
      const allFlows = [
        { lat: 37.38, lon: -122.08, dir: "out", bytes: 48200000, rate: 1420000, n: 42, names: ["github.com", "api.github.com"], devices: ["Work MacBook Pro"], blocked: false },
        { lat: 51.50, lon: -0.12, dir: "out", bytes: 18400000, rate: 610000, n: 18, names: ["bbc.co.uk", "cdn.fastly.net"], devices: ["Tony's iPhone", "Guest iPad"], blocked: false },
        { lat: 35.68, lon: 139.69, dir: "out", bytes: 12100000, rate: 390000, n: 14, names: ["steampowered.com"], devices: ["Gaming PC"], blocked: false },
        { lat: 50.11, lon: 8.68, dir: "out", bytes: 0, rate: 0, n: 14, names: ["p2p.reolink.com"], devices: ["Front Porch Camera"], blocked: true },
        { lat: 55.75, lon: 37.61, dir: "out", bytes: 0, rate: 0, n: 9, names: ["ru-tracker.example"], devices: ["Gaming PC"], blocked: true },
        { lat: 39.04, lon: -77.48, dir: "out", bytes: 0, rate: 0, n: 48, names: ["lgad.cjpowercast.com"], devices: ["Living Room LG OLED"], blocked: true },
      ];
      const mapFlows = blockedOnly ? allFlows.filter((f) => f.blocked) : allFlows.filter((f) => !f.blocked);
      const countries = [
        { name: "United States", code: "US", n: 90 },
        { name: "United Kingdom", code: "GB", n: 18 },
        { name: "Japan", code: "JP", n: 14 },
        { name: "Germany", code: "DE", n: 14 },
        { name: "Russia", code: "RU", n: 9 },
      ];
      return {
        status: statusObj(),
        online: S.devices.filter((d) => d.online).length,
        device_count: S.devices.length,
        conns: [
          { key: "tcp 192.168.10.10:54102 140.82.114.4:443", device: "Work MacBook Pro", mac: "d8:5e:d3:9a:11:01", remote: "140.82.114.4", dir: "out", proto: "tcp", port: 443, state: "ESTABLISHED", bytes: 48200000, place: { lat: 37.38, lon: -122.08, country: "US", city: "San Francisco" }, domain: "github.com", owner: "GitHub, Inc.", what: "HTTPS", desc: "Work MacBook Pro talking to github.com over HTTPS" },
          { key: "tcp 192.168.10.15:58901 155.133.248.34:443", device: "Gaming PC", mac: "74:56:3c:42:08:99", remote: "155.133.248.34", dir: "out", proto: "tcp", port: 443, state: "ESTABLISHED", bytes: 94100000, place: { lat: 35.68, lon: 139.69, country: "JP", city: "Tokyo" }, domain: "steampowered.com", owner: "Valve Corp.", what: "HTTPS", desc: "Gaming PC talking to steampowered.com over HTTPS" },
          { key: "udp 192.168.10.31:55110 17.253.144.10:443", device: "Tony's iPhone", mac: "f0:18:98:7c:33:b1", remote: "17.253.144.10", dir: "out", proto: "udp", port: 443, state: "ESTABLISHED", bytes: 18400000, place: { lat: 51.50, lon: -0.12, country: "GB", city: "London" }, domain: "apple.com", owner: "Apple Inc.", what: "QUIC", desc: "Tony's iPhone talking to apple.com over QUIC" },
        ],
        countries_now: countries,
        map: { flows: mapFlows, countries: countries, total: mapFlows.reduce((a, b) => a + b.n, 0), unplaced: 0, unplaced_bytes: 0, blocked: blockedOnly, window_secs: blockedOnly ? 60 : 4 },
        home: { lat: 37.77, lon: -122.42, city: "San Francisco", country: "US" },
        alerts: S.alerts.map((a, idx) => ({
          id: idx + 1,
          kind: a.kind === "new_device" ? "device" : "alert",
          outcome: "alert",
          reason: a.kind,
          device: a.mac,
          label: a.title,
          summary: a.detail,
          guess: a.detail,
          count: 1,
          first: a.ts,
          last: a.ts,
          handled: false,
          link: a.link || "/devices",
        })),
        summary: {
          mode: S.fw_mode,
          preset: S.preset,
          preset_chip: S.preset === "fortnox" ? "FortNox" : S.preset === "normal" ? "Normal" : "Custom",
          threats: S.threats,
          telemetry_all: S.telemetry_all,
          countries: S.countries.length,
          white: S.white.length,
          black: S.black.length,
        },
        geo: { on: true, enabled: true, loaded: true, ready: true, month: "2026-12", fetched_at: t - 86400 * 3, size_note: "about 30 MB", error: null },
        telemetry: { enabled_all: S.telemetry_all, attempts_24h: 412, devices_24h: 5 },
        multiwan: S.modules.router.on ? {
          on: true,
          mode: "failover",
          active: "eth0",
          links: [
            { name: "eth0", label: "Primary WAN", up: true, active: true, ip: "98.142.64.21", rtt_ms: 28 },
            { name: "eth2", label: "LTE Backup", up: true, active: false, ip: "172.20.10.2", rtt_ms: 54 },
          ],
        } : null,
      };
    }
    if (p === "/api/alerts/dismiss") {
      S.alerts = S.alerts.filter((a) => a.id !== body.id);
      return { ok: true, alerts: S.alerts };
    }

    // --- Devices ---
    if (p === "/api/devices") {
      return { status: statusObj(), devices: S.devices, new_devices: S.new_devices, vlans: S.router.vlans };
    }
    if (p.startsWith("/api/devices/") || p === "/api/device") {
      const mac = body.mac || decodeURIComponent(p.split("/")[3] || "");
      const dev = S.devices.find((d) => d.mac === mac);
      if (dev) {
        if (body.name !== undefined) dev.name = body.name;
        if (body.policy !== undefined) dev.policy = body.policy;
        if (body.telemetry !== undefined) dev.telemetry = !!body.telemetry;
        if (body.note !== undefined) dev.note = body.note;
        if (body.allow !== undefined) dev.allow = body.allow;
        if (body.deny !== undefined) dev.deny = body.deny;
      }
      return { ok: true, device: dev || null, devices: S.devices };
    }
    if (p === "/api/troubleshoot") {
      return {
        status: statusObj(),
        ok: true,
        checks: [
          { name: "WAN Link (eth0)", ok: true, detail: "2500Mb/s full-duplex, 0% packet loss" },
          { name: "Gateway Reachability", ok: true, detail: "98.142.64.1 responded in 4.2 ms" },
          { name: "DNS Resolution", ok: true, detail: "Quad9 DoT answered in 14 ms (DNSSEC valid)" },
          { name: "nftables Policy", ok: true, detail: "148 active rules, 0 syntax errors" },
        ],
      };
    }

    // --- Firewall ---
    if (p === "/api/firewall") {
      return {
        status: statusObj(),
        mode: S.fw_mode,
        telemetry_all: S.telemetry_all,
        threats: S.threats,
        strict_outbound: S.strict_outbound,
        strict_ports: 12,
        dns_known: true,
        block_ipv6: S.block_ipv6,
        block_vpn: S.block_vpn,
        block_dot: S.block_dot,
        white_expiry: S.white_expiry,
        dns_proxy: S.dns_proxy,
        sticky_identity: S.sticky_identity,
        deep_detect: S.deep_detect,
        detection: { enabled: S.deep_detect, status: "ok", packets: 482910 },
        peer_filter: S.peer_filter,
        peer_filter_available: false,
        l2: [{ id: "arp", name: "ARP Spoof Guard", on: true }, { id: "llmnr", name: "LLMNR/mDNS Leak Guard", on: false }],
        l2_block: S.l2_block,
        preset: S.preset,
        preset_chip: S.preset === "fortnox" ? "FortNox" : S.preset === "normal" ? "Normal" : "Custom",
        presets: [
          { id: "normal", label: "Normal", one_line: "Blocks threats and telemetry while keeping everyday apps working.", diff: [], current: S.preset === "normal" },
          { id: "fortnox", label: "FortNox", one_line: "Maximum lockdown: strict outbound ports, block DoT/VPN bypass, quarantine new devices.", diff: ["strict_outbound: on", "new_devices: lan_only", "block_vpn: on"], current: S.preset === "fortnox" },
        ],
        doh_warning: false,
        rdp_external: false,
        rdp_lan_blocked: true,
        gateway_wan_ports: S.modules.router.on ? [{ proto: "udp", port: 51820, what: "WireGuard VPN", link: "/router/vpn" }] : [],
        white: S.white.map((e) => ({ entry: e, addresses: 4, site: true, shared_with: [], overridden_by: [] })),
        black: S.black.map((e) => ({ entry: e, addresses: 6, site: true, shared_with: [], overridden_by: [] })),
        countries: S.countries,
        all_countries: [
          { code: "RU", name: "Russia" }, { code: "CN", name: "China" }, { code: "KP", name: "North Korea" },
          { code: "IR", name: "Iran" }, { code: "BY", name: "Belarus" }, { code: "US", name: "United States" },
          { code: "DE", name: "Germany" }, { code: "GB", name: "United Kingdom" }, { code: "JP", name: "Japan" },
        ],
        new_devices: S.new_devices,
        feeds: [
          { id: "firehol", name: "FireHOL Level 1", entries: 18420, updated: t - 3600, ok: true, used: true, threat: true },
          { id: "spamhaus", name: "Spamhaus DROP", entries: 1120, updated: t - 3600, ok: true, used: true, threat: true },
          { id: "telemetry", name: "OS & Smart TV Telemetry", entries: 4890, updated: t - 7200, ok: true, used: true, threat: false },
        ],
      };
    }
    if (p === "/api/firewall/telemetry") {
      return {
        status: statusObj(),
        items: [
          { host: "lgad.cjpowercast.com", vendor: "LG Smart TV", hits: 312, last_seen: t - 5, blocked: true },
          { host: "telemetry.nvidia.com", vendor: "NVIDIA", hits: 84, last_seen: t - 18, blocked: true },
          { host: "metrics.icloud.com", vendor: "Apple", hits: 41, last_seen: t - 34, blocked: true },
          { host: "vortex.data.microsoft.com", vendor: "Microsoft", hits: 29, last_seen: t - 120, blocked: true },
        ],
      };
    }
    if (p.startsWith("/api/firewall/")) {
      if (body.mode) S.fw_mode = body.mode;
      if (body.preset) {
        S.preset = body.preset;
        if (body.preset === "fortnox") { S.strict_outbound = true; S.block_vpn = true; S.new_devices = "lan_only"; }
        if (body.preset === "normal") { S.strict_outbound = false; S.block_vpn = false; S.new_devices = "normal"; }
      }
      ["telemetry_all", "threats", "strict_outbound", "block_ipv6", "block_vpn", "block_dot", "sticky_identity", "deep_detect", "peer_filter"].forEach((k) => {
        if (body[k] !== undefined) S[k] = !!body[k];
      });
      if (body.new_devices) S.new_devices = body.new_devices;
      if (body.countries) S.countries = body.countries;
      if (p.includes("white") && body.entry) {
        if (body.remove) S.white = S.white.filter((x) => x !== body.entry);
        else if (!S.white.includes(body.entry)) S.white.push(body.entry);
      }
      if (p.includes("black") && body.entry) {
        if (body.remove) S.black = S.black.filter((x) => x !== body.entry);
        else if (!S.black.includes(body.entry)) S.black.push(body.entry);
      }
      return { ok: true, status: statusObj() };
    }

    // --- Ports & Capture Log ---
    if (p === "/api/ports") {
      return {
        status: statusObj(),
        ports: [
          { proto: "tcp", port: 443, service: "HTTPS", devices: 8, packets: 412890, bytes: 142000000000, action: "allow" },
          { proto: "udp", port: 443, service: "QUIC / HTTP3", devices: 6, packets: 198420, bytes: 64000000000, action: "allow" },
          { proto: "udp", port: 53, service: "DNS (Caught)", devices: 8, packets: 39810, bytes: 4200000, action: "allow" },
          { proto: "udp", port: 51820, service: "WireGuard VPN", devices: 1, packets: 18420, bytes: 510000000, action: "allow" },
          { proto: "tcp", port: 853, service: "DNS-over-TLS", devices: 2, packets: 890, bytes: 120000, action: S.block_dot ? "block" : "allow" },
        ],
        total: 5,
      };
    }
    if (p === "/api/log") {
      return { status: statusObj(), rows: S.log_rows, total: S.log_rows.length };
    }

    // --- Router ---
    if (p === "/api/router") {
      return {
        status: statusObj(),
        on: S.modules.router.on,
        wan: S.router.wan,
        lan: S.router.lan,
        dhcp: { on: S.router.dhcp.on, leases: S.devices.length, pool: S.router.dhcp.start + " – " + S.router.dhcp.end },
        vlans: S.router.vlans.length,
        forwards: S.router.forwards.filter((f) => f.on).length,
        vpn: { on: S.router.vpn.on, peers: S.router.vpn.peers.length, active: 1 },
        qos: S.router.qos,
        multiwan: S.router.multiwan,
      };
    }
    if (p === "/api/router/wan") {
      if (method === "POST") Object.assign(S.router.wan, body);
      return { status: statusObj(), wan: S.router.wan, multiwan: S.router.multiwan };
    }
    if (p === "/api/router/multiwan") {
      if (method === "POST") Object.assign(S.router.multiwan, body);
      return { status: statusObj(), multiwan: S.router.multiwan };
    }
    if (p === "/api/router/dhcp") {
      if (method === "POST") Object.assign(S.router.dhcp, body);
      return {
        status: statusObj(),
        dhcp: S.router.dhcp,
        lan: S.router.lan,
        leases: S.devices.map((d) => ({ mac: d.mac, ip: d.ip, name: d.name, expires: t + 43200, static: S.router.dhcp.reservations.some((r) => r.mac === d.mac) })),
      };
    }
    if (p === "/api/router/vlans") {
      if (method === "POST" && body.id && body.name) {
        S.router.vlans.push({ id: Number(body.id), name: body.name, subnet: body.subnet || `192.168.${body.id}.1/24`, dhcp: true, isolate: !!body.isolate, devices: 0 });
      }
      return { status: statusObj(), vlans: S.router.vlans };
    }
    if (p === "/api/router/forwards") {
      if (method === "POST" && body.name) {
        S.router.forwards.push({ id: "pf-" + Date.now(), name: body.name, proto: body.proto || "tcp", ext_port: Number(body.ext_port) || 8080, int_ip: body.int_ip || "192.168.10.20", int_port: Number(body.int_port) || 8080, on: true });
      }
      return { status: statusObj(), forwards: S.router.forwards };
    }
    if (p === "/api/router/vpn") {
      if (method === "POST" && body.name) {
        const idx = S.router.vpn.peers.length + 2;
        S.router.vpn.peers.push({ id: "wg-" + Date.now(), name: body.name, ip: `10.66.0.${idx}/32`, pubkey: "dE4mO0kEy1pEeR2vPn3wIrEgUaRd4sIm5uLaTeD6aBc=", last_handshake: 0, rx_bytes: 0, tx_bytes: 0, on: true, full_tunnel: true });
      }
      return { status: statusObj(), vpn: S.router.vpn };
    }
    if (p === "/api/router/qos") {
      if (method === "POST") Object.assign(S.router.qos, body);
      return { status: statusObj(), qos: S.router.qos };
    }

    // --- DNS ---
    if (p === "/api/dns") {
      const range = u.searchParams.get("range") || "24h";
      const n = range === "1h" ? 12 : range === "7d" ? 28 : range === "30d" ? 30 : 24;
      const lbl = range === "1h" ? "EACH BAR 5 MIN" : range === "7d" ? "EACH BAR 6 HOURS" : range === "30d" ? "EACH BAR 1 DAY" : "EACH BAR 1 HOUR";
      const chart = [];
      for (let i = 0; i < n; i++) {
        const w = Math.sin(i * 0.55) * 0.35 + 1;
        chart.push({ allowed: Math.round(640 * w), blocked: Math.round(172 * w) });
      }
      const dnsState = !S.modules.dns.on ? "off" : (S.dns.paused_until > t ? "paused" : "running");
      return {
        status: statusObj(),
        service: {
          state: dnsState,
          via: S.dns.via,
          listen: S.modules.dns.on ? "Port 53 on the LAN, IPv4 and IPv6" : null,
          up_secs: S.uptime_base + (t - START_TS),
          paused_minutes: S.dns.paused_until > t ? Math.ceil((S.dns.paused_until - t) / 60) : null,
          resumes_at: S.dns.paused_until > t ? S.dns.paused_until : null,
        },
        totals: S.modules.dns.on ? { queries: 19840, blocked: 4128, cached_pct: 36, avg_ms: 14 } : null,
        cache_on: S.dns.cache_on,
        lists: {
          fetched: true,
          domains: S.dns.lists.filter((l) => l.on).reduce((a, b) => a + b.domains, 0),
          on: S.dns.lists.filter((l) => l.on).length,
        },
        chart: chart,
        bar_label: lbl,
        top_domains: [
          { name: "api.github.com", n: 1420 },
          { name: "homeassistant.local", n: 1180 },
          { name: "apple.com", n: 940 },
          { name: "ibgeek.me", n: 410 },
        ],
        top_blocked: [
          { name: "lgad.cjpowercast.com", n: 912 },
          { name: "telemetry.nvidia.com", n: 640 },
          { name: "pagead2.googlesyndication.com", n: 518 },
          { name: "metrics.icloud.com", n: 310 },
        ],
        top_clients: S.devices.slice(0, 5).map((d, i) => ({ label: d.name, ip: d.ip, n: 4200 - i * 650 })),
      };
    }
    if (p === "/api/dns/log") {
      return { status: statusObj(), queries: S.dns.queries, total: S.dns.queries.length };
    }
    if (p === "/api/dns/lists") {
      if (method === "POST" && body.id) {
        const it = S.dns.lists.find((x) => x.id === body.id);
        if (it && body.on !== undefined) it.on = !!body.on;
      }
      return { status: statusObj(), lists: S.dns.lists, total_domains: S.dns.lists.filter((x) => x.on).reduce((a, b) => a + b.domains, 0) };
    }
    if (p === "/api/dns/records") {
      if (method === "POST" && body.name && body.value) {
        S.dns.records.push({ id: "rec-" + Date.now(), name: body.name, type: body.type || "A", value: body.value, ttl: Number(body.ttl) || 300 });
      }
      return { status: statusObj(), records: S.dns.records };
    }
    if (p === "/api/dns/settings") {
      if (method === "POST") Object.assign(S.dns, body);
      return {
        status: statusObj(),
        upstreams: S.dns.upstreams,
        providers: [
          { id: "quad9", name: "Quad9 (DoT)" },
          { id: "cloudflare", name: "Cloudflare (DoH)" },
          { id: "mullvad", name: "Mullvad Adblock (DoT)" },
          { id: "nextdns", name: "NextDNS (DoH)" },
        ],
        dnssec: S.dns.dnssec,
        encrypted_only: S.dns.encrypted_only,
        order: S.dns.order,
        router_on: S.modules.router.on,
        via: S.dns.via,
        cache_on: S.dns.cache_on,
        cache_size: S.dns.cache_size,
        cache_count: S.dns.cache_count,
        cache_hit_pct: 36.3,
        rate_on: S.dns.rate_on,
        rate_limit: S.dns.rate_limit,
        keep_days: S.dns.keep_days,
        block_dot: S.block_dot,
        rebind_protect: S.dns.rebind_protect,
        rebind_ok: S.dns.rebind_ok,
        rebind_max: 50,
        service: { running: S.modules.dns.on, state: S.modules.dns.on ? "running" : "off", via: S.dns.via, paused_until: S.dns.paused_until },
      };
    }
    if (p === "/api/dns/pause") {
      const mins = Number(body.minutes || 0);
      S.dns.paused_until = mins > 0 ? t + mins * 60 : 0;
      return { ok: true, paused_until: S.dns.paused_until, status: statusObj() };
    }

    // --- Settings, Modules, Storage, Users, Updates ---
    if (p === "/api/modules") {
      if (method === "POST") {
        if (body.router !== undefined) { S.modules.router.on = !!body.router; S.router.on = !!body.router; }
        if (body.dns !== undefined) { S.modules.dns.on = !!body.dns; S.dns.on = !!body.dns; S.dns_proxy = !!body.dns; }
        updateDemoBar();
      }
      return { status: statusObj(), router: S.modules.router, dns: S.modules.dns };
    }
    if (p === "/api/settings") {
      if (method === "POST") {
        if (body.hostname) S.hostname = body.hostname;
        if (body.admin_port) S.admin_port = Number(body.admin_port) || 8443;
      }
      return {
        status: statusObj(),
        hostname: S.hostname,
        admin_port: S.admin_port,
        timezone: "America/Los_Angeles",
        wan_iface: S.wan_iface,
        lan_iface: S.lan_iface,
        mgmt_allow: ["192.168.10.0/24"],
        tls_valid_until: t + 86400 * 320,
        modules: S.modules,
      };
    }
    if (p === "/api/storage") {
      return {
        status: statusObj(),
        disk: { used_mb: 1840, total_mb: 10240, pct: 18 },
        snapshots: S.snapshots,
      };
    }
    if (p === "/api/snapshots") {
      if (method === "POST") {
        S.snapshots.unshift({ id: "snap-" + Date.now(), ts: t, label: body.label || "Manual snapshot", size: 43100, auto: false });
      }
      return { status: statusObj(), snapshots: S.snapshots };
    }
    if (p === "/api/users") {
      return { status: statusObj(), users: S.users, tokens: [{ id: "tok-1", name: "Home Assistant Sensor", created: t - 86400 * 14, last_used: t - 30, scope: "read" }] };
    }
    if (p === "/api/updates") {
      return {
        status: statusObj(),
        current: "3.0.1",
        latest: "3.0.1",
        up_to_date: true,
        channel: "stable",
        checked_at: t - 1200,
        release_notes: "FoilGateway Network v3.0.1 — 642/642 tests passing, full Router + DNS + WireGuard + SQM + VLANs.",
      };
    }
    if (p === "/api/speed-test") {
      return { ok: true, down_mbps: 248.4, up_mbps: 36.2, ping_ms: 26.8, jitter_ms: 3.1 };
    }
    if (p === "/api/health-report") {
      return { status: statusObj(), ok: true, score: 100, grade: "ok", summary: "All systems healthy", checks: [{ name: "Firewall", ok: true }, { name: "DNSSEC", ok: true }, { name: "Management Safety", ok: true }] };
    }

    // Fallback for any other POST/GET endpoint so nothing ever errors in demo mode
    return { ok: true, status: statusObj(), demo: true };
  }

  // Intercept window.fetch for /api/*
  const origFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    const urlStr = typeof input === "string" ? input : (input && input.url) || "";
    const method = ((init && init.method) || "GET").toUpperCase();
    if (urlStr.startsWith("/api/") || urlStr.includes("/api/")) {
      const data = handleApi(method, urlStr, init && init.body);
      return Promise.resolve(new Response(JSON.stringify(data), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }));
    }
    return origFetch(input, init);
  };

  // Mock EventSource("/api/events") so live dashboard ticker works without network errors
  class DemoEventSource {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this._listeners = {};
      this._timer = setInterval(() => {
        const ev = new MessageEvent("message", {
          data: JSON.stringify({ type: "tick", ts: NOW(), status: statusObj() }),
        });
        if (typeof this.onmessage === "function") this.onmessage(ev);
        (this._listeners.message || []).forEach((fn) => fn(ev));
      }, 4000);
    }
    addEventListener(type, fn) {
      (this._listeners[type] = this._listeners[type] || []).push(fn);
    }
    removeEventListener(type, fn) {
      this._listeners[type] = (this._listeners[type] || []).filter((x) => x !== fn);
    }
    close() {
      this.readyState = 2;
      clearInterval(this._timer);
    }
  }
  window.EventSource = DemoEventSource;

  // Slim top Demo Switcher Bar (lets visitors try First Setup + all 4 modes in 1 click)
  function switchDemoMode(mode) {
    S = makeInitialState(mode);
    const dest = mode === "setup" ? "/setup" : "/";
    if (typeof window.__fgNavigate === "function") {
      window.__fgNavigate(dest, true);
    } else {
      location.hash = "#" + dest;
      location.reload();
    }
    updateDemoBar();
  }

  function updateDemoBar() {
    const bar = document.getElementById("fg-demo-bar");
    if (!bar) return;
    const p = window.__demoPath();
    const active = p === "/setup"
      ? "setup"
      : (S.modules.router.on && S.modules.dns.on) ? "allinone"
      : (S.modules.router.on && !S.modules.dns.on) ? "router"
      : (!S.modules.router.on && S.modules.dns.on) ? "bridge-dns"
      : "bridge";
    bar.querySelectorAll("button[data-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === active);
    });
  }

  function mountDemoBar() {
    if (document.getElementById("fg-demo-bar")) return;
    const style = document.createElement("style");
    style.textContent = `
      body { padding-top: 40px !important; }
      #fg-demo-bar {
        position: fixed; top: 0; left: 0; right: 0; height: 40px; z-index: 99999;
        background: #0b1120; border-bottom: 1px solid #1e293b; color: #e2e8f0;
        display: flex; align-items: center; justify-content: space-between;
        padding: 0 14px; font: 500 12.5px/1 system-ui, -apple-system, sans-serif;
        gap: 10px; box-sizing: border-box;
      }
      #fg-demo-bar .left, #fg-demo-bar .modes, #fg-demo-bar .right {
        display: flex; align-items: center; gap: 6px; overflow-x: auto; white-space: nowrap;
      }
      #fg-demo-bar .pill {
        background: #0f766e; color: #f0fdfa; font-weight: 700; font-size: 11px;
        padding: 3px 7px; border-radius: 999px; letter-spacing: .03em;
      }
      #fg-demo-bar button {
        background: #1e293b; color: #cbd5e1; border: 1px solid #334155;
        border-radius: 6px; padding: 5px 9px; font: inherit; cursor: pointer;
        transition: background .12s, color .12s, border-color .12s;
      }
      #fg-demo-bar button:hover { background: #334155; color: #fff; }
      #fg-demo-bar button.active { background: #2563eb; border-color: #3b82f6; color: #fff; }
      #fg-demo-bar a { color: #93c5fd; text-decoration: none; font-weight: 600; }
      #fg-demo-bar a:hover { text-decoration: underline; }
      @media (max-width: 780px) { #fg-demo-bar .hide-sm { display: none; } }
    `;
    document.head.appendChild(style);

    const bar = document.createElement("div");
    bar.id = "fg-demo-bar";
    bar.innerHTML = `
      <div class="left">
        <span class="pill">LIVE DEMO</span>
        <span class="hide-sm">FoilGateway v3.0.1</span>
      </div>
      <div class="modes">
        <button data-mode="setup">First Setup</button>
        <button data-mode="bridge">1. Gateway Only</button>
        <button data-mode="bridge-dns">2. Gateway + DNS</button>
        <button data-mode="router">3. Router + DHCP</button>
        <button data-mode="allinone">4. All-in-One</button>
      </div>
      <div class="right">
        <a href="../">← ibgeek.me</a>
      </div>
    `;
    bar.querySelectorAll("button[data-mode]").forEach((b) => {
      b.addEventListener("click", () => switchDemoMode(b.dataset.mode));
    });
    document.body.prepend(bar);
    updateDemoBar();
  }

  // Keep /login and /setup links inside the demo SPA instead of triggering 404 on GitHub Pages
  document.addEventListener("click", (e) => {
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const href = a.getAttribute("href");
    if (href === "/login" || href === "/setup") {
      e.preventDefault();
      const dest = href === "/login" ? "/" : "/setup";
      if (typeof window.__fgNavigate === "function") window.__fgNavigate(dest, true);
    }
  }, true);

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountDemoBar);
  } else {
    mountDemoBar();
  }
})();
