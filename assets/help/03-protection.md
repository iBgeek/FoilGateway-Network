# Firewall & Protection

In the default **New v3** layout, **Firewall** is organized into six tabs across the top: **Overview**, **Protection** (Mode, Levels, Hardening, Other Traffic, Best Practices), **Telemetry**, **Lists** (Whitelist, Blacklist), **Countries**, and **Advanced** (Audit: logs what would be blocked without blocking it; Rules as loaded). In **Classic v2**, all sub-pages appear directly in the left sidebar under **Firewall**.

## Protection Modes

Open **Firewall → Protection → Mode** (Classic v2: **Firewall → Protection Mode**) to choose how FoilGateway handles traffic:

- **Normal** — Everyday protection. Applies your chosen protection level and hardening toggles, blocks threats and unwanted inbound traffic, and lets normal browsing and apps work.
- **Audit** — Test mode. Nothing is blocked; FoilGateway writes down what would have been blocked so you can review it under **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**).
- **Local Network Only** — Devices can reach each other on your home network, and your safety computers can still manage FoilGateway, while internet traffic is blocked.
- **Block Everything** — Emergency kill switch. Blocks all traffic passing through the gateway (including non-IP traffic) except your **Management safety** computers.

## Protection Levels (Presets)

Open **Firewall → Protection → Levels** (Classic v2: **Firewall → Protection Levels**) to apply a tested bundle of settings in one step:

- **Normal** — Balanced daily protection with Threat Lists, Whitelist Expiry for auto-allows, and standard safety defaults.
- **FortNox** (the strictest protection level) — Enables **Strict Outbound** (devices can only open new connections on DNS, ports they were already using, explicit Allows, Whitelist, or Trusted devices) alongside strong hardening.
- **Custom** — Shown automatically whenever you change an individual toggle under **Hardening**.

Click **Review And Apply** to see every setting that will change before anything is applied.

## Hardening Toggles

Open **Firewall → Protection → Hardening** (Classic v2: **Firewall → Hardening**) to fine-tune individual protections:

- **Block All Telemetry** — Blocks known tracking, analytics, and telemetry hosts for every device in both directions.
- **Threat Lists** — Blocks known malicious networks (**Spamhaus DROP** and **DROPv6**) and botnet command servers (**abuse.ch Feodo**) in both directions. Lists refresh daily (or anytime with **Update now**).
- **Block Encrypted DNS (Port 853)** — Blocks DNS-over-TLS on TCP port 853 so devices cannot bypass name-based blocks. (When the **DNS** module is on, this toggle lives in **DNS → DNS Settings**.)
- **Strict Outbound** — Limits devices to DNS, ports already in use when turned on, explicit Allows, Whitelist, and Trusted devices. Anything new is blocked until you allow it on **Devices → Troubleshooter**.
- **Block VPN Ports** — Blocks standard VPN ports (WireGuard, OpenVPN, IPsec). Off by default, including in FortNox.
- **Block IPv6** — Blocks all IPv6 traffic crossing the gateway onto the LAN. When Off, IPv6 is allowed with the same hardening as IPv4.
- **Whitelist Expiry For Auto Allows** — Automatically expires temporary address Allows created from Audit or Troubleshooter after 30 days (port openings and **Allow · Permanent** entries do not expire).
- **Stronger Device Identity** — Helps phones using rotating private MAC addresses keep their device name sooner (30 seconds of quiet instead of 60) by matching IP or hostname. Does not copy device policies.
- **Deeper Detection** — Watches unhandled forwarded TCP traffic for port sweeps and repeated connection failures.
- **New Devices** — Sets the default policy (**Normal** or **Local Only**) assigned when an unknown device first joins your network.

## Telemetry Breakdown

Open **Firewall → Telemetry** (Classic v2: **Firewall → Telemetry**) to see what tracking traffic FoilGateway is blocking:

- Toggle **Block All Telemetry** across all devices (or switch to per-device only).
- Inspect per-category breakdown cards (**Smart TV Analytics**, **Camera & IoT Telemetry**, **OS Diagnostics**, **GPU & Driver Telemetry**, **App & Ad Beacons**, **Vendor Telemetry**) showing each blocked device, destination domain, port, and plain-language reason.
- Click **Allow** on any entry to permit it for **All Devices** (adds to Whitelist) or **This Device Only**. Manage or remove overrides under **Allowed Exceptions**.

## Whitelist & Blacklist

Open **Firewall → Lists → Whitelist** or **Blacklist** (Classic v2: **Firewall → Whitelist** / **Blacklist**):

- Enter one domain, URL, IPv4/IPv6 address, or CIDR range (like `10.0.0.0/8`) per line.
- **Whitelist** always wins over **Blacklist** (FoilGateway warns you if an entry appears on both).
- Per-device **Always Allow** and **Always Block** rules on a device's page override the global lists for that specific device.

## Geo-Blocking (Countries)

Open **Firewall → Countries** (Classic v2: **Firewall → Geo-Blocking**) to block traffic to or from specific countries. Geo-Blocking requires a GeoIP database, which you can download or update under **Settings → Network → Time & Location** (Classic v2: **Settings → Time and Location**).

## Other Traffic (Non-IP Layer 2 Frames)

Open **Firewall → Protection → Other Traffic** (Classic v2: **Firewall → Other Traffic**) to inspect and block non-IP Ethernet frame types (such as LLDP, Spanning Tree, or 802.1X). IPv4, IPv6, ARP, VLAN, and PPPoE are handled by the IP rules and are not listed here.

## Best Practices, Audit & Rules as Loaded

- **Firewall → Protection → Best Practices** — Reviews your current setup and highlights recommended security improvements.
- **Firewall → Advanced → Audit** — Lists traffic that would have been blocked while Audit mode is on (for the whole network or for individual devices), with one-click Allow actions and a **Leave Audit · Apply Normal** button.
- **Firewall → Advanced → Rules as loaded** — Read-only view of the live firewall rules currently active in the Linux kernel for verification and troubleshooting.
