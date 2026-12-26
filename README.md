# FoilGateway Network

> **Try it in your browser first:** [Open the Live Interactive Demo](https://ibgeek.me/demo/) · [Walk through First Setup](https://ibgeek.me/demo/?mode=setup) · [Website (ibgeek.me)](https://ibgeek.me/)

Modular firewall (built on Linux nftables, Linux's built-in firewall engine), router, DHCP server (automatically gives devices IP addresses), and DNS server (turns website names into IP addresses) for home and office networks.

![Dashboard with live connection map](docs/images/00-dashboard-map.gif)

Run FoilGateway as a transparent inline firewall bridge behind your existing router, or turn on the optional **Router** (with built-in **DHCP** for automatic IP assignment) and **DNS** (domain name lookup and ad-blocking) modules under **Settings → Modules** to run your entire network edge from one box.

Everything downstream of the LAN port(s) (the cable going to your switch, Wi-Fi, or devices) is protected. Anything upstream of the WAN port (the cable going out to your internet box or router) is not.

[If FoilGateway is useful to you, consider starring the repository on GitHub.](https://github.com/iBgeek/FoilGateway-Network)

## Deployment Modes

Pick the combination that fits your network. You can turn modules on or off at any time without losing your firewall rules:

1. **Gateway Only (Firewall Bridge)** — Sits transparently between your existing router and switch/Wi-Fi. Your existing router keeps handling routing, DHCP, and DNS with no settings changed.
2. **Gateway + DNS Server** — Inline firewall bridge plus built-in DNS filtering. FoilGateway transparently intercepts port 53 name lookups (**Caught** mode) with no changes needed on your existing router.
3. **Gateway + Router + DHCP (ISP or Custom DNS)** — Plugs into your internet box (modem or fiber ONT) to replace your router and run DHCP (automatic IP assignment and static reservations), VLANs (isolated virtual networks), Port Forwards, WireGuard VPN, and CAKE SQM (lag-preventing traffic shaping) while handing out your ISP's DNS or a custom resolver (such as Pi-hole, AdGuard Home, Active Directory DNS, or Quad9) via DHCP Option 6.
4. **All-in-One (Firewall + Router + DHCP + DNS)** — Full network edge with per-device and per-VLAN DNS blocklists, encrypted upstream resolvers (DoT/DoH, which keep website lookups private), DNSSEC validation (checks that website lookup answers were not tampered with), local DNS records, and conditional forwarding.

## Features

### Core Security & Firewall
- **Protection Modes** — Normal, Audit (log what would be blocked before enforcing), Local Network Only, and Block Everything
- **Protection Levels & Hardening** — Normal, FortNox, and Custom presets covering Threat Lists (Spamhaus DROP/DROPv6, abuse.ch Feodo C2), Block All Telemetry (WindowsSpyBlocker, Perflyst Smart TV, NVIDIA), Block Encrypted DNS (port 853)*, Strict Outbound, Block VPN Ports, Block IPv6, Whitelist Expiry, Stronger Device Identity, Deeper Detection, and Remote Desktop controls
- **Geo-Blocking, Whitelist, and Blacklist** — Country-level blocking plus global and per-device allow/block lists
- **Devices & Troubleshooter** — Per-device policy (Trusted, Normal, Local Network Only, Block All), per-device Audit window, live Connections Now, and built-in Troubleshooter
- **Capture Log** — Searchable, filterable history of blocks, alerts, audit events, DHCP activity, and settings changes with plain-language explanations
- **Management Safety** — Always-allowed admin IPv4/IPv6 hosts for the web UI and SSH (both still require sign-in), plus automatic rollback timers on risky network changes

### Router & DHCP Module (Optional)
- **WAN & Multi-WAN** — DHCP, Static IP, PPPoE, IPv6 (DHCPv6-PD or Static), MTU/MAC cloning, and WAN 2 Failover or Load Balance (automatic backup internet)
- **DHCP Server** — Configurable LAN subnet (`/22`–`/26`), lease pool, lease times, DHCP Option 6 DNS control, live lease table, and per-device DHCP reservations
- **VLANs (802.1Q)** — Separate virtual networks (such as Main LAN, IoT, Guest) with an Inter-VLAN Allow/Block matrix and per-VLAN DNS blocklists
- **Port Forwards & UPnP** — TCP/UDP port forwards mapped to named devices, optional UPnP, and NAT Loopback
- **WireGuard VPN** — Built-in WireGuard server with peer management, handshake status, and instant QR codes for mobile/desktop setup
- **QoS / SQM (CAKE)** — Smart Queue Management (CAKE) to eliminate bufferbloat and lag during heavy downloads, nightly Auto-Tune speed measurement, and per-device priority tiers

### DNS Server Module (Optional)
- **Flexible DNS Modes** — **Handed Out** (via DHCP Option 6), **Caught** (transparent port 53 interception), or **Both**
- **Blocklists & Per-Device Control** — Auto-updating hosts, domain, and Adblock-format lists with per-device and per-VLAN overrides plus quick pause timers
- **Encrypted Upstreams & Security** — Plain, DNS over TLS (DoT), and DNS over HTTPS (DoH) encrypted upstreams, DNSSEC validation (verifies DNS answers were not tampered with), Encrypted Only mode, rate limiting, and DNS Rebinding Protection
- **Local Records & Conditional Forwarding** — Local `A`, `AAAA`, and `CNAME` records plus domain/subnet conditional forwarding for private or work networks
- **Query Log & Stats** — Live searchable query log with one-click Allow/Block, cache hit stats, and 24-hour/7-day/30-day charts

### Operations & Maintenance
- **Storage & Backups** — Optional external USB or second internal drive for logs and backups, scheduled daily/weekly backups, and one-click restore
- **Signed Updates** — **Settings → Updates** checks GitHub Releases, verifies Ed25519 signatures and `SHA256SUMS`, installs only when you ask, and automatically rolls back if nobody signs in within 10 minutes

## Requirements

- A Linux machine with at least two network ports (NICs, the Ethernet connections on the machine: WAN and LAN; extra ports supported for additional LANs or Multi-WAN)
- Architecture: `x86_64` or `riscv64`
- `systemd`

## Install

```sh
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```

The installer:

- Detects the architecture and downloads the matching binary, web package, checksums, and signature
- Verifies the publisher's Ed25519 signature (`SHA256SUMS.sig`) on `SHA256SUMS` and checks every file against it — installing nothing if either check fails (requires OpenSSL 3, standard on current Debian, Ubuntu, and Armbian, or an existing FoilGateway install)
- Installs the service (or upgrades in place if FoilGateway is already installed)
- Preserves existing settings on a re-run

Then open `https://<box>:8443` and complete the First Setup wizard in your browser.

Release assets (also attached to each [GitHub Release](https://github.com/iBgeek/FoilGateway-Network/releases)): `foilgw-riscv64`, `foilgw-x86_64`, `foilgw-web.tar.gz`, `install.sh`, `SHA256SUMS`, `SHA256SUMS.sig`, `FoilGateway-Manual.html`.

To verify a download manually: `openssl pkeyutl -verify -pubin -inkey release-signing.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig`, then `sha256sum -c SHA256SUMS --ignore-missing`. The public key is [`keys/release-signing.pub`](keys/release-signing.pub) in this repository.

## Update

Open **Settings → Updates**:

- **Check Now** — Checks GitHub Releases immediately (FoilGateway also checks automatically after startup and once per hour).
- **Install Update** — Downloads the matching binary and web package, verifies the Ed25519 signature and `SHA256SUMS`, installs, and restarts. Unsigned or invalid releases are refused. Updates never install automatically.
- **Roll Back To Previous Version** — Restores the previous version saved before the last update.

After **Install Update**, sign in within 10 minutes. If nobody signs in by then (for example if the new build cannot start), FoilGateway automatically restores the previous version.

**If the built-in updater cannot complete, re-running the install command above also upgrades in place while keeping your settings.**

## Manual

[FoilGateway-Manual.html](https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/FoilGateway-Manual.html) (included on every release)

The standalone manual includes step-by-step setup guides for every Firewall / Router / DNS / DHCP combination and matches the built-in **Settings → Help** pages. Use **Download Manual** on **Settings → About** for an offline copy.

## Build From Source

Requires Rust (stable) and a C compiler. From a fresh clone:

```sh
cargo build --release
```

The binary is `target/release/foilgw`. The service unit is embedded from `scripts/install.sh` at build time, and the release signing public key from `keys/release-signing.pub` when present. Run `cargo test` for unit tests.

## Screenshots

Example data shown for illustration.

### Core Security & Firewall

<table>
<tr><td align="center" width="100%"><b>Firewall → Status</b> — Active protection mode, hardening state, network health, and gateway-opened ports<br><img src="docs/images/01-firewall-status.png" alt="Firewall Status"></td></tr>
<tr><td align="center" width="100%"><b>Firewall → Protection Mode</b> — Switch between Normal, Audit, Local Network Only, and Block Everything<br><img src="docs/images/02-protection-mode.png" alt="Protection Mode"></td></tr>
<tr><td align="center" width="100%"><b>Firewall → Change Preview</b> — Side-by-side confirmation before applying protection changes<br><img src="docs/images/03-protection-preview.png" alt="Protection change preview"></td></tr>
<tr><td align="center" width="100%"><b>Firewall → Hardening</b> — Recently blocked telemetry, allowed exceptions, and downloaded threat lists<br><img src="docs/images/08-firewall-hardening.png" alt="Firewall Hardening"></td></tr>
</table>

### Devices & Capture Log

<table>
<tr><td align="center" width="100%"><b>Devices → All Devices</b> — Known devices with policy badges, VLAN, QoS, telemetry, and per-device DNS blocklists<br><img src="docs/images/04-devices.png" alt="Devices"></td></tr>
<tr><td align="center" width="100%"><b>Devices → Device Detail & DHCP Reservation</b> — Per-device fixed IP reservation, VLAN, QoS priority, and pause/audit controls<br><img src="docs/images/09-device-detail.png" alt="Device detail"></td></tr>
<tr><td align="center" width="100%"><b>Capture Log</b> — Searchable event log of blocks, alerts, audit rows, DHCP, and settings changes<br><img src="docs/images/05-capture-log.png" alt="Capture Log"></td></tr>
</table>

### Router Module

<table>
<tr><td align="center" width="100%"><b>Router → Overview</b> — WAN status, DHCP lease count, tracked connections, live throughput with SQM limits, and port links<br><img src="docs/images/13-router-overview.png" alt="Router Overview"></td></tr>
<tr><td align="center" width="100%"><b>Router → WAN</b> — DHCP, Static IP, PPPoE, IPv6 prefix delegation, and Multi-WAN Failover / Load Balance<br><img src="docs/images/14-router-wan.png" alt="Router WAN"></td></tr>
<tr><td align="center" width="100%"><b>Router → DHCP</b> — LAN subnet, DHCP pool, lease time, dedicated DNS listener address, and active leases<br><img src="docs/images/15-router-dhcp.png" alt="Router DHCP"></td></tr>
<tr><td align="center" width="100%"><b>Router → VLANs</b> — 802.1Q subnets, Inter-VLAN Allow/Block rules, and per-VLAN DNS blocklists<br><img src="docs/images/16-router-vlans.png" alt="Router VLANs"></td></tr>
<tr><td align="center" width="100%"><b>Router → Port Forwards</b> — TCP/UDP port forwards to named devices, UPnP, and NAT Loopback<br><img src="docs/images/17-router-port-forwards.png" alt="Router Port Forwards"></td></tr>
<tr><td align="center" width="100%"><b>Router → VPN</b> — Built-in WireGuard server, peer handshake status, and QR code setup<br><img src="docs/images/18-router-vpn.png" alt="Router VPN"></td></tr>
<tr><td align="center" width="100%"><b>Router → QoS</b> — Smart Queue Management (SQM), nightly Auto-Tune, and traffic priority tiers<br><img src="docs/images/19-router-qos.png" alt="Router QoS"></td></tr>
</table>

### DNS Module

<table>
<tr><td align="center" width="100%"><b>DNS → Overview</b> — Query volume, block share, cache hit rate, queries-over-time chart, top blocked domains, and top clients<br><img src="docs/images/20-dns-overview.png" alt="DNS Overview"></td></tr>
<tr><td align="center" width="100%"><b>DNS → Query Log</b> — Live searchable DNS query log with Cached / Allowed / Blocked status and one-click Allow/Block<br><img src="docs/images/21-dns-query-log.png" alt="DNS Query Log"></td></tr>
<tr><td align="center" width="100%"><b>DNS → Blocklists</b> — Auto-updating hosts, domain, and Adblock lists plus custom blocklist URLs<br><img src="docs/images/22-dns-blocklists.png" alt="DNS Blocklists"></td></tr>
<tr><td align="center" width="100%"><b>DNS → Upstreams</b> — Plain, DNS over TLS, and DNS over HTTPS resolvers with DNSSEC and Encrypted Only controls<br><img src="docs/images/23-dns-upstreams.png" alt="DNS Upstreams"></td></tr>
<tr><td align="center" width="100%"><b>DNS → Local Records</b> — Local A, AAAA, and CNAME records plus Conditional Forwarding for private domains<br><img src="docs/images/24-dns-local-records.png" alt="DNS Local Records"></td></tr>
<tr><td align="center" width="100%"><b>DNS → DNS Settings</b> — DNS mode, cache size and flush, rate limiting, log retention, port 853 blocking, and DNS Rebinding Protection<br><img src="docs/images/25-dns-settings.png" alt="DNS Settings"></td></tr>
</table>

### Settings & Modules

<table>
<tr><td align="center" width="100%"><b>Settings → Modules</b> — Enable or disable Router and DNS modules independently without changing firewall rules<br><img src="docs/images/11-settings-modules.png" alt="Settings Modules"></td></tr>
<tr><td align="center" width="100%"><b>Settings → Network & Access</b> — WAN / WAN 2 / LAN port roles, gateway address, speed test, SSH/UI access, and Management Safety<br><img src="docs/images/10-settings-network.png" alt="Settings Network and Access"></td></tr>
<tr><td align="center" width="100%"><b>Settings → Storage and Backups</b> — External drive storage, scheduled backups, and one-click restore<br><img src="docs/images/12-settings-storage.png" alt="Settings Storage and Backups"></td></tr>
<tr><td align="center" width="100%"><b>Settings → Updates</b> — Signed GitHub Release checks, manual Install Update, and automatic rollback<br><img src="docs/images/06-settings-updates.png" alt="Settings Updates"></td></tr>
<tr><td align="center" width="100%"><b>Settings → About</b> — Product version, architecture, Download Manual button, and license<br><img src="docs/images/07-settings-about.png" alt="Settings About"></td></tr>
</table>

## Support

- Questions, setup help, and bug reports: [GitHub Discussions](https://github.com/iBgeek/FoilGateway-Network/discussions/1)
- FoilGateway is free for personal use. Optional tips: [Ko-fi](https://ko-fi.com/ibgeek)

\* Block Encrypted DNS stops DNS over TLS on port 853. It is Off by default and in the Normal protection level, and On in FortNox. While it is On, devices set to require DNS over TLS cannot look up names. Change it under **Firewall → Hardening** or **DNS → DNS Settings**.

## Software License

Copyright (C) 2026 iBGeek

Permission is granted to anyone to use, copy, modify, and share this software and its source, free of charge, for personal, educational, or other non-commercial purposes, subject to the conditions in [LICENSE](LICENSE).

You may not sell this software, offer it as a paid product or paid hosted service, or use it as part of a commercial product or service, without a separate commercial license from iBGeek. Interested in commercial use? Reach out anytime at [tony@ibgeek.me](mailto:tony@ibgeek.me).

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND. See [LICENSE](LICENSE) for the full text.
