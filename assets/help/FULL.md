# Getting Started

FoilGateway sits on the network cable between your internet connection and your devices. It checks traffic going in and out, blocks known threats and tracking, and can also replace your home router and run your local DNS (the phonebook that turns website names into IP addresses).

## Before You Start

Install FoilGateway on a supported Linux device with at least two Ethernet ports (one for the internet or router side, and one for your home devices).

If FoilGateway is not installed yet, run the installer on the Linux device as root:

```
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```

After installation finishes, plug in the cables for the setup you want below and open FoilGateway in a web browser.

## Pick Your Setup

Choose the guide that matches how you want to wire your network:

- **Gateway Only** — Keep your existing router and DNS. FoilGateway sits between your router and your switch as an inline Layer 2 bridge (a transparent connection that filters traffic without changing IP addresses). See **Setup: Gateway Only**.
- **Gateway + DNS** — Keep your existing router, and let FoilGateway also answer DNS lookups and block ads and trackers across your network. See **Setup: Gateway + DNS**.
- **Router + DHCP (ISP DNS)** — Replace your home router with FoilGateway, including DHCP (automatically gives devices IP addresses), while using your internet provider's DNS servers. See **Setup: Router + DHCP (ISP DNS)**.
- **Router + DHCP (Custom DNS)** — Replace your home router with FoilGateway and point devices to a DNS server you choose (such as Cloudflare, Quad9, or an existing Pi-hole). See **Setup: Router + DHCP (Custom DNS)**.
- **All-in-One (Router + DHCP + DNS)** — Replace your home router and run FoilGateway's built-in DNS blocker on the same box. See **Setup: All-in-One**.
- **External DHCP Server** — Use FoilGateway as your gateway or router while another server (such as Windows Server or a dedicated DHCP appliance) hands out IP addresses. See **Setup: External DHCP**.

You can switch between setups later without reinstalling. See **Changing Your Setup Later**.

## First-Time Sign-In and Setup Wizard

1. Connect a computer to the same network as FoilGateway, or directly to its LAN port (the cable going to your switch, Wi-Fi, or devices).
2. Open a web browser and go to `https://foilgateway.local:8443`.
   - If your computer does not resolve `.local` names, try the IP address your router gave FoilGateway, or the built-in fallback addresses `https://192.168.30.1:8443` (when no router is handing out addresses) or `https://169.254.42.1:8443`.
3. Your browser will show a security warning the first time because FoilGateway creates its own local HTTPS certificate. Click **Advanced** and continue to the page. You can install FoilGateway's local certificate later under **Settings → Network → Certificates** (Classic v2: **Settings → Certificates**) so your browser trusts it without a warning.
4. Follow the Setup Wizard:
   - **Welcome** — Review what the wizard will configure.
   - **Admin account** — Create your administrator username and password (10 or more characters).
   - **Mode** — Choose where FoilGateway is wired: **Between Router and Switch** to keep your current router, or **Between Internet and Switch** to plug FoilGateway straight into your modem / fiber box (ONT).
   - **Ports** — Pick the physical ports for **WAN** (the cable going out to your internet/router) and **LAN** (the cable going to your switch, Wi-Fi, or devices).
   - **Settings port** — Keep the default `8443` unless you need a different HTTPS port.
   - **Safety** — Add at least one **safety computer** (an IP address that can always reach this sign-in page, even if a firewall change goes wrong).
   - **Review** — Check your choices and apply.

## Navigating FoilGateway (New v3 and Classic v2)

FoilGateway ships with two interface layouts. You can switch between them anytime under **Settings → System → View** (Classic v2: **Settings → View**) without changing any network rules:

- **New v3 Layout (default)** — Slim top status strip with live protection status, **Find** (`Ctrl+K`), **Notices**, and **Help** drawer; top-level **Updates** in the left sidebar; grouped tabs across the top of **Firewall** (`Overview`, `Protection`, `Telemetry`, `Lists`, `Countries`, `Advanced`) and **Settings** (`Network`, `Security`, `System`, `People`, `Help & About`).
- **Classic v2 Layout** — Original sidebar with all Firewall and Settings sub-pages listed directly underneath the active section.

Throughout this Help guide, menu paths show the default **New v3** path first (and note **Classic v2** where the path differs).

## Safe-Apply Countdown

Changes that could cut off your browser — such as changing ports, firewall modes, SSH (secure remote command-line access), or switching to Router mode — use a **Safe-Apply** countdown (60 seconds by default, or 3 minutes for the Router switch-over). If your browser cannot confirm the change before the timer runs out, FoilGateway automatically puts the previous working settings back.


# Setup: Gateway Only

Use this setup when you want to keep your existing router and DNS server, and place FoilGateway invisibly between your router and your switch (or Wi-Fi access point) as an inline bridge (a transparent connection that filters traffic without changing IP addresses).

## Wiring

`Modem / Fiber Box (ONT)` → `Your Existing Router` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP / Devices`

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**).
   - On **Mode**, pick **Between Router and Switch**.
   - On **Ports**, choose the ports for **WAN** (the cable going out to your existing router) and **LAN** (the cable going to your switch, Wi-Fi, or devices).
   - On **Safety**, confirm your management computer's IP address is listed so you can never lock yourself out.
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**) and confirm both **Router** and **DNS** are **Off**.
3. Open **Firewall → Protection → Mode** (Classic v2: **Firewall → Protection Mode**) and choose **Audit** (logs what would be blocked without blocking it) for your first day, or choose **Normal** to start protecting immediately.
4. Open **Dashboard** and verify **Traffic Path** shows **In path** (or **Path: Active** in the sidebar) and **Devices** lists your network devices.
5. If you started in **Audit** mode, check **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**) after 24 hours. Allow any legitimate traffic you want to keep, then switch **Protection Mode** to **Normal** (or click **Leave Audit · Apply Normal**).
6. Open **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**) and confirm your **Management safety** computer list is saved.

## What Works in This Setup

- Per-device firewall policies, **Threat Lists**, **Block All Telemetry**, **Geo-Blocking**, **Port Rules**, **Capture Log**, **Automatic Config Snapshots**, and **System Health / Self-Heal**.
- Because the **DNS** module is off, FoilGateway learns domain names passively from unencrypted DNS traffic passing through the bridge (UDP/TCP port 53). To block ads and trackers by domain name directly, turn on the **DNS** module (see **Setup: Gateway + DNS**).


# Setup: Gateway + DNS

Use this setup when you want to keep your existing router to handle NAT (shares one internet connection among your devices) and DHCP (automatically gives devices IP addresses) while FoilGateway filters traffic AND acts as your network's DNS server for ad, tracker, and domain blocking.

## Wiring

`Modem / Fiber Box (ONT)` → `Your Existing Router` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP / Devices`

## Step-by-Step

1. Complete the **Gateway Only** setup first so FoilGateway is in the traffic path.
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**) and click the switch next to **DNS** to turn it **On**.
3. Wait a few seconds for the **DNS** item to appear in the left sidebar.
4. Open **DNS → Upstreams** and choose where FoilGateway sends allowed lookups (such as **Cloudflare**, **Quad9**, **Google**, or custom encrypted DNS-over-TLS / DNS-over-HTTPS servers).
5. Open **DNS → Blocklists** and enable the blocklists you want (or click **Add Starter Set (StevenBlack, OISD Small)** if no lists are added yet). Click **Update All** to download them.
6. Open **DNS → Local Records** if you want local hostnames (for example `nas.home` pointing to `192.168.1.50`).
7. Check how devices reach FoilGateway DNS:
   - While **Router** is **Off**, FoilGateway automatically catches plain DNS lookups on port 53 as they cross the bridge (a transparent connection that filters traffic without changing IP addresses). This is **Caught** mode on **DNS → DNS Settings**, and it works even for devices with hard-coded DNS. You do not have to change your router's DHCP settings.
   - To prevent browsers and phones from bypassing FoilGateway with encrypted DNS, leave **Block Encrypted DNS (Port 853)** **On** under **DNS → DNS Settings**, and disable browser DNS-over-HTTPS if desired (steps are listed on the right side of **DNS → DNS Settings**).
8. Open **DNS → Overview** and confirm **DNS Service** shows **Running** and queries are appearing.
9. If anything you use stops loading, check **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**), which lists traffic from **Audit** (logs what would be blocked without blocking it), or check **DNS → Query Log**, and click **Allow** next to any domain you want to permit.


# Setup: Router + DHCP (ISP DNS)

Use this setup when you want FoilGateway to replace your existing home router, providing NAT (shares one internet connection among your devices) and DHCP (automatically gives devices IP addresses), while keeping your internet provider's DNS servers.

## Wiring

`Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP (in AP or Bridge Mode) / Devices`

If you have a separate Wi-Fi router, switch it to **Access Point (AP) mode** or **Bridge mode** (passes traffic through without acting as a router) so only FoilGateway is acting as the router and DHCP server.

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**).
   - On **Mode**, pick **Between Internet and Switch**.
   - On **Ports**, choose the ports for **WAN** (the cable going out to your internet/router) and **LAN** (the cable going to your switch, Wi-Fi, or devices).
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**).
3. Make sure **DNS** is **Off**, then click the switch next to **Router** to start the 5-step **Turn On Router** wizard:
   - **Check** — Verifies your WAN port, LAN port, whether another router is still answering, address clashes, and your Management safety computers. Nothing changes yet.
   - **WAN** — Pick your internet connection type (**DHCP** for most cable/fiber modems, **Static IP**, or **PPPoE** with username/password for DSL or some fiber providers) and IPv6 mode (**DHCPv6-PD**, **Static**, or **Off**).
   - **DHCP** — Review the LAN IP (for example `192.168.1.1`), subnet (`/24`), DHCP address range, and lease time. Because the **DNS** module is off, DHCP will hand out your ISP's DNS servers automatically.
   - **Review** — Verify all settings and note the new gateway address shown (`https://<LAN-IP>:8443`).
   - **Switch Over** — Click **Switch Over Now**.
4. Devices will briefly reconnect (up to a minute) to receive new DHCP leases. Open the new gateway address if prompted and click **Keep Router Setup** within the 3-minute countdown. If you do not click it, FoilGateway reverts to bridge mode automatically.
5. Open **Router → Overview** and confirm **WAN** shows **Up** and **DHCP Leases** is handing out addresses.
6. To give any device a permanent LAN IP, open **Devices**, select the device, and tick **Reserve `<IP>` for this device**.
7. Open **Firewall → Protection → Mode** (Classic v2: **Firewall → Protection Mode**) and choose **Normal** (or **Audit** first, which logs what would be blocked without blocking it).


# Setup: Router + DHCP (Custom DNS)

Use this setup when you want FoilGateway to act as your router with DHCP (automatically gives devices IP addresses), and hand out specific DNS servers of your choice (such as Quad9, Cloudflare, NextDNS, or a local Pi-hole / AdGuard Home server) instead of your ISP's DNS.

## Wiring

`Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP (in AP Mode) / Devices`

## Step-by-Step

1. Complete **Setup: Router + DHCP (ISP DNS)** first so FoilGateway is routing and handing out DHCP leases with the **DNS** module **Off**.
2. Open **Router → DHCP**.
3. Under **DNS servers given to devices**, switch from **From ISP** to **Custom**.
4. Enter one or two DNS server IP addresses (for example `9.9.9.9` and `149.112.112.112`, or the LAN IP of your own DNS server).
5. Click **Save**.
6. Wait for devices to renew their DHCP lease (or toggle Wi-Fi off and on on one test device) and verify it receives the new DNS server.
7. Open **Firewall → Protection → Hardening** (Classic v2: **Firewall → Hardening**) and decide whether to enable **Block Encrypted DNS (Port 853)** if you want to keep devices from bypassing your chosen DNS server via DNS over TLS.
8. Check **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**) if you are running in **Audit** (logs what would be blocked without blocking it), then switch to **Normal** when ready.


# Setup: All-in-One

Use this setup when you want FoilGateway to do everything on one box: router with NAT (shares one internet connection among your devices), DHCP (automatically gives devices IP addresses), firewall, and built-in DNS ad/tracker blocker.

## Wiring

`Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP (in AP Mode) / Devices`

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**) with **Mode** set to **Between Internet and Switch**.
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**).
3. Click the switch next to **DNS** to turn it **On** first.
4. Click the switch next to **Router** to run the 5-step **Turn On Router** wizard:
   - **Check** — Confirm WAN port, LAN port, no address clash, and Management safety computer.
   - **WAN** — Choose **DHCP**, **Static IP**, or **PPPoE**, plus IPv6 preference.
   - **DHCP** — Review LAN IP, subnet, DHCP range, and **DNS IP** (defaults to the router's own LAN IP so DHCP hands FoilGateway DNS to every device).
   - **Review** — Verify the summary and new gateway URL.
   - **Switch Over** — Click **Switch Over Now**, then click **Keep Router Setup** within 3 minutes.
5. Open **DNS → Upstreams** and pick your upstream DNS providers (encrypted DoT/DoH or plain DNS).
6. Open **DNS → Blocklists**, enable your blocklists (or click **Add Starter Set (StevenBlack, OISD Small)**), and click **Update All**.
7. Open **DNS → Local Records** to add any local hostnames (like `printer.home` or `nas.home`).
8. Open **DNS → DNS Settings** and confirm **How Devices Use FoilGateway DNS** is set to **Handed out by DHCP** (or **Caught** if you also want FoilGateway to intercept hard-coded port 53 lookups).
9. Open **Router → Overview** and **DNS → Overview** to confirm WAN is **Up**, DHCP leases are active, and DNS is **Running**.
10. Open **Firewall → Protection → Mode** (Classic v2: **Firewall → Protection Mode**) and select **Normal**, or start with **Audit** (logs what would be blocked without blocking it) and review **Firewall → Advanced → Audit** before switching to **Normal**.


# Setup: External DHCP

Use this setup when another device on your network provides DHCP (automatically gives devices IP addresses), such as Windows Server, a dedicated address server, or a managed switch, and you want FoilGateway to filter traffic (and optionally serve DNS) without conflicting DHCP servers.

## Wiring

- **Bridge mode (keeping existing router; a transparent connection that filters traffic without changing IP addresses):** `Router` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / External DHCP Server / Devices`
- **Router mode (FoilGateway is the gateway and provides NAT, which shares one internet connection among your devices; external server does DHCP):** `Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / External DHCP Server / Devices`

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**).
2. If you are keeping your existing router, leave **Router** **Off** in **Settings → System → Modules** (Classic v2: **Settings → Modules**). Your external DHCP server continues handing out leases through the bridge unchanged.
3. If you want FoilGateway to filter DNS too, turn **DNS** **On** under **Settings → System → Modules**:
   - In bridge mode (**Router** off), FoilGateway automatically catches port 53 DNS lookups in transit (**Caught** mode). You can also set **DHCP Option 6 (DNS Server)** on your external DHCP server to FoilGateway's IP address so devices talk to it directly.
   - Make sure your external DHCP server's **Option 3 (Default Gateway)** points to your router's IP (or FoilGateway's LAN IP if FoilGateway is your router).
4. Keep **only one DHCP server** active per LAN subnet or VLAN. Two DHCP servers on the same subnet cause duplicate IP addresses and dropped connections.
5. Open **Devices** and confirm FoilGateway sees all devices and their IPs correctly.


# Changing Your Setup Later

You can turn **Router** or **DNS** on or off, swap physical ports, or change your network layout anytime without wiping FoilGateway.

## Before You Change Anything

1. Download a backup of your current settings: open **Settings → System → Setup** (Classic v2: **Settings → Setup**), optionally enter a passphrase (8+ characters) to encrypt it, and click **Download Backup**.
2. Check **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**) and make sure your current computer's IP is listed under **Management safety** so you can always get back in.
3. Note that FoilGateway also saves an **Automatic Config Snapshot** before important changes under **Settings → Security → Storage & Backups** (Classic v2: **Settings → Storage and Backups**).

## Turning Modules On or Off

Open **Settings → System → Modules** (Classic v2: **Settings → Modules**):

- **Turn Router On** — Click the switch next to **Router** to run the 5-step **Turn On Router** wizard (protected by a 3-minute rollback countdown).
- **Turn Router Off** — Click the switch next to **Router** to return to inline bridge mode (a transparent connection that filters traffic without changing IP addresses). Reconnect your previous router before switching if you still need routing and DHCP (automatically gives devices IP addresses).
- **Turn DNS On or Off** — Click the switch next to **DNS**. Your blocklists, upstreams, and local records are preserved if you turn it off and back on later. Turning DNS off never changes your firewall rules.

## Changing Ports or Re-Running the Wizard

- To change which physical Ethernet port is **WAN** (the cable going out to your internet/router) or **LAN** (the cable going to your switch, Wi-Fi, or devices), open **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**).
- To step through ports, management port, and safety computers again without touching admin accounts, open **Settings → System → Setup** (Classic v2: **Settings → Setup**) and click **Run Setup Again**.


# Dashboard, Devices & Capture Log

## Dashboard

The **Dashboard** gives you a live overview of your network without needing to refresh the page (live status streams automatically).

- **Top Status Bar (New v3)** — Shows your live protection state (**Live · Protected**, **Audit Mode** (logs what would be blocked without blocking it), or **Action Needed**), **Find** (`Ctrl+K`) to jump to any page, device, or setting, **Notices** (warnings and reminders), **Help** (slide-out manual), and an **Update** pill when a new version is ready.
- **System Health Card** — Shows your overall health score (`0–100%`) and quick links to **Telemetry**, **Updates**, **Health Checks** (expands every individual check), **Run Self-Heal** (runs automatic checks and repairs common gateway issues), and your **Dual-WAN** status pill when Dual-WAN is enabled.
- **Status Cards** — Shows **Mode**, **Traffic Path**, **WAN** / **LAN** live speeds, **Countries Now**, **Devices** online, **CPU**, **CPU Temp**, **Disk**, **Memory**, and **Blocked Today**. You can choose which cards appear under **Settings → System → View** (Classic v2: **Settings → View**).
- **Alerts** — Flags new devices, new ports, and suspicious or blocked activity. Filter by category, search by text, or clear handled alerts.
- **Connections** — Live table of active connections with device, remote address, protocol, country, and bytes transferred.
- **Map** — Live world map of active connections. Switch between **Traffic Only** and **Blocked Connection Attempts**, pause motion, or expand to **Full Screen**.

## Devices

Open **Devices** in the sidebar to see every device FoilGateway has discovered on your network.

Click any device to inspect and control it:

- **Name & Type** — Rename the device so alerts and logs are easy to read.
- **Policy** — Pick one of four policies for that device:
  - **Normal** — Everyday protection: blocks inbound threats and applies your global firewall rules.
  - **Trusted** — Skips strict outbound and telemetry restrictions (still protected by Threat Lists and global port blocks where noted).
  - **Local Only** — Can talk to devices on your home network, but cannot reach the internet. Useful for local-only cameras, printers, or smart plugs.
  - **Block All** — Stops all network traffic to and from the device (except any site you explicitly add to its Always Allowed list).
- **Always Block / Always Allow** — Add specific websites or IP addresses just for this device.
- **DHCP Reservation** (when Router is on) — Uses DHCP (automatically gives devices IP addresses): tick **Reserve `<IP>` for this device** to keep its LAN IP permanent.
- **Audit This Device** — Temporarily log what would be blocked for just this device without blocking it.
- **What's Blocked for It** — Opens **Devices → Troubleshooter** pre-filtered to this device so you can see recent blocks and allow a needed site or port in one click.

To review what would be blocked across the whole network during **Audit** mode, open **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**).

## Capture Log

Open **Capture Log** in the sidebar to inspect live and historical firewall events (blocked connections, alerts, new devices, and system changes).

- Filter by event type, device, search text, or date range.
- Export the full log or a date range under **Settings → Security → Capture Log** (Classic v2: **Settings → Capture Log**), where you can also set how many days of logs to keep.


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


# Ports

Copyright (C) 2026 iBGeek

## What Ports Control

**Ports** controls whether connections on a specific TCP or UDP port are allowed into or out of your devices across the gateway.

- **Incoming** - A connection started from the internet / WAN side toward a device behind FoilGateway.
- **Outgoing** - A connection started by a device behind FoilGateway toward the internet / WAN side.
- Unset ports default to **Block Incoming**.
- A device's own port setting overrides the **Global** setting.
- In **Local Network Only** or **Block Everything** mode, all traffic is blocked regardless of port settings.

## Global and Per Device

- **Ports → Global** - Sets one rule for all devices on each port. Shows if any individual devices override that port.
- **Ports → Per Device** - Sets rules for one device at a time. Filter by **All**, **With Own**, or **Same as Global**. Choose **Same as Global** to clear a device override.

## Choices

- **Allow** - Open both ways (incoming and outgoing).
- **Block Incoming** - Blocks connections started from outside; your devices can still connect out.
- **Block Outgoing** - Blocks your devices from starting connections out; incoming stays open.
- **Block Both** - Closed in both directions.

To add a port not shown in the list, click **Add a Port by Hand**, enter the protocol (`TCP` or `UDP`), port number, and choice, then save. Custom ports can be removed at any time.

## Remote Desktop (TCP 3389)

- **Normal** blocks Remote Desktop from outside and allows it behind the LAN port.
- **FortNox** (the strictest protection level) also blocks Remote Desktop from your devices toward the WAN side and between devices on different gateway ports.
- To allow Remote Desktop for one device, open **Ports → Per Device**, select the device, and set **TCP 3389**.

## Risky Ports and Alerts

Known risky ports display a warning note. When a new port appears in traffic, the Dashboard can raise an alert with a direct link to **Ports** or **Troubleshooter**.


# Router & DHCP

Turn on the **Router** module under **Settings → System → Modules** (Classic v2: **Settings → Modules**) when you want FoilGateway to replace your existing home router. It provides NAT (sharing one internet IP with your home devices), DHCP (handing out LAN IP addresses automatically), VLANs, Port Forwards, WireGuard VPN, QoS/SQM traffic shaping, and Dual-WAN failover.

## Overview

Open **Router → Overview** to see:

- **WAN** status (**Up**, **Failover**, **Connecting**, or **Down**) and **WAN IP** (including **CGNAT** or **Double NAT** indicators if your upstream connection is behind another router or carrier NAT).
- **DHCP Leases** count, live tracked **Connections**, and live **Download** / **Upload** speeds.
- **Ports** tiles showing link speed and live traffic per physical Ethernet port.
- **WAN** summary details and recent **WAN Events**.

## WAN & IPv6

Open **Router → WAN** to configure your primary internet connection:

- **Connection type** — Choose **DHCP** (most cable and fiber modems), **Static IP** (enter Address, Subnet mask, and Gateway from your ISP), or **PPPoE** (enter ISP Username and Password; requires `pppd` on the gateway).
- **MTU** — Leave at the default unless your ISP specifies a custom MTU.
- **MAC address clone (optional)** — Available on **DHCP** WAN if your ISP locks service to your previous router's MAC address.
- **WAN IPv6** — Choose **DHCPv6-PD** (prefix delegation `/56`, `/60`, or `/64`), **Static** (IPv6 address and gateway), or **Off**.

## Dual-WAN Failover

Open **Router → Dual-WAN** for continuous health checks, automatic failover, automatic failback, and manual switching between your primary and backup internet lines:

- **Dual-WAN Status** — Shows whether failover is **On**, which connection is active (**Primary WAN** or **Backup WAN**), whether each line is answering health checks, **Failovers so far**, and timestamps for **Last switch** and **Last health check**.
- **Switch Active WAN** — Click **Use Primary WAN**, **Use Backup WAN**, or **Automatic** anytime to test your backup line or hand control back to automatic failover.
- **Dual-WAN Settings** — Enable failover, choose the **Backup WAN port** and connection type (**DHCP** or **Static IP**), set **Health check targets (host:port)** (for example `1.1.1.1:53, 9.9.9.9:53`), configure **Check every (seconds, 2 to 60)**, **Failed checks before failover (1 to 20)**, **Good checks before moving back (1 to 30)**, and toggle **Move back to the primary WAN by itself when it recovers**.

## DHCP & Reservations

Open **Router → DHCP** to configure your home network addressing:

- Set **LAN IP**, **Subnet** (`/22` through `/26`), **DHCP range start**, **DHCP range end**, and **Lease time** (1 hour to 1 week).
- **DNS servers** — When the **DNS** module is on, FoilGateway hands out its own LAN IP by default (or another IP on the subnet). When the **DNS** module is off, choose **From ISP** or **Custom** DNS servers.
- **DHCP Leases** — Lists active leases with device name, MAC address, IP, and lease time remaining. To reserve a permanent IP for a device, open **Devices**, select the device, and tick **Reserve `<IP>` for this device**.

## VLANs (Separate Virtual Networks)

Open **Router → VLANs** to isolate groups of devices (such as IoT smart-home devices or guests) from your main computers. Your network switch must support **802.1Q VLAN tagging** to carry multiple VLANs over one cable.

- Click **Add VLAN** and enter a **Name**, **Tag (2 to 4094)**, **Subnet** (for example `192.168.20.0/24`), and **DHCP range start / end**.
- **Inter-VLAN Rules** — Click **Edit Rules** to set whether each VLAN is **Allowed** or **Blocked** from starting connections to another VLAN or to **WAN**. New VLANs start **Blocked** to other VLANs, **Allowed** from your main LAN, and **Allowed** to WAN.
- **DNS Filtering By VLAN** — When the **DNS** module is on, choose whether each VLAN uses **Every list that's on** or **Only these lists**.

## Port Forwards, UPnP & NAT Loopback

Open **Router → Port Forwards** to forward incoming internet traffic to a device on your LAN (for example, a game server or self-hosted service):

- Under **Add a port forward**, enter **Name**, **Protocol** (**TCP**, **UDP**, or **Both**), **External Port**, pick the target **Device**, enter **Internal Port**, and click **Add**.
- **UPnP** — Lets games and apps open ports automatically. **Off** is safer. When **On**, active UPnP mappings appear in the table with a **Close** button.
- **NAT Loopback** — Lets LAN devices reach your own port-forwarded services using your public WAN IP address.

## WireGuard VPN

Open **Router → VPN** to securely connect to your home network from your phone or laptop while away:

1. Toggle **WireGuard** **On**, review **Listen port** (default UDP port shown) and **Tunnel subnet**, and click **Save**.
2. Under **WireGuard Peers**, click **Add Peer**.
3. Enter a peer **Name** (for example `Phone` or `Laptop`), choose **Allowed IPs** (**Everything** to route all internet + LAN traffic through home, or **Trusted only** for trusted home access), and click **Add Peer**.
4. Scan the QR code with the **WireGuard** app on your phone or tablet, or click **Download Config** for a computer. You can display a peer's QR code again anytime with **Show QR**, or revoke access with **Remove**.

## QoS & SQM (Traffic Shaping)

Open **Router → QoS** to keep video calls and gaming smooth even when someone starts a large download or upload:

- Click **Set Up SQM For Me** to run a 20-second speed measurement and automatically tune SQM (Smart Queue Management) limits just below your real line speed.
- Once set up, you can adjust **Download** and **Upload** limits (`Mb/s`) or toggle **Auto-tune** manually.
- **QoS Priorities** — Calls and video meetings (**Highest**), games (**High**), general traffic (**Normal**), big downloads and updates (**Low**). You can also set per-device priority on each device's card under **Devices**.
- Note: SQM requires Linux kernel traffic-shaping modules (`CAKE` or `HTB/TBF + fq_codel`). If the host kernel lacks them, FoilGateway shows a notice and your network continues running normally without SQM.


# DNS Server

Turn on the **DNS** module under **Settings → System → Modules** (Classic v2: **Settings → Modules**) to make FoilGateway your network's DNS server — answering website name lookups, caching answers for speed, and blocking ads, trackers, and malicious domains across every device.

## Overview

Open **DNS → Overview** to see:

- **DNS Service** status (**Running**, **Paused**, **Starting**, **Conflict**, or **Error**), total **Queries**, **Blocked** count, **Blocked Share**, **Answered From Cache** percentage and average reply time, and **Domains On Lists**.
- Charts and tables for **Queries Over Time**, **Top Domains**, **Top Blocked Domains**, and **Top Clients**.
- **Pause Blocking** (top right) — Temporarily pause all DNS blocking for **15 Min**, **1 Hour**, or **Until I Resume**. While paused, a banner at the top lets you click **Resume Now** at any time.

## Query Log

Open **DNS → Query Log** to watch live DNS lookups from every device:

- Search by domain or device name, filter by a specific device, filter by result (**All**, **Allowed**, **Blocked**, **Cached**), or switch between **Live** and **Paused**.
- Click **Allow** on any blocked domain to add it to the Firewall **Whitelist**, or **Block** on any allowed domain to add it to the **Blacklist**.
- The log keeps history for the number of days set under **DNS → DNS Settings** (1, 7, or 30 days).

## Blocklists

Open **DNS → Blocklists** to manage domain blocklists:

- If you have no lists yet, click **Add Starter Set (StevenBlack, OISD Small)** for a reliable, low-breakage baseline.
- To add another list, paste its `https://` URL (hosts file, plain domain list, or Adblock format), add an optional name, and click **Add List**.
- Click **Update** on a single list or **Update All** to refresh lists immediately, **Turn off** / **Turn on** to toggle a list without deleting it, or **Remove** to delete it.

## Upstreams

Open **DNS → Upstreams** to choose which upstream DNS servers FoilGateway queries for allowed domains:

- Pick built-in encrypted providers (DNS-over-TLS / DNS-over-HTTPS) or enter custom upstream addresses.
- Add **Conditional Forwarding** rules if you have an internal domain (for example `corp.local`) that should be answered by a specific local DNS server.

## Local Records

Open **DNS → Local Records** to give devices on your home network easy-to-remember names (such as `nas.home` → `192.168.1.50` or `printer.lan` → `192.168.1.60`) without needing external DNS.

## DNS Settings

Open **DNS → DNS Settings** to tune how FoilGateway DNS operates:

- **How Devices Use FoilGateway DNS** — When **Router** is off, FoilGateway works as a bridge (a transparent connection that filters traffic without changing IP addresses) and automatically runs in **Caught** mode (intercepting port 53 DNS lookups crossing it). When **Router** is on, you can choose **Handed out by DHCP** (automatically gives devices IP addresses) or **Caught**.
- **Cache** — Remembers recent DNS answers for instant repeat lookups. Adjust cache size (`100` to `1,000,000`) or click **Flush Cache** on the right.
- **Rate Limit** — Slows down and flags any device making more than the configured queries per minute (`10` to `100,000`).
- **Keep Query Log** — Choose **1 Day**, **7 Days**, or **30 Days**.
- **Block Encrypted DNS (Port 853)** — Stops devices from bypassing your blocklists via DNS-over-TLS on port 853.
- **DNS Rebinding Protection** — Strips private/local IP addresses (`192.168.x.x`, `10.x.x.x`, `127.0.0.1`) from public DNS answers so websites cannot use DNS to probe your home network. Add trusted domains you own under **Allowed domains** (up to 64) and click **Save Allowed Domains**.
- **Service** — Shows current status, listen address, uptime, and a **Restart DNS** button.


# Settings

In the default **New v3** layout, **Settings** is grouped into five tabs across the top, and **Updates** has its own top-level item in the left sidebar:

- **Network** — **Network & Access**, **Certificates**, **Time & Location**
- **Security** — **Storage & Backups**, **Capture Log**
- **System** — **View**, **Modules**, **Setup**
- **People** — **Users**, **Notifications**
- **Help & About** — **Help**, **About**, **API Reference**

In **Classic v2**, all Settings pages (including **Updates**) appear in one list under **Settings** in the left sidebar.

## Network & Access

Open **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**):

- **Ports** — Assign which physical Ethernet port is **WAN** and which is **LAN**.
- **Gateway address** — Set FoilGateway's own management IP, using DHCP (automatically gives devices IP addresses) or a static address, when running in bridge mode (a transparent connection that filters traffic without changing IP addresses). (Automatically hidden in New v3 when the **Router** module is on, since your LAN IP is managed under **Router → DHCP**.)
- **Speed Test** — Run a quick internet speed check from the gateway.
- **Who Can Open This Page** — Choose whether the web interface answers **Anyone on the Home Network or the Router Side** (or **Anyone on the Internet Side or Behind the Gateway** when WAN faces the internet) or **Only Devices Behind the Gateway (Safer)**. Safety computers always have access.
- **SSH** (secure remote command-line access) — LAN devices and safety computers can always use SSH (with sign-in). Toggle **SSH From The Internet Side** (or **The Home Network (Router Side)**) Off unless you specifically need remote SSH.
- **Settings port** — Change the HTTPS management port (default `8443`). Uses Safe-Apply countdown.
- **Management safety** — List one or more trusted computer IP addresses that are never locked out of the management interface or SSH.

## Certificates

Open **Settings → Network → Certificates** (Classic v2: **Settings → Certificates**) to download FoilGateway's local Certificate Authority (`foilgateway-ca.crt` or `.cer`) so your browsers trust the management page without a warning. Built-in step-by-step instructions for Windows, Mac, iPhone/iPad, and Android are shown on the right. The CA is strictly limited to local names and private addresses — it can never vouch for public websites.

## Time & Location

Open **Settings → Network → Time & Location** (Classic v2: **Settings → Time and Location**) to set your **Time Zone**, **12-Hour / 24-Hour** clock, **Date Format**, and download or update the **GeoIP** database used by the Dashboard Map and **Geo-Blocking**.

## Storage & Backups

Open **Settings → Security → Storage & Backups** (Classic v2: **Settings → Storage and Backups**):

- **External Storage** — Plug in a USB drive or SD card to store logs and backups off built-in storage. FoilGateway never picks a drive automatically. Select the drive and click **Use This Drive** (for an existing `ext4` drive) or **Erase and Use** (then confirm **Erase and Format** in the dialog to format it as `ext4`). Space is reserved automatically for logs so backups can never fill the drive and stop logging. If the drive is unplugged, FoilGateway falls back to built-in storage automatically.
- **Automatic Config Snapshots** — FoilGateway automatically saves up to **10** configuration snapshots before important changes. Click **Restore** next to any snapshot to roll back (FoilGateway saves a snapshot of your current settings first so you can undo a restore).
- **Scheduled Backups** — Toggle **Back Up Automatically** to save settings **Daily**, **Weekly**, or on **Custom** days at your chosen time, and set **Backups to Keep** (`1` to `365`). Scheduled and manual backups both count toward this limit, and lowering it removes the oldest extra backups as soon as you save.
- **Kept Backups** — Click **Back Up Now** to create an on-demand backup on the gateway. On any kept backup, click **Download** to save a copy to your computer, **Restore** to roll back to it, or **Remove** to delete it. (Admin accounts and passwords are never overwritten by a settings restore.)

To download a backup file directly to your computer (plain or passphrase-encrypted), use **Backup and Restore** under **Settings → System → Setup** below.

## Capture Log Settings

Open **Settings → Security → Capture Log** (Classic v2: **Settings → Capture Log**) to set how many days of Capture Log lines to keep and to download **Everything** or a custom date range as a text file.

## View (Interface Layout & Dashboard Cards)

Open **Settings → System → View** (Classic v2: **Settings → View**):

- **Interface Layout** — Switch anytime between **New v3 Layout** and **Classic v2 Layout** (saved immediately per browser).
- **Dashboard Cards** — Turn individual Dashboard stat cards **On** or **Off** (saved on the gateway for every browser; turning a card off also stops measurements only that card needs).

## Modules

Open **Settings → System → Modules** (Classic v2: **Settings → Modules**) to turn **Router** and **DNS** **On** or **Off**.

## Setup, Encrypted Backup & Restore, Restart & Roll Back

Open **Settings → System → Setup** (Classic v2: **Settings → Setup**):

- **Run Setup Again** — Re-run the Setup Wizard for ports, settings port, and safety computers without changing admin accounts.
- **Restart** and **Roll back** — Restart FoilGateway, or roll back to the previous installed version if an update misbehaves.
- **Backup and Restore** — Download a single-file backup of your ports, safety list, firewall settings, lists, and devices (admin accounts and passwords are excluded):
  - Leave the passphrase blank and click **Download Backup** for a plain JSON backup.
  - Enter a passphrase of **8 or more characters** and click **Download Backup** to encrypt the file with **AES-256-GCM** (`foilgateway-settings.enc.json`).
  - To restore, choose a backup file and click **Restore** (you will be prompted for the passphrase if the file is encrypted, and given a button to download your current settings first).

## Users & Notifications

- **Settings → People → Users** (Classic v2: **Settings → Users**) — Add or edit accounts and assign granular permissions (full admin or limited view/alert/list roles).
- **Settings → People → Notifications** (Classic v2: **Settings → Notifications**) — Send real-time signed JSON webhook alerts (new devices, alerts, blocks, settings changes, updates, restarts, or sign-ins) to Home Assistant or your own receiver, with optional HTTPS certificate SHA-256 pinning and a **Send Test** button.

## Updates

Open **Updates** in the left sidebar (Classic v2: **Settings → Updates**):

- Check for new releases, view release notes, and install updates.
- Every update runs a pre-install self-test and starts an automatic **10-minute rollback timer**: sign in within 10 minutes after the gateway restarts to keep the new version, or FoilGateway automatically restores the previous version.
- You can also install or upgrade manually from the Linux shell on the gateway:

```
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```


# If Something Breaks

## First Steps (No Command Line Needed)

1. **Run Self-Heal** — Open **Dashboard** and click **Run Self-Heal** on the System Health card (click **Health Checks** first if you want to see which check is failing). Self-Heal inspects and repairs common gateway issues automatically.
2. **Wait for Safe-Apply to Revert** — If a network, port, or firewall change broke your connection before you clicked **Keep These Settings** (or **Keep Router Setup** during a Router switch-over), wait for the countdown to finish (60 seconds for normal changes, 3 minutes for Router switch-over). FoilGateway puts the previous working settings back automatically.
3. **Restore an Automatic Config Snapshot** — Open **Settings → Security → Storage & Backups** (Classic v2: **Settings → Storage and Backups**). Under **Automatic Config Snapshots**, pick the snapshot taken right before the problem started and click **Restore**.
4. **Use the Troubleshooter for a Blocked Device or App** — Open **Devices → Troubleshooter** (or open a device under **Devices** and click **What's Blocked for It**) to see recent blocks and allow a needed site or port in one click.
5. **Check DNS Blocking** — If a website fails to load while the **DNS** module is on, open **DNS → Overview** and click **Pause Blocking** (**15 Min**) to test whether a DNS blocklist caused it. If it loads while paused, check **DNS → Query Log** and click **Allow** on the blocked domain.
6. **Roll Back a Software Update** — If an update misbehaves, open **Settings → System → Setup** (Classic v2: **Settings → Setup**) and click **Roll back**. If you cannot sign in at all within 10 minutes of an update, FoilGateway rolls back automatically.

## If You Cannot Reach the Web Interface

- Make sure your computer's IP is on your **Management safety** list (or plug your computer directly into the **LAN** port).
- Try `https://foilgateway.local:8443`, your gateway's LAN IP (for example `https://192.168.1.1:8443`), or the fallback addresses `https://192.168.30.1:8443` / `https://169.254.42.1:8443` (using your custom port if you changed `8443`).
- Check the physical Ethernet link lights on both **WAN** and **LAN** ports.
- If **Dual-WAN** is enabled and your primary internet is down, open **Router → Dual-WAN** to verify failover status or click **Use Backup WAN**.

## Emergency Bypass (Restore Internet Immediately)

Because FoilGateway sits on an Ethernet cable, unplugging FoilGateway and connecting your router (or modem) cable directly back to your switch restores raw connectivity immediately while you diagnose the issue.


# Limits

Copyright (C) 2026 iBGeek

## Placement

FoilGateway only protects devices downstream of its **LAN** port (switches, Wi-Fi, and wired devices behind it). Devices plugged in upstream of the **WAN** port are not protected.

Traffic between two devices on the same switch or Wi-Fi access point stays local and does not pass through FoilGateway (unless separated onto different VLANs in Router mode).

## Encrypted DNS on Port 443 (DoH)

- **Block Encrypted DNS (Port 853)** blocks DNS over TLS (port 853). Devices requiring Private DNS / DoT will stop resolving names while it is on.
- Apps and browsers that use DNS over HTTPS (port 443) can bypass name-based DNS blocking unless you turn off Secure DNS in those apps (see **DNS → DNS Settings** for steps). IP, port, threat-list, and country rules still apply.

## Country Blocks (Geo-Blocking)

- Country blocking matches public IPv4 and IPv6 addresses using the installed location database. Unlisted IP ranges cannot be matched.
- A country match reflects the server's registered IP location, not necessarily where a company or person is physically located.
- **Audit** (logs what would be blocked without blocking it), **Trusted** devices, device **Allow** entries, **Whitelist** entries, and explicitly opened incoming ports take precedence over country blocks.

## IPv6

- With **Block IPv6** Off (default), IPv6 traffic passes through with the same protections as IPv4.
- With **Block IPv6** On, all forwarded IPv6 traffic is blocked (local IPv6 management to the gateway itself still works).

## VPN Tunnels

- FoilGateway cannot inspect traffic inside an encrypted VPN tunnel; rules apply only to the tunnel endpoint address.
- **Block VPN Ports** blocks standard VPN ports (`UDP 51820`, `UDP 1194`, `UDP 500`, `UDP 4500`). VPNs that run over port `443` or other ports still connect.

## Trusted Devices

- **Trusted** skips **Blacklist**, **Threat Lists**, and **Geo-Blocking**.
- Telemetry blocking and network-wide **Local Network Only** or **Block Everything** modes still apply.


# About

Copyright (C) 2026 iBGeek

## Product

**FoilGateway Network** by **iBGeek**. Open **Settings → About** to view the installed version, OS, architecture, and board details.

## Software License

```
FoilGateway Network
Copyright (C) 2026 iBGeek

Permission is granted to anyone to use, copy, modify, and share this
software and its source, free of charge, for personal, educational, or
other non-commercial purposes, subject to the conditions below.

You may not sell this software, offer it as a paid product or paid
hosted service, or use it as part of a commercial product or service,
without a separate commercial license from iBGeek.

You must keep this copyright notice and this permission notice in all
copies and substantial portions of the software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT, OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

For commercial licensing, contact iBGeek.
```

## Support

[Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1)

## Download Manual

Click **Download Manual** on **Settings → Help** or **Settings → About** to save an offline HTML copy of this manual.


# Glossary

Plain-English definitions of networking and security terms used in FoilGateway, with technical notes for experienced administrators.

- **802.1Q (VLAN Tagging)** — Standard way for a managed network switch to carry multiple separate virtual networks (VLANs) over one Ethernet cable using numeric tags (`2`–`4094`).
- **AES-256-GCM** — Strong authenticated encryption used when you add a passphrase (8+ characters) to a downloaded FoilGateway backup file.
- **Audit Mode** — Test mode where FoilGateway logs everything it would block without actually blocking traffic.
- **Automatic Config Snapshots** — Up to 10 automatic restore points saved by FoilGateway before important configuration changes under **Settings → Security → Storage & Backups**.
- **Bridge (Inline Layer 2 Bridge)** — Wiring FoilGateway between your existing router and your switch so traffic passes through transparently without changing IP addresses or replacing your router.
- **CA Certificate (Certificate Authority)** — FoilGateway's local signing certificate that you can install on your own computers so browsers trust the HTTPS management page without a warning. Strictly limited to local names and private IPs.
- **CGNAT (Carrier-Grade NAT)** — When your internet provider shares one public IPv4 address among multiple customers (common on cellular, satellite, and some fiber ISPs). Inbound port forwards usually cannot reach a CGNAT address directly.
- **CIDR** — Shorthand for a range of IP addresses, such as `192.168.1.0/24` (addresses `192.168.1.0` through `192.168.1.255`).
- **DHCP (Dynamic Host Configuration Protocol)** — Service that automatically hands out IP addresses, subnet masks, default gateway, and DNS servers to devices when they join your network.
- **DHCP Reservation** — Pins a specific LAN IP address to one device's MAC address so it always gets the same IP.
- **DHCPv6-PD (Prefix Delegation)** — Method ISPs use to assign an IPv6 address block (such as `/56`, `/60`, or `/64`) to your router for your home devices.
- **DNS (Domain Name System)** — The internet's phonebook that translates human-readable names like `example.com` into numeric IP addresses.
- **DNS Rebinding** — Attack where a malicious public website uses DNS to return a private home IP (like `192.168.1.1`) so a browser can probe devices inside your network. Blocked by **DNS Rebinding Protection**.
- **DoH / DoT (Encrypted DNS)** — DNS over HTTPS (TCP port 443) and DNS over TLS (TCP port 853). Encrypts DNS lookups; can bypass local DNS blocklists unless disabled or blocked.
- **Double NAT** — Two routers in a row both translating addresses (for example, FoilGateway's Router mode plugged behind an ISP router that is not in bridge mode). Usually works for browsing, but can complicate port forwarding and gaming.
- **Dual-WAN Failover** — Automatically switches internet traffic to a second internet line (Backup WAN) when health checks fail on the primary line, and moves back when the primary recovers.
- **FortNox** — FoilGateway's strictest built-in Protection Level, enabling **Strict Outbound** alongside strong hardening toggles.
- **LAN (Local Area Network)** — Your home or office side of the gateway (your switch, Wi-Fi access points, computers, phones, and smart devices).
- **MAC Address** — Hardware identifier burned into a network adapter (some phones rotate a "Private MAC address" on Wi-Fi for privacy).
- **Management Safety** — List of trusted computer IP addresses that can always reach FoilGateway's web UI and SSH (secure remote command-line access), even during a strict firewall lockdown.
- **Modem / Fiber Box (ONT, Optical Network Terminal)** — The fiber-optic "modem" box provided by a fiber ISP that converts the fiber line into an Ethernet port.
- **NAT (Network Address Translation)** — Lets many devices on your private LAN share one public internet IP address on your WAN port.
- **NAT Loopback (Hairpin NAT)** — Lets devices on your LAN reach your own port-forwarded servers using your public WAN IP address.
- **PPPoE (Point-to-Point Protocol over Ethernet)** — Internet sign-in method (username + password) used by DSL and some fiber providers on the WAN port.
- **Safe-Apply** — Automatic rollback countdown (60 seconds, or 3 minutes for Router switch-over) that undoes a risky change if your browser cannot confirm it in time.
- **Self-Heal** — One-click check and automatic repair tool on the Dashboard System Health card.
- **SQM / QoS (Smart Queue Management / Quality of Service)** — Shapes upload and download queues (using Linux `CAKE` or `fq_codel`) so video calls and games stay low-latency during heavy downloads.
- **SSH (Secure Shell)** — Encrypted remote command-line access to the gateway, which requires signing in.
- **Strict Outbound** — Hardening mode that blocks devices from opening new outbound connections except DNS, ports already in use when turned on, explicit Allows, Whitelist, and Trusted devices.
- **Telemetry** — Background analytics, diagnostics, and usage tracking sent by smart TVs, cameras, operating systems, GPU drivers, and apps.
- **UPnP (Universal Plug and Play)** — Lets apps and game consoles automatically request inbound port forwards from your router. Off by default for security.
- **VLAN (Virtual LAN)** — A separate isolated network (with its own subnet and DHCP range) sharing the same physical cables as your main LAN.
- **WAN (Wide Area Network)** — The upstream side of FoilGateway: the cable going to your modem / fiber box (ONT) or existing router.
- **WireGuard** — Fast, modern encrypted VPN built into FoilGateway's Router module for reaching your home network remotely.

