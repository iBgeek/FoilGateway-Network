# Getting Started

Copyright (C) 2026 iBGeek

This guide walks you through setting up FoilGateway Network from scratch, whether you are installing your first home firewall or deploying it on a managed LAN.

## Step 1: Plug In the Cables

FoilGateway uses at least two Ethernet ports:

- **WAN port** - Connects upstream toward your internet source (your modem/ONT if FoilGateway will be your router, or your existing router's LAN port if FoilGateway will run as an inline bridge).
- **LAN port(s)** - Connect downstream toward your network switch, Wi-Fi access point, or endpoints.

If you are building a brand-new network, you can connect a single computer directly to a LAN port during initial setup.

## Step 2: Run the First Setup Wizard

Open FoilGateway in a browser over HTTPS using its management IP and port (for example `https://10.10.10.3:8443`). Accept the initial self-signed certificate warning (you can install the gateway CA certificate later under **Settings → Certificates**).

Complete the 8 wizard steps in order:

1. **Welcome** - Click **Start**.
2. **Admin** - Create your admin username and a password of at least 10 characters.
3. **Mode** - Select where FoilGateway sits in your topology:
   - **Between Internet And Switch** (connected directly to your modem/ONT)
   - **Between Router And Switch** (inline behind an existing router)
4. **Ports** - Assign your **WAN** port and one or more **LAN** ports. Click **Blink** next to any port to flash its physical link LED and verify the socket.
5. **Settings Port** - Keep `8443` or set another HTTPS port for the web UI.
6. **Safety** - Keep **Management Safety** enabled, verify your current workstation's IPv4 or IPv6 address is listed (this guarantees UI and SSH reachability regardless of firewall rules), and pick the default policy for **New Devices** (**Normal** or **Local Network Only**).
7. **Review** - Confirm port assignments, management port, and safety addresses.
8. **Apply** - Commits the initial bridge configuration and brings the ports up. When the page reloads, sign in with your new admin account.

After First Setup completes, FoilGateway runs in **Gateway Only** mode (transparent Layer 2 firewall bridge) with **Audit** mode active so you can verify traffic before enforcing blocks.

## Step 3: Choose What Modules You Would Like to Set Up

FoilGateway has two optional modules under **Settings → Modules**: **Router** (Layer 3 routing, NAT, and built-in **DHCP Server**) and **DNS** (local DNS server and domain filtering).

Pick the numbered option below that matches your network, then open its matching page in the side menu:

1. **Setup: Gateway Only** - Firewall bridge only. Your existing router continues handling routing, DHCP, and DNS.
2. **Setup: Gateway + DNS** - Firewall bridge plus FoilGateway DNS filtering (transparent port 53 interception). Your existing router keeps handling routing and DHCP.
3. **Setup: Router + DHCP (ISP DNS)** - FoilGateway replaces your router and DHCP server, and hands out your ISP's DNS servers via DHCP Option 6.
4. **Setup: Router + DHCP (Custom DNS)** - FoilGateway replaces your router and DHCP server, and hands out custom DNS servers you specify (such as Pi-hole, AdGuard Home, Active Directory DNS, or Quad9) via DHCP Option 6.
5. **Setup: All-in-One (Router + DNS + DHCP)** - FoilGateway handles everything: firewall, routing/NAT, DHCP server, and DNS filtering/local records.
6. **Setup: External DHCP Server** - How to deploy FoilGateway when a separate server (Windows Server, Linux `dhcpd`, Pi-hole, or an ISP router) must remain your DHCP server.

If you change your mind later, open **Changing Your Setup Later** in the side menu.


# Setup: Gateway Only

Copyright (C) 2026 iBGeek

Use this setup when you already have a router and want FoilGateway to sit inline as a transparent Layer 2 firewall bridge without changing IP subnets, DHCP, or DNS.

## Topology & Roles

- **FoilGateway:** Transparent L2 firewall bridge (`Router` Off, `DNS` Off). Inspects and filters forwarded traffic between WAN and LAN ports without performing NAT or renumbering hosts.
- **Existing Router:** Continues handling internet routing, NAT, DHCP leases, and DNS.

## Step-by-Step Setup

1. **Cable the bridge:** Connect `Modem → Existing Router LAN → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
2. **Verify modules:** Open **Settings → Modules** and confirm both **Router** and **DNS** are **Off**.
3. **Confirm device visibility:** Open **Devices → All Devices**. Active hosts behind the LAN port(s) appear automatically as they send traffic across the bridge.
4. **Audit before enforcing:** Open **Devices → Would Have Been Blocked** to inspect connections that **Normal** protection would drop. Click **Allow** on any legitimate internal or external service that must stay reachable.
5. **Verify management access:** Confirm your admin workstation IP is listed under **Settings → Management Safety** so UI (`:8443`) and SSH remain reachable even if a rule blocks other traffic.
6. **Enable enforcement:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

## Next Steps

- To restrict IoT or camera devices to LAN-only access, open **Devices → All Devices**, select the device, and set its policy to **Local Network Only**.
- To tune threat lists, geo-blocking, or strict outbound rules, open **Firewall & Protection** in the side menu.


# Setup: Gateway + DNS

Copyright (C) 2026 iBGeek

Use this setup when you want to keep your existing router and DHCP server, while adding both inline firewall filtering and domain-level DNS blocking (ads, trackers, malware, and local hostnames).

## Topology & Roles

- **FoilGateway:** Transparent L2 firewall bridge (`Router` Off) plus built-in DNS resolver (`DNS` On).
- **Existing Router:** Continues handling internet routing, NAT, and DHCP leases.
- **How DNS traffic reaches FoilGateway:** With **Router** Off, FoilGateway automatically runs DNS in **Caught** mode, transparently intercepting standard DNS lookups (UDP/TCP port 53) crossing the bridge and answering them directly. You do **not** need to edit DHCP Option 6 on your existing router.

## Step-by-Step Setup

1. **Cable the bridge:** Connect `Modem → Existing Router LAN → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
2. **Enable the DNS module:** Open **Settings → Modules**. Leave **Router** **Off** and turn **DNS** **On**.
3. **Configure upstream resolvers:** Open **DNS → DNS Settings**. Confirm DNS mode shows **Caught**, choose your upstream DNS servers (such as Cloudflare, Quad9, Google, or a custom resolver IP), and click **Save**.
4. **Enable blocklists:** Open **DNS → Blocklists** and turn on the categories you want (ads, trackers, malware, telemetry).
5. **Add local DNS records (optional):** Open **DNS → Local DNS** to map internal hostnames (such as `nas.lan` or `printer.lan`) to LAN IP addresses.
6. **Verify queries:** Open **DNS → Query Log** and load a webpage from a client device to confirm queries are being answered and blocked domains show as blocked.
7. **Enable firewall enforcement:** Review **Devices → Would Have Been Blocked**, then open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

## Technical Notes

- Devices using encrypted DNS (DoH/DoT) bypass port 53 interception unless blocked by firewall rules or configured to use FoilGateway's resolver.
- Because DHCP stays on your existing router, set any static DHCP reservations on that router.


# Setup: Router + DHCP (ISP DNS)

Copyright (C) 2026 iBGeek

Use this setup when FoilGateway replaces your existing router and DHCP server, while clients use the DNS servers provided automatically by your ISP.

## Topology & Roles

- **FoilGateway:** Layer 3 router, NAT gateway, stateful firewall, and built-in DHCP server (`Router` On, `DNS` Off).
- **ISP:** Provides WAN IP addressing and upstream DNS servers (handed out to LAN clients via DHCP Option 6).

## Step-by-Step Setup

1. **Prepare downstream Wi-Fi (if reusing a router):** If you are reusing an old Wi-Fi router for wireless coverage, switch it to **Access Point (AP) / Bridge mode** and disable its DHCP server to prevent double-NAT and DHCP conflicts.
2. **Cable the gateway:** Connect `Modem (or ONT) → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
3. **Start the Router module:** Open **Settings → Modules**, keep **DNS** **Off**, and click **Turn On** next to **Router**.
4. **Complete the 5-step Router Wizard:**
   - **Check:** Confirms the chosen LAN subnet does not clash with an existing reachable network.
   - **WAN:** Select your ISP uplink type:
     - **DHCP** (standard for most cable and fiber modems)
     - **Static IP** (enter ISP-assigned IP, prefix/mask, gateway, and DNS)
     - **PPPoE** (enter ISP PPPoE username and password)
     - Set **IPv6** to **DHCPv6-PD**, **Static**, or **Off**.
   - **DHCP:** Configure FoilGateway's **LAN IP** (for example `192.168.1.1`), **Subnet** (`/22` through `/26`, typically `/24`), **DHCP range start** and **DHCP range end** (for example `192.168.1.50` to `192.168.1.240`), and **Lease time**.
   - **Review:** Verify WAN type, LAN CIDR, and DHCP pool.
   - **Switch Over:** Click **Switch Over**. LAN clients drop briefly (up to 1 minute) while renewing DHCP leases. Open FoilGateway at its new LAN IP (for example `https://192.168.1.1:8443`). If the browser does not reconnect within **3 minutes**, FoilGateway automatically rolls back to its previous configuration.
5. **Confirm DHCP Option 6:** Open **Router → DHCP** and verify **DNS servers (DHCP option 6)** is set to **From ISP**.
6. **Add DHCP Reservations (optional):** For servers, printers, or NAS devices needing fixed IPs, open **Devices → All Devices**, select the device, and save its **DHCP Reservation**.
7. **Enable firewall enforcement:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.


# Setup: Router + DHCP (Custom DNS)

Copyright (C) 2026 iBGeek

Use this setup when FoilGateway is your router and DHCP server, but you want clients to use a specific external or on-LAN DNS server instead of FoilGateway's DNS module (for example a dedicated Pi-hole, AdGuard Home, Windows Active Directory DNS, Quad9, or Cloudflare).

## Topology & Roles

- **FoilGateway:** Layer 3 router, NAT gateway, stateful firewall, and DHCP server (`Router` On, `DNS` Off).
- **Custom DNS Server:** Handles all client DNS lookups, advertised via DHCP Option 6.

## Step-by-Step Setup

1. **Enable Router mode first:** Complete Steps 1–4 of **Setup: Router + DHCP (ISP DNS)** with **Router** **On** and **DNS** **Off**, and confirm you can reach FoilGateway at its new LAN IP within the 3-minute rollback window.
2. **Reserve an IP for any on-LAN DNS server:** If your DNS server sits on your local network (such as a Pi-hole or domain controller), give it a static IP outside FoilGateway's DHCP pool or set a **DHCP Reservation** for it under **Devices → All Devices** so its address never changes.
3. **Set custom DNS in DHCP Option 6:** Open **Router → DHCP**.
4. Under **DNS servers (DHCP option 6)**, select **Custom**.
5. Enter one or more DNS server IP addresses separated by commas (for example `192.168.1.10` for a local resolver, or `9.9.9.9, 149.112.112.112` for Quad9).
6. Click **Save**. Devices pick up the new DNS server on their next DHCP renewal (or immediately after toggling Wi-Fi/Ethernet).
7. **Enable firewall enforcement:** Review **Devices → Would Have Been Blocked**, then open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

## Technical Notes

- When **DNS** module is Off, every VLAN configured under **Router → VLANs** inherits the DNS servers configured on **Router → DHCP**.
- Ensure your custom on-LAN DNS server is allowed to reach its own upstream resolvers if you later enable **Strict Outbound** mode.


# Setup: All-in-One (Router + DNS + DHCP)

Copyright (C) 2026 iBGeek

Use this setup when you want FoilGateway to run your entire network edge: firewall, Layer 3 router/NAT, DHCP server, and built-in DNS server with ad/tracker blocking and local DNS records.

## Topology & Roles

- **FoilGateway:** Firewall + Router/NAT + DHCP Server + DNS Server (`Router` On, `DNS` On).
- **Modem / ONT:** Connects directly to FoilGateway's WAN port (in bridge/passthrough mode if it is an ISP combo gateway).
- **Switch / Wi-Fi AP:** Connects to FoilGateway's LAN port(s) in pure L2 / Access Point mode.

## Step-by-Step Setup

1. **Cable the gateway:** Connect `Modem (or ONT) → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP (AP mode) / Devices`.
2. **Turn on Router:** Open **Settings → Modules**, click **Turn On** next to **Router**, and complete the 5-step Router wizard (**Check → WAN → DHCP → Review → Switch Over**). Reconnect at the new LAN IP within **3 minutes** to lock in the switch-over.
3. **Turn on DNS:** Open **Settings → Modules** and turn **DNS** **On**.
4. **Choose DNS Mode:** Open **DNS → DNS Settings** and pick how clients reach FoilGateway's resolver:
   - **Handed Out** - DHCP Option 6 advertises FoilGateway's DNS IP to every client.
   - **Caught** - Transparently intercepts UDP/TCP port 53 lookups even from clients with hardcoded DNS servers.
   - **Both** (recommended) - Advertises FoilGateway's DNS IP via DHCP **and** intercepts any client that tries to bypass it on port 53.
5. **Optional dedicated DNS IP:** By default, FoilGateway serves DNS on its own LAN IP (for example `192.168.1.1`). If you want a separate DNS listener IP, open **Router → DHCP** and set a **DNS address** inside your LAN subnet that is outside the DHCP range and not used by any reservation.
6. **Configure Upstream DNS & Blocklists:**
   - On **DNS → DNS Settings**, select your upstream resolvers and click **Save**.
   - On **DNS → Blocklists**, enable the domain blocklists you want.
   - On **DNS → Local DNS**, add local hostnames for internal servers, printers, and NAS devices.
7. **Add Optional Router Services:** Configure **VLANs** (`Router → VLANs`), **Port Forwards** (`Router → Port Forwards`), **WireGuard VPN** (`Router → VPN`), or **QoS / SQM** (`Router → QoS`) as needed. With both Router and DNS enabled, you can also set per-VLAN DNS filtering rules.
8. **Enable firewall enforcement:** Review **Devices → Would Have Been Blocked**, then open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.


# Setup: External DHCP Server

Copyright (C) 2026 iBGeek

Use this guide if your network relies on an existing dedicated DHCP server (such as Windows Server DHCP, Linux `isc-dhcp-server`/`kea`, Pi-hole DHCP, or an ISP gateway you cannot put in bridge mode).

## Rule of Thumb: Never Run Two DHCP Servers on the Same Subnet

Two active DHCP servers on the same Layer 2 broadcast domain cause IP address collisions, split gateways, and intermittent connectivity.

## Option A: Keep FoilGateway in Bridge Mode (Recommended)

When **Router** is **Off**, FoilGateway does not run a DHCP server at all. DHCP broadcasts pass transparently across the bridge to your existing DHCP server.

1. Open **Settings → Modules** and ensure **Router** is **Off**.
2. Leave **DNS** **Off** for **Setup: Gateway Only**, or turn **DNS** **On** for **Setup: Gateway + DNS** (FoilGateway intercepts port 53 DNS transparently in **Caught** mode without touching your external DHCP server).
3. Manage all DHCP pools, lease times, and static reservations on your existing DHCP server.

## Option B: Using Static IPs Alongside FoilGateway Router Mode

When **Router** is **On**, FoilGateway's built-in DHCP server is active for the configured **DHCP range start** to **DHCP range end**.

If you have servers, switches, or access points with manually configured static IPs:

1. Open **Router → DHCP** and keep the DHCP pool scoped to part of the subnet (for example `.100`–`.240` on a `/24` LAN).
2. Assign static IP addresses inside the same subnet **outside** that DHCP range (for example `.2`–`.99`).
3. Do not leave another DHCP server enabled on the same LAN or VLAN.


# Changing Your Setup Later

Copyright (C) 2026 iBGeek

You can add or remove modules at any time under **Settings → Modules** without reinstalling FoilGateway.

## Before Any Major Topology Change

- Download a configuration backup under **Settings → Backup & Restore** so you can restore your exact rules and settings if needed.
- Confirm your workstation's current IPv4 or IPv6 address is listed under **Settings → Management Safety**.

## Turning DNS On or Off

- **Bridge → Bridge + DNS (or Router → All-in-One):** Open **Settings → Modules** and turn **DNS** **On**. Active network connections stay up. Configure upstream resolvers and blocklists under **DNS → DNS Settings** and **DNS → Blocklists**.
- **Turning DNS Off:** Open **Settings → Modules** and turn **DNS** **Off**. In Bridge mode, port 53 traffic passes straight through again. In Router mode, **Router → DHCP** automatically falls back to **From ISP** (or your custom Option 6 DNS servers).

## Switching from Bridge Mode to Router Mode

1. Open **Settings → Modules** and click **Turn On** next to **Router**.
2. Complete the 5-step Router wizard (**Check → WAN → DHCP → Review → Switch Over**).
3. Disconnect your old router (or switch it to AP/Bridge mode with DHCP disabled) and connect your modem/ONT to FoilGateway's WAN port.
4. Reconnect to FoilGateway at its new LAN IP within **3 minutes** to confirm the change. If your browser does not reach the gateway in 3 minutes, FoilGateway automatically rolls back to Bridge mode.

## Switching from Router Mode Back to Bridge Mode

1. Open **Settings → Modules** and turn **Router** **Off**.
2. Reconnect your external router between your modem and FoilGateway's WAN port so your external router resumes routing and DHCP.
3. Renew DHCP leases on your client devices (or reconnect Wi-Fi/Ethernet) if your LAN subnet changed.


# Dashboard, Devices & Log

Copyright (C) 2026 iBGeek

Once your network is set up, these screens show what is happening on your network and let you control individual devices.

## Dashboard

The **Dashboard** gives a live overview of your gateway:

- **Status Banner** - Shows whether protection is in **Audit**, **Normal**, or **Strict Outbound**, and warns if rules failed to load or a module needs attention.
- **System & Traffic Cards** - Shows uptime, WAN/LAN link state, live throughput, and blocked counts.
- **Alerts** - Lists active warnings (such as blocked port scans, failed updates, link drops, or high resource use). Click an alert to inspect or dismiss it.
- **Connections** - Shows currently open network connections with **Device**, **Remote**, **Proto**, **Country**, and **Bytes**.
- **Live Streaming Updates** - Status, device counts, DNS activity, and the Capture Log update automatically in real time as events happen, with no manual refresh needed.
- **Health Report & One-Click Self-Heal** - The System Health card at the top of the Dashboard shows a live health score and individual checks (firewall rules, DNS, network links, and system services). Click **Health Checks** to inspect each check, or click **Run Self-Heal** to automatically fix common snags (such as reloading firewall rules, restarting a stalled service, or refreshing link state) and show a clear summary of what was checked and fixed.
- **Quick Find (Ctrl+K)** - Press **Ctrl+K** (or click **Find** at the top right of any screen) from either the New v3 or Classic v2 layout to jump straight to any screen, setting, or help topic without hunting through menus.
- **Quick Help Drawer** - Click **Help** at the top right of any screen to search and read every help chapter right beside your current page, or open the full Help view or standalone offline manual.

## Devices

Open **Devices → All Devices** to see every device that has sent traffic through FoilGateway.

Click any device in the list to open its detail panel:

- **Name & Notes** - Give the device a recognizable name (such as `Living Room TV` or `Office PC`).
- **Device Policy** - Controls how the firewall treats this specific device:
  - **Normal** - Standard firewall rules apply (threat lists, blacklist, geo-blocking, port rules).
  - **Local Network Only** - Allows LAN traffic only; blocks all internet access (useful for cameras, printers, or smart plugs).
  - **Trusted** - Skips Blacklist, Threat Lists, and Geo-Blocking.
  - **Blocked** - Cuts off all traffic through FoilGateway.
- **DHCP Reservation** (when Router module is On) - Assigns a permanent fixed IP address to this device so its IP never changes.
- **Per-Device Allows & Blocks** - Allow or block specific destinations just for this device without changing rules for the whole network.

### Would Have Been Blocked (Audit View)

While FoilGateway is in **Audit** mode, **Devices → Would Have Been Blocked** lists connections that **Normal** protection would block. Review this list and click **Allow** on any legitimate destination before leaving Audit mode.

### New Devices Default

Under **Settings → Management Safety** (or during First Setup), you can choose what policy brand-new unknown devices receive automatically: **Normal** or **Local Network Only**.

## Log

Open **Log** to view the live **Events** table of allowed and blocked connections:

- **Filter** - Narrow events by device, IP address, port, protocol, country, or action (blocked vs. allowed).
- **Quick Actions** - Click an event to see which rule matched it and add an **Allow** or **Block** entry directly from the log.
- **Location Database** - Shows the IP-to-country database version used for country labels and Geo-Blocking.


# Protection

Copyright (C) 2026 iBGeek

## Firewall Status

Go to **Firewall → Status** to see your current **Protection Mode**, **Protection Level**, **Hardening** switches, and **Network Health** (In Path, Filtering, Bridge, Settings Reachable From, Pending Undo, and uptime).

## Protection Mode

Go to **Firewall → Protection Mode** to choose how the gateway handles traffic, then confirm the change:

- **Normal** - Blocks traffic according to your active Protection Level, lists, geo-blocking, and ports.
- **Audit** - Lets all traffic through and logs what would have been blocked. Fresh installs start here.
- **Local Network Only** - Blocks all internet traffic while keeping local network access to the gateway. Applies to Trusted devices too.
- **Block Everything** - Stops all traffic to and through the gateway. Only Safety computers can reach the settings page and SSH. Requires typing `BLOCK` to confirm.

To leave Audit and start normal protection, click **Leave Audit · Apply Normal** and confirm.

## Protection Levels

Go to **Firewall → Protection Levels** to apply a preset group of Hardening settings (this also sets Protection Mode to **Normal**):

- **Normal** - Threat Lists On, Whitelist Expiry On, Remote Desktop from outside blocked, Remote Desktop on LAN allowed. All other hardening switches Off.
- **FortNox** - Everything in Normal, plus Block All Telemetry On, Block Encrypted DNS (Port 853) On, Strict Outbound On, and Remote Desktop on LAN blocked.
- **Custom** - Shown automatically when you change any individual Hardening switch.

Click **Review And Apply** to preview the changes and confirm. Click **Reset To Normal** to return to the Normal preset.

## Hardening

Go to **Firewall → Hardening** to turn individual protections on or off:

- **Block All Telemetry** - Blocks known tracking and diagnostic addresses for all devices, both ways.
- **Threat Lists** - Blocks known malicious networks and botnet servers (updated daily), both ways.
- **Block Encrypted DNS (Port 853)** - Blocks DNS over TLS on port 853 for all devices (including Trusted and Whitelisted). Devices set to require Private DNS / DoT will stop resolving names while this is On.
- **Strict Outbound** - Allows new outbound connections only for DNS, ports your devices used in the last 30 days, device Allows, Whitelist entries, and Trusted devices. New apps using other ports are blocked until you allow them in **Devices → Troubleshooter**. Turning it off and back on refreshes the learned port list.
- **Block VPN Ports** - Blocks standard VPN ports: WireGuard (`UDP 51820`), OpenVPN (`UDP 1194`), and IPsec (`UDP 500` and `4500`) for all devices. VPNs using other ports (such as `443`) still work.
- **Block IPv6** - Blocks all IPv6 traffic crossing the gateway. Local IPv6 access to the gateway itself stays working.
- **Whitelist Expiry For Auto Allows** - Automatically removes Allows created from Audit or the Troubleshooter after 30 days. Use **Allow · Permanent** when you want an Allow to stay until you remove it.
- **Stronger Device Identity** - Re-matches phones and devices that rotate their private MAC address using their IP address or hostname. Does not copy the device's policy.
- **Deeper Detection** - Watches forwarded TCP traffic for port sweeps, repeated failed connections, and network scans, and raises alerts when seen. Check the **Observation** line under the switch to verify it is watching.
- **New Devices** - Sets the starting policy for newly seen devices: **Normal** or **Local Network Only**.

## Telemetry Blocking

Go to **Firewall → Telemetry** to manage universal telemetry blocking and inspect live blocked tracking traffic:

- **Block All Telemetry (Universal)** - Turns tracking and telemetry blocking on or off across every device while keeping shared sign-in and required services working. You can still override individual devices to **Block** or **Allow** on the same page or under **Devices**.
- **Live Blocked Telemetry cards** - Groups real blocked telemetry into plain-language categories (**Smart TV Analytics**, **Camera & IoT Telemetry**, **OS Diagnostics**, **GPU & Driver Telemetry**, **App & Ad Beacons**, and **Vendor Telemetry**). Each card shows the total blocked count, the top `Device → domain:port` target, and a plain-language **Why** explanation, with a **Show more** button when a category has multiple devices or domains.
- **Time range & filters** - Switch between **Last Hour**, **24 Hours**, and **7 Days**, search by device, domain, IP, or category, and click **Allow** on any entry if you want an exception.

## Other Traffic

Go to **Firewall → Other Traffic** to see non-IP network traffic (such as LLDP, Spanning Tree, 802.1X, or Wake-on-LAN).

- Every type starts **Allowed**.
- Click a type to switch it to **Blocked** (drops it both ways on all ports) or back to **Allowed**.

## Best Practices

Go to **Firewall → Best Practices**, answer the short questions about your network, and review the tailored recommendations. Apply the ones you want or dismiss them.

## Geo-Blocking

Go to **Firewall → Geo-Blocking** and tick any country you want to block in both directions. Changes apply as you tick. Trusted devices skip geo-blocking.

If the location database is off, follow the link on the page to **Settings → Time and Location** to turn it on.

## Whitelist and Blacklist

- **Whitelist** (**Firewall → Whitelist**) - Always allows the listed domains, URLs, or IP addresses. Overrides telemetry blocks, Blacklist, threat lists, and Geo-Blocking (but not Local Network Only or Block Everything).
- **Blacklist** (**Firewall → Blacklist**) - Always blocks the listed domains, URLs, or IP addresses in both directions. Trusted devices skip the Blacklist.

Domain names are re-checked every few minutes. If two listed sites share servers, the page shows a note.

## Audit

Go to **Firewall → Audit** while Audit mode is active for the network or a device to review traffic that would have been blocked.

- **Allow · Permanent** - Keeps that destination allowed after you leave Audit.
- **Mark Handled** - Marks the entry reviewed without allowing it (normal rules will block it once Audit ends).
- **Leave Audit · Apply Normal** - Turns off Audit and applies the Normal protection level.

## Rules as Loaded

Go to **Firewall → Rules as Loaded** to view the live firewall rules currently active on the gateway (useful for support).

## Device Policies

Set a device's policy on **Devices → All Devices**:

- **Trusted** - Skips Blacklist, threat lists, and Geo-Blocking. Telemetry blocking and network-wide modes still apply.
- **Normal** - Follows all network protection settings, lists, Geo-Blocking, and Ports.
- **Local Network Only** - Blocks internet access for this device while keeping local access.
- **Block All** - Blocks all traffic to and through the gateway for this device.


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
- **FortNox** also blocks Remote Desktop from your devices toward the WAN side and between devices on different gateway ports.
- To allow Remote Desktop for one device, open **Ports → Per Device**, select the device, and set **TCP 3389**.

## Risky Ports and Alerts

Known risky ports display a warning note. When a new port appears in traffic, the Dashboard can raise an alert with a direct link to **Ports** or **Troubleshooter**.


# Router

Copyright (C) 2026 iBGeek

The **Router** pages appear only when **Router** is turned on under **Settings → Modules**.

## Turning Router On or Off

### Turn On Router

1. Go to **Settings → Modules** and turn **Router** **On**.
2. Complete the 5-step wizard:
   - **Check** - Verifies WAN and LAN ports, checks for existing routers or subnet clashes, and lists Safety computers.
   - **WAN** - Pick **DHCP**, **Static IP**, or **PPPoE**, and set IPv6 (**DHCPv6-PD**, **Static**, or **Off**).
   - **DHCP** - Set **LAN IP**, **Subnet**, **DHCP range start / end**, **Lease time**, and (if DNS is on) **DNS address**.
   - **Review** - Verify every value and note the new gateway URL.
   - **Switch Over** - Applies Router mode and starts a 3-minute undo timer.
3. Plug your modem into FoilGateway's **WAN** port, open the new gateway URL, sign in, and confirm before the 3-minute timer ends. If you do not confirm in time, FoilGateway returns to Bridge mode automatically.

### Turn Off Router

1. Plug your previous router back in between your modem and FoilGateway's **WAN** port.
2. Go to **Settings → Modules**, turn **Router** **Off**, and click **Turn Off Router**. Your Router settings are saved if you turn it back on later.

## Overview

Go to **Router → Overview** to check WAN link status and IP addresses, DHCP leases, VLANs, port forwards, WireGuard peers, and SQM status.

## WAN (Internet Connection)

Go to **Router → WAN**:

- **IPv4 Connection Type** - Choose **DHCP**, **Static IP** (address, subnet mask, gateway, DNS), or **PPPoE** (username and password). Set **VLAN Tag** or **MTU** only if your ISP requires them, then click **Save**.
- **IPv6** - Choose **DHCPv6-PD**, **Static**, or **Off**, then click **Save**.
- **Second WAN (Multi-WAN)** - First assign a **WAN 2** port under **Settings → Network & Access**. Then on **Router → WAN**, choose:
  - **Failover** - Uses WAN 1 normally and switches to WAN 2 automatically if WAN 1 drops.
  - **Load Balance** - Splits traffic across WAN 1 and WAN 2 using the weights you set.

## Automatic Dual-WAN Failover

Go to **Router → Dual-WAN** (available in both the New v3 and Classic v2 layouts) to keep your internet running automatically if your main connection goes down:

1. **Assign a Backup WAN Port** - Pick your primary internet port and a second backup port (such as a second ISP modem or cellular router).
2. **Health Checks** - Set which addresses FoilGateway checks, how often it checks them, and how many failed checks trigger a switch.
3. **Automatic Failover & Failback** - When the primary line drops, FoilGateway switches traffic to the backup line automatically. Once the primary line stays healthy again for the failback wait time, it switches back on its own.
4. **Manual Switch** - Use the **Switch to Backup** or **Return to Primary** buttons anytime to test your backup line or switch by hand. When Dual-WAN is turned on, a live status pill also appears at the top of the Dashboard.

### WAN Notices

- **Double NAT** - Another router is still ahead of FoilGateway. Put your ISP modem/router in Bridge Mode if you need port forwards or VPN to work from outside.
- **CGNAT** - Your ISP shares one public IP among customers. Incoming port forwards and WireGuard VPN cannot be reached from the internet.
- **169.254.x.x address** - No IP received from the modem. Check the WAN cable and restart the modem.

## DHCP Server and Leases

Go to **Router → DHCP**:

- **DHCP Server** - Set **LAN IP**, **Subnet**, **DHCP range start**, **DHCP range end**, and **Lease time**, then click **Save**.
- **DNS Servers (DHCP option 6)**:
  - When **DNS** module is **Off**: choose **From ISP** or **Custom** (enter external DNS IPs such as `9.9.9.9, 149.112.112.112` or your own DNS server's IP).
  - When **DNS** module is **On**: set the **DNS address** handed out to devices (defaults to FoilGateway's LAN IP).
- **DHCP Leases** - Shows each device's IP address, MAC address, and lease expiration. To give a device a permanent **DHCP Reservation**, open that device under **Devices → All Devices** and tick **Reserve**.

## VLANs

Go to **Router → VLANs** to isolate groups of devices (such as Main, Guest, and IoT).

### Add or Edit a VLAN

1. Click **Add VLAN**.
2. Enter a **VLAN ID** (`2` to `4094`), **Name**, and **Subnet / Gateway IP**.
3. Turn **DHCP** on or off for this VLAN and assign ports (tagged or untagged).
4. Click **Save**.

Use **Edit** or **Remove** on any custom VLAN.

### Inter-VLAN Rules

Click any cell in the **Inter-VLAN Rules** grid to switch traffic between two VLANs between **Allow** and **Block**.

### DNS Filtering By VLAN

When the **DNS** module is on, tick which VLANs use FoilGateway DNS filtering.

## Port Forwards, UPnP, and NAT Loopback

Go to **Router → Port Forwards**:

1. Click **Add Forward**.
2. Enter **Name**, **Protocol** (`TCP`, `UDP`, or `TCP + UDP`), **External Port** (or range), **Internal IP** (or pick a device), and **Internal Port**.
3. Click **Save**.

Toggle any forward on/off or click **Remove**.

- **UPnP** - Turn on to let devices (such as game consoles) request temporary port forwards automatically. Active UPnP mappings list below the switch.
- **NAT Loopback** - Turn on so devices on your LAN can open your forwarded services using your public IP or domain name.

## WireGuard VPN

Go to **Router → VPN** to connect into your home network from away.

### Server Setup

1. Turn **WireGuard** **On**.
2. Set **Listen Port** (`51820` default) and **Public Endpoint** (your public IP or dynamic DNS hostname).
3. Click **Save**.

### Add a Peer (Phone or Computer)

1. Click **Add Peer**.
2. Enter a name and pick **All Traffic** (all internet traffic goes through home) or **Home Network Only** (only home devices).
3. Click **Save**.
4. Scan the **QR Code** in the WireGuard mobile app, or click **Download Config** for a computer.

Turn peers off or **Remove** them at any time.

## QoS and SQM

Go to **Router → QoS** to keep video calls, gaming, and browsing responsive during heavy downloads or uploads.

- **Smart Queue Management (SQM)** - Turn **SQM** **On**, then either click **Auto-Tune** or enter your **Download** and **Upload** speeds (about 90% to 95% of your real speed) and click **Save**. Check **Latency Under Load** to verify responsiveness.
- **Device Priorities** - Set devices to **Highest**, **High**, **Normal**, or **Low** priority (also available on each device's page under **Devices**).


# DNS

Copyright (C) 2026 iBGeek

The **DNS** pages appear only when **DNS** is turned on under **Settings → Modules**. DNS works in both **Bridge** mode (with your existing router) and **Router** mode.

## Turning DNS On or Off

- **Turn On** - Go to **Settings → Modules** and turn **DNS** **On**. If another DNS server is already running on the gateway box, stop it first and click **Try Again**.
- **Turn Off** - Go to **Settings → Modules**, turn **DNS** **Off**, and click **Turn Off DNS**. Your lists, records, and settings stay saved.

## Overview

Go to **DNS → Overview** to see total queries today, percentage blocked, active blocklists, top blocked domains, and top devices.

- **Pause Blocking** - Click **15 Min**, **1 Hour**, or **Until I Resume** to temporarily pause DNS blocking for the whole network. Click **Resume** to turn it back on early.
- To pause DNS blocking for one device only, open that device under **Devices → All Devices**.

## Query Log

Go to **DNS → Query Log** to view the newest 500 DNS lookups.

- Filter by search text, device, or result (**All**, **Allowed**, **Blocked**).
- Click **Allow** on a blocked row to whitelist that domain immediately.
- Click **Block** on an allowed row to block that domain immediately.

## Blocklists

Go to **DNS → Blocklists** to manage domain blocklists:

- **Quick start** - Click **Add Starter Set (StevenBlack, OISD Small)**.
- **Add a custom list** - Paste a list URL (hosts file, domain list, or Adblock format), enter an optional name, and click **Add List**.
- **Updates** - Lists update automatically once a day. Click **Update** on one list or **Update All Now** to fetch immediately.
- **Enable / Disable / Remove** - Click **Turn off**, **Turn on**, or **Remove** on any list.
- To choose which lists apply to a specific device, open that device under **Devices → All Devices**.

## Upstreams

Go to **DNS → Upstreams** to choose which external DNS servers FoilGateway queries:

1. Select a provider from the list, or pick **Other server, by IP address**.
2. Choose **Plain**, **DNS over TLS**, or **DNS over HTTPS**.
3. For a custom encrypted server, enter its IP address and TLS certificate name.
4. Click **Add**.

### Lookup Security

- **DNSSEC** - Verifies signed DNS answers and drops invalid ones.
- **Encrypted Only** - Skips Plain upstreams so all upstream lookups stay encrypted.
- **Which Upstream Answers** - Choose **Share the Load**, **Fastest**, or **In Order**.

## Local Records and Conditional Forwarding

Go to **DNS → Local Records**:

- **Local Records** - Give local devices custom names (like `nas.home`). Enter the name, pick `A` (IPv4), `AAAA` (IPv6), or `CNAME`, enter the IP or target name, and click **Add**. Use **Edit** or **Remove** to change entries.
- **Conditional Forwarding** - Send lookups for a specific domain or IP range to another DNS server (such as a work network or another router). Enter the domain/range and server IP, then click **Add**.

## DNS Settings

Go to **DNS → DNS Settings**:

- **How Devices Use FoilGateway DNS**:
  - **When Router is Off (Bridge + DNS)** - Always **Caught**: FoilGateway answers all port 53 lookups automatically, even on devices with a hard-coded DNS IP, without changing your router.
  - **When Router is On (Router + DNS + DHCP)** - Choose **Handed Out** (sent via DHCP), **Caught** (catches port 53 lookups), or **Both**.
- **Cache** - Turn on to speed up repeat lookups. Set **Cache Size** and click **Save**, or click **Flush Cache** to clear it.
- **Rate Limit** - Slows down and alerts if a device exceeds the queries-per-minute limit.
- **Keep Query Log** - Choose **1 Day**, **7 Days**, or **30 Days**.
- **Block Encrypted DNS (Port 853)** - Blocks DNS over TLS on port 853 so devices cannot bypass DNS blocking.
- **DNS Rebinding Protection** - Blocks public domain names from returning private local IP addresses. Add trusted domain exceptions (one per line) and click **Save** if a local service needs one.
- **Restart DNS** - Restarts the DNS service.
- **Encrypted DNS in Browsers** - Follow the on-page steps to turn off Secure DNS / DoH in browsers and phones so they use FoilGateway DNS.


# Settings

Copyright (C) 2026 iBGeek

Open **Settings** from the top bar. Pages in order: **Network & Access**, **Certificates**, **Time and Location**, **Capture Log**, **Storage and Backups**, **Users**, **Notifications**, **View**, **Modules**, **Setup**, **Updates**, **Help**, **About**.

## Network & Access

- **Ports (WAN / LAN)** - Assign which sockets are **WAN** and **LAN** (plus **WAN 2** when the Router module is on). Click **Unlock WAN** and confirm to change the WAN port.
- **Gateway Address** - Choose automatic (**DHCP**) or a fixed IP address, gateway, and DNS. After setting a fixed IP, open the new URL and sign in before the countdown ends to keep it. When the Router module is on, change the gateway's LAN address under **Router → DHCP** instead.
- **Internet Speed Test** - Click **Run speed test** to measure Download speed, Upload speed, and HTTP response latency. Click **Cancel** to stop a running test.
- **Who Can Open This Page** - Pick **Anyone on the Home Network or the Router Side** or **Only Devices Behind the Gateway**, then click **Save**.
- **SSH** - Controls terminal (SSH) access to the gateway. LAN SSH is always available; use the switch to allow or block SSH from the WAN side.
- **Settings Port** - Change the HTTPS port used for these pages (`8443` by default).
- **Management Safety** - Turn Safety on or off and edit the list of always-allowed IPv4 or IPv6 addresses.

## Certificates

Go to **Settings → Certificates** to download the gateway certificate and stop browser security warnings. Follow the Windows, macOS, iPhone/iPad, or Android instructions shown on the page. Install it only on your own devices.

## Time and Location

Go to **Settings → Time and Location** to set 12/24-hour clock format, date format, and the **Location Database** used for Geo-Blocking. Click **Try Now** if a download stalls. Also shows gateway and FoilGateway uptime.

## Capture Log

Go to **Settings → Capture Log** to set how many days of log history to keep (up to 500,000 rows max), jump to the full log, or download log files.

## Storage and Backups

Go to **Settings → Storage and Backups** to store logs and backups on a USB drive or extra internal drive, and to schedule automatic backups.

### Use an Extra Drive

1. Plug in a USB drive or install an extra drive.
2. Select it under **External Storage**.
3. If the drive is not formatted as `ext4`, click **Erase and Format** (erases everything on that drive).
4. Click **Use This Drive**. FoilGateway moves logs and backups onto it.

If the drive is unplugged later, FoilGateway falls back to internal storage and shows a notice until the drive returns or you switch back.

### Scheduled Backups

1. Turn **Scheduled Backups** on.
2. Pick a schedule (**Daily**, **Weekly**, or **Custom**), time of day, and how many **Backups to Keep**.
3. Click **Save**.

### Rotating Auto-Snapshots

FoilGateway automatically keeps rotating configuration snapshots whenever settings change, so you can undo a bad change in one click:

- Open **Settings → Security → Storage & Backups** (or **Settings → Storage and Backups** in Classic v2).
- Under **Automatic Snapshots**, see the timestamp and summary of each saved snapshot.
- Click **Restore** on any snapshot to roll your settings back cleanly with the usual safety countdown.

### Manual Backups and Restore

- Click **Back Up Now** to create a backup immediately.
- Under **Kept Backups**, click **Download** to save a copy to your computer, **Restore** to load a backup (shows a summary before applying), or **Remove** to delete one.

## Users

Go to **Settings → Users** to manage web accounts and API keys.

- **Add User / Edit** - Create **Admin** accounts (full access) or **Custom** accounts (tick only the monitoring and action permissions they need). Web passwords must be at least 10 characters.
- **Your Password** (also **Password** at the top right of every page) - Change your own password and sign out other sessions.
- **Signed In** - View active sessions and click **Sign out** to end any session.
- **API Keys** - Tick **Use the API with a key** in a user's Edit dialog to create an `fgk_` key. Copy it right away (it is shown only once). Use **New Key** to replace it or **Revoke** to disable it.
- **Open the API Reference** - Lists available API endpoints, required permissions, and notification payload format. Changes made via the API must be confirmed with `POST /api/confirm` before the undo timer expires.

## Notifications

Go to **Settings → Notifications** to send signed JSON event webhooks (for example to Home Assistant).

1. Click **Add Destination**, enter a name and `http://` or `https://` URL (up to 10 destinations), and copy the **signing secret** shown once.
2. Tick the events you want to send (**new device**, **needs a look**, **blocked connections**, **audit**, **settings changed**, **update available**, **gateway started**, **sign-ins**).
3. Click **Send Test** to verify delivery.

Use **Edit**, **New Secret**, or **Remove** on any destination. Check **Recent Sends** for the last 50 deliveries (**Delivered**, **Retrying**, **Retried, delivered**, or **Not delivered**). Tick **Send to an address on this gateway or link-local** if your receiver runs on localhost or a link-local address.

## View

Go to **Settings → System → View** (or **Settings → View** in Classic v2) to:

- **Switch Layouts (New v3 vs Classic v2)** - Pick **New v3 Layout** (dark-mode shell, slim top status strip, grouped sub-tabs, and mobile slide-out menu) or **Classic v2 Layout** (original sidebar navigation). Every new v3 feature—including Dual-WAN, Quick Find (Ctrl+K), Quick Help, One-Click Self-Heal, Rotating Auto-Snapshots, Encrypted Backups, and Live Streaming Updates—works in both layouts. Your choice is saved immediately in your browser.
- **Dashboard Cards** - Turn individual Dashboard status cards on or off (saved on the gateway for every browser).

## Modules

Go to **Settings → Modules** to turn optional modules on or off:

- **Router** - Turns FoilGateway into your network router (DHCP, WAN, Multi-WAN, VLANs, Port Forwards, WireGuard VPN, QoS). Starts the guided 5-step setup wizard when turned on.
- **DNS** - Turns on built-in DNS ad/tracker blocking, query logging, upstreams, and local DNS records.

## Setup

Go to **Settings → Setup** to:

- **Run Setup Again** - Type `YES` to re-run the initial setup wizard (keeps users and API keys).
- **Restart FoilGateway** - Restarts the gateway service.
- **Passphrase-Encrypted Backup & Restore** - Save all ports, safety, firewall settings, lists, and device rules in one file. Enter a passphrase of at least 8 characters before clicking **Download Backup** to protect the file with Argon2id + AES-256-GCM encryption (or leave the passphrase blank for a plain backup). When restoring an encrypted backup, FoilGateway asks for the same passphrase before applying your settings. Admin accounts and web passwords are never included in backup files.
- **Roll Back** - Return to the previous software version when available.

## Updates

Go to **Settings → Updates** to check for and install new releases from GitHub.

- **Check Now** - Checks GitHub immediately for a newer release.
- **Secure Signed Updates & Pre-Install Self-Test** - Clicking **Install Update** downloads the release over HTTPS, verifies its cryptographic signature against FoilGateway's publisher key, and runs an automatic pre-install self-test on the new binary before restarting. Sign in within 10 minutes after restarting; if nobody signs in or the new version cannot start, FoilGateway rolls back to your previous version automatically.
- **Roll Back To Previous Version** - Restores the previous version and restarts.

If you ever need to update manually over SSH (keeps all settings):

```
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```

Omit `sudo` if you are signed in as `root`.

## Help

Go to **Settings → Help** to browse topics by tab, search across all chapters, or click **Download Manual** for an offline copy.

## About

Go to **Settings → About** to view the version, OS, architecture, board info, software license, **Download Manual**, and [Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1).


# If Something Breaks

Copyright (C) 2026 iBGeek

## Quick First Steps: Self-Heal & Auto-Snapshots

Before digging into cables or settings, try these two built-in recovery tools:

- **Run Self-Heal** - Open the **Dashboard** and click **Run Self-Heal** in the System Health card. FoilGateway checks firewall rules, DNS, network links, and services, repairs common issues automatically, and reports what it found.
- **Restore an Automatic Snapshot** - If a recent setting change caused trouble, open **Settings → Storage & Backups** and click **Restore** on a recent entry under **Automatic Snapshots** to return to a working configuration in one click.

## If You Can't Reach This Page

1. **Use a Safety computer.** Open the settings URL from a computer listed under **Management Safety** and sign in.
2. **Wait about 3 minutes.** Risky network changes undo themselves automatically if your browser loses contact before you click **Keep**.
3. **Use SSH.** Sign in over SSH and run `foilgw rollback` to restore your last working settings, or `foilgw rollback-version` to restore the previous software release.
4. **Power cycle.** Unplug the gateway, wait a few seconds, and plug it back in. Saved settings stay intact.

## Red Alert: Traffic Through the Gateway Is Blocked

If firewall rules fail to load, FoilGateway holds traffic and displays a red banner on every page (settings and SSH still work):

1. Click **Try Again** (the gateway also retries automatically every 30 seconds).
2. If this happened right after an update, click **Open Updates** and use **Roll Back To Previous Version**.
3. If you need internet access immediately while troubleshooting, an admin can click **Let Traffic Through Anyway** (turns off filtering until rules load or the gateway restarts).
4. Over SSH, run `journalctl -u foilgw` to read the error.

## An App or Website Stopped Working

1. Open **Devices → Troubleshooter** (or click the Dashboard alert).
2. Check the likely-cause line and click **Allow** beside the blocked site, address, or port.
3. If **DNS** is on, open **DNS → Query Log**, filter to that device, and click **Allow** on any blocked domain — or use **Pause Blocking** on **DNS → Overview** to test.
4. If you are in **Audit**, check **Firewall → Audit** and click **Allow · Permanent** for anything that should keep working.
5. Check **Firewall → Geo-Blocking** (untick a blocked country or add the site to **Whitelist**).
6. Check **Firewall → Protection Mode** (**Local Network Only** and **Block Everything** stop internet traffic).
7. If you just turned on **FortNox**, Strict Outbound or LAN Remote Desktop blocking may be the cause. Allow the app in **Troubleshooter**, or click **Reset To Normal** under **Firewall → Protection Levels**.

## Download Stuck (Geo-Blocking or Blocklists)

- For Geo-Blocking: go to **Settings → Time and Location**, read the error message, and click **Try Now**.
- For DNS Blocklists: go to **DNS → Blocklists**, read the error under the list, and click **Update**. Failed lists keep using their last working copy.

## Wrong WAN or LAN Port

Go to **Settings → Network & Access**, click **Unlock WAN**, fix the port assignment, and confirm before the undo timer runs out. If you lose access, wait 3 minutes for automatic rollback or use a Safety computer / SSH.

## Useful SSH Commands

- `foilgw rollback` - Restore the last working settings.
- `foilgw rollback-version` - Switch back to the previous installed version.
- `foilgw apply` - Re-apply saved settings and firewall rules.
- `foilgw show` - Print the active firewall rules (useful for support).
- `foilgw version` - Show the installed version.
- `foilgw verify-release SHA256SUMS SHA256SUMS.sig` - Verify downloaded release signatures.

## Still Stuck

Ask for help in [Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1).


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
- **Audit**, **Trusted** devices, device **Allow** entries, **Whitelist** entries, and explicitly opened incoming ports take precedence over country blocks.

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

Copyright (C) 2026 iBGeek

- **Audit** - Mode that lets traffic through while logging what would have been blocked.
- **Blacklist** - Domains, URLs, or IP addresses that are always blocked in both directions.
- **Block All** - Device policy that cuts one device off from all traffic to and through the gateway.
- **Block Everything** - Protection Mode that stops all traffic to and through the gateway except Safety computers.
- **Bridge** - Default mode where FoilGateway filters traffic between your existing router and your devices.
- **CGNAT** - Carrier-Grade NAT, where an ISP shares one public IP among customers (blocks incoming port forwards and VPN).
- **CIDR** - Shorthand for a range of IP addresses, such as `10.0.0.0/24`.
- **DHCP** - Hands out IP addresses automatically to devices on your network.
- **DNS** - Turns domain names like `example.com` into IP addresses.
- **DNS Blocklist** - A downloaded list of ad, tracker, or malware domains for the DNS module to block.
- **DNS Rebinding Protection** - Stops public domain names from returning private local IP addresses.
- **DNSSEC** - Cryptographic check that a DNS answer is genuine.
- **DoH / DoT** - Encrypted DNS: DNS over HTTPS (port 443) and DNS over TLS (port 853).
- **Double NAT** - Two routers running in a row (for example an ISP router ahead of FoilGateway in Router mode).
- **ext4** - Linux drive format used for external storage drives on FoilGateway.
- **Failover** - Multi-WAN mode that switches to a backup internet line if the main line drops.
- **FortNox** - Strict Protection Level with telemetry blocking, DoT blocking, Strict Outbound, and LAN Remote Desktop blocking turned on.
- **Geo-Blocking** - Blocks traffic to and from selected countries in both directions.
- **HTTPS** - Encrypted web connection used to open FoilGateway settings.
- **IPv4 / IPv6** - The two versions of internet addresses.
- **LAN** - The network side toward your switch, Wi-Fi, and devices.
- **Local Network Only** - Blocks internet access while keeping local network access.
- **Local Record** - A custom local domain name (like `nas.home`) pointing to a device on your network.
- **MAC** - A device's hardware network address. Phones may rotate it for privacy.
- **NAT Loopback** - Lets local devices reach your own port-forwarded services using your public IP or domain name.
- **Needs a Look** - Capture Log filter showing unhandled alerts and events.
- **Port** - A numbered channel for a service (for example `443` for HTTPS or `3389` for Remote Desktop).
- **Port Forward** - Sends incoming internet traffic on a chosen port to a specific device on your LAN.
- **PPPoE** - Username/password internet login used by some ISPs on the WAN port.
- **QoS / SQM** - Traffic prioritization and Smart Queue Management to keep calls and gaming smooth under heavy load.
- **Router Mode** - Optional module that makes FoilGateway your router (DHCP, WAN, VLANs, Port Forwards, VPN, QoS).
- **Safety** - List of IP addresses that can always reach the settings pages and SSH.
- **SSH** - Command-line terminal login to the gateway.
- **Static IP** - A manually entered fixed IP address instead of automatic DHCP.
- **Strict Outbound** - Allows new outbound connections only on previously used ports, DNS, Allows, Whitelist, and Trusted devices.
- **Telemetry** - Usage and diagnostic data devices send back to manufacturers or third parties.
- **Threat Lists** - Daily-updated lists of known malicious networks and botnet servers.
- **Trusted** - Device policy that skips Blacklist, Threat Lists, and Geo-Blocking.
- **Undo / Rollback Timer** - Countdown that automatically reverts a risky network change if you do not confirm it.
- **UPnP** - Lets local devices request temporary port forwards automatically.
- **Upstream DNS** - The external DNS server FoilGateway asks when looking up a domain.
- **VLAN** - A virtual local network that separates groups of devices (such as Guest or IoT) on the same hardware.
- **WAN** - The port connected toward your modem or router.
- **Whitelist** - Domains, URLs, or IP addresses that are always allowed.
- **WireGuard** - Built-in VPN server in Router mode for connecting to your home network from away.

