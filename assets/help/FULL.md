# Getting Started

Copyright (C) 2026 iBGeek

## What FoilGateway Does

**FoilGateway Network** sits on your network between your internet connection and your devices. It watches, logs, and blocks unwanted traffic for everything behind its **LAN** port (switches, Wi-Fi, and devices). Anything plugged in upstream of the **WAN** port is not covered.

You can run FoilGateway in two ways:

- **Bridge (default)** - Sits between your existing router and your switch or Wi-Fi. Your router keeps handing out IP addresses while FoilGateway filters traffic.
- **Router** - Replaces your router. FoilGateway connects to your modem, hands out IP addresses (DHCP), and adds VLANs, port forwards, WireGuard VPN, and QoS. Turn it on under **Settings → Modules**.

You can also turn on the **DNS** module under **Settings → Modules** to block ads and trackers by domain name across your network.

## First Setup

Open the gateway in a browser over HTTPS (for example `https://10.10.10.3:8443`). Your browser will show a certificate warning the first time. Continue past the warning, or install the gateway certificate later under **Settings → Certificates**.

Follow the setup steps in order:

1. **Welcome** - Click **Start**.
2. **Admin** - Enter a sign-in name and a password of at least 10 characters.
3. **Mode** - Pick where FoilGateway sits: **Between Internet And Switch** or **Between Router And Switch**.
4. **Ports** - Pick your **WAN** port (cable to your router or modem) and one or more **LAN** ports (cable to your switch, Wi-Fi, or devices). Click **Blink** to flash a port's light so you can tell which socket it is.
5. **Settings Port** - Pick the HTTPS port for these pages (`8443` by default).
6. **Safety** - Leave **Management Safety** on, check that your current computer's IP address is in the list (add others separated by commas), and choose what **New Devices** get (**Normal** or **Local Network Only**).
7. **Review** - Check your choices.
8. **Apply** - Saves your setup and connects the ports. When the page reloads, sign in and open the **Dashboard**.

## Management Safety

**Safety** keeps a list of computers (by IPv4 or IPv6 address) that can always open these settings pages and connect over SSH, even if a firewall mode blocks everything else. Signing in is still required.

To edit the list later, go to **Settings → Network & Access**.

## Undo Timer

Changes that could cut off your access start an undo countdown (about 3 minutes). Click **Keep** to confirm the change. If your browser loses the gateway before you confirm, the change undoes itself automatically.

## What to Do Right After Setup

1. Open **Dashboard**. Fresh installs start in **Audit** mode (watches traffic and logs what would be blocked without blocking yet).
2. Open **Devices**, click unnamed devices, and give them clear names (**Save Name**).
3. When you are ready to start blocking, click **Leave Audit · Apply Normal** and confirm.
4. Open **Firewall → Best Practices** to answer a few quick questions and apply recommended settings.
5. Optional: Open **Settings → Modules** to turn on the **Router** module or the **DNS** module.
6. When you no longer need to open settings from the router side, go to **Settings → Network & Access** and set **Who Can Open This Page** to **Only Devices Behind the Gateway**.


# Daily Use

Copyright (C) 2026 iBGeek

## Dashboard

**Dashboard** is the home screen after sign-in. Turn individual top cards on or off under **Settings → View**.

- **Mode** - Current Protection Mode and whether telemetry blocking is on.
- **Traffic Path** - Shows whether traffic is passing through the gateway and whether filtering is active.
- **WAN Speed / LAN Speed** - Live upload and download rates.
- **Countries Now** - Number of countries with active traffic. Click to see the list.
- **Devices Online** - Number of devices seen recently.
- **CPU Load, CPU Temperature, Disk, Memory** - Gateway hardware status.
- **Blocked Today** - Total packets blocked today. Click to open today's blocked entries in **Capture Log**.

Below the cards are the **Map** and the live **Connections** table.

### Map

Shows active traffic or recent blocked attempts by country.

- **Traffic Only** - Shows live traffic passing through the gateway. Hover over a dot to see devices, destinations, direction, and speed.
- **Blocked Connection Attempts** - Shows blocked attempts from the last 1 to 2 minutes.
- **Pause Motion / Play Motion** - Pauses or resumes the map animation.
- **Full Screen** - Expands the map. Press `Esc` to exit.

### Alerts

Alerts list items that need attention, such as a new device, an Audit match, or a rule problem.

- **Clear** - Removes one alert from the Dashboard (it stays in **Capture Log**).
- **Clear All Shown** - Clears every alert currently shown in the list. Filter first if you only want to clear a subset.
- **Mark Handled / Keep It Blocked** - Stops repeat alerts for that exact device, address, and port.
- **Hear About This Again** - Turns alerts back on for that device, address, and port.

## Devices

Go to **Devices → All Devices** to see every device on your network. Use the search box and filters (**Online**, **New**, **Blocked or Local Network Only**, **Trusted**) to find a device.

Click any device to manage it:

- **Name** - Type a name and click **Save Name**.
- **Policy** - Choose **Trusted**, **Normal**, **Local Network Only**, or **Block All**, then confirm.
- **DHCP Reservation** (when Router module is on) - Tick **Reserve** to always give this device the same IP address.
- **VLAN** (when Router module is on and multiple VLANs exist) - Move the device to a different VLAN.
- **QoS Priority** (when Router module is on) - Set priority to **Highest**, **High**, **Normal**, or **Low**.
- **Telemetry** - Choose **Follow Firewall**, **Always Block**, or **Never Block**.
- **DNS Blocklists** (when DNS module is on) - Tick which blocklists apply to this device, or pause DNS blocking for **15 Min**, **1 Hour**, or **Until I Resume**.
- **Audit** - Put just this device in Audit mode to log what would be blocked without stopping it.
- **Websites and Addresses** - Add entries to **Block It** or **Allow It** for this device only.
- **Connections Now** - View live connections for this device.
- **Ports** - Jump to **Port Settings For This Device**.
- **More** - Forget the device or block it immediately.

## Troubleshooter

Use **Devices → Troubleshooter** when an app or website stops working on a device.

1. Pick the device from the list.
2. Choose a filter: **All attempts**, **Stopped only**, or **Audit allowed only**.
3. Check the likely-cause line at the top.
4. Click **Allow** beside the blocked site, address, or port to let it through.

## Capture Log

Go to **Capture Log** to search and download past events.

- Filter by **Needs a Look**, event kind (**All**, **Blocked**, **Devices**, **Alerts**, **Audit**, **DHCP**, **Settings**, **Downloads**), search text, **Today**, or a custom date range.
- Click **Download** to export matching rows.
- Change how many days of history are kept under **Settings → Capture Log**.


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

## Turning On the Router Module

Turn on **Router** when you want FoilGateway to replace your existing router and hand out IP addresses on your network.

1. Go to **Settings → Modules** and click **Turn On Router**.
2. Follow the 5-step wizard:
   - **Check** - Confirms your WAN and LAN ports are ready.
   - **WAN** - Pick how your internet connects (**DHCP**, **Static IP**, or **PPPoE**).
   - **DHCP** - Pick your LAN IP address and the IP range to hand out to devices.
   - **Review** - Check all settings before switching.
   - **Switch Over** - Applies Router mode and starts a 5-minute countdown.
3. Move your modem cable to FoilGateway's **WAN** port if needed, open the new LAN address shown on screen, sign in, and click **Keep Router Mode**. If you do not confirm before the timer ends, FoilGateway returns to Bridge mode automatically.

To turn Router off later, go to **Settings → Modules** and switch **Router** off.

## Overview

Go to **Router → Overview** to see your WAN link and IP addresses, active DHCP leases, VLAN count, port forwards, WireGuard peers, and SQM status at a glance.

## WAN (Internet Connection)

Go to **Router → WAN** to configure your internet connection:

- **IPv4 Connection Type** - Choose **DHCP** (most home connections), **Static IP** (enter IP, subnet, gateway, and DNS from your ISP), or **PPPoE** (enter ISP username and password). Set **VLAN Tag** or **MTU** only if your ISP requires them, then click **Save**.
- **IPv6** - Choose **Automatic (DHCPv6-PD)**, **Static**, or **Off**, then click **Save**.
- **Second WAN (Multi-WAN)** - To use a second internet line, first assign a **WAN 2** port under **Settings → Network & Access**. Then on **Router → WAN**, choose:
  - **Failover** - Uses WAN 1 normally and switches to WAN 2 automatically if WAN 1 goes down.
  - **Load Balance** - Shares traffic across both lines according to the weights you set.

### WAN Status Notices

- **Double NAT** - Another router is still sitting ahead of FoilGateway. Put your ISP modem/router into Bridge Mode if you need port forwards or VPN to work cleanly.
- **CGNAT** - Your ISP shares one public IP among customers. Incoming port forwards and WireGuard VPN cannot be reached from the internet on CGNAT.
- **169.254.x.x address** - FoilGateway received no IP from the modem. Check the WAN cable and restart the modem.

## DHCP and Leases

Go to **Router → DHCP** to control local IP addresses:

- **DHCP Server** - Set your gateway **LAN IP**, **Subnet**, **Start / End** address range, **Lease Time**, and **DNS Server**, then click **Save**.
- **DHCP Leases** - Lists every device with an IP lease. Click **Reserve** to always give a device the same IP address, or **Remove Reservation** to make it automatic again. You can also set a reservation on a device's own page under **Devices**.

## VLANs

Go to **Router → VLANs** to separate devices onto isolated networks (for example, Main, Guest, and IoT).

### Add or Edit a VLAN

1. Click **Add VLAN**.
2. Enter a **VLAN ID** (`2` to `4094`), a **Name**, and a **Subnet / Gateway IP**.
3. Choose whether **DHCP** is on for this VLAN and assign ports (tagged or untagged).
4. Click **Save**.

Use **Edit** or **Remove** on any custom VLAN row.

### Inter-VLAN Rules

Use the **Inter-VLAN Rules** grid to control whether devices on one VLAN can reach another VLAN. Click a cell to switch between **Allow** and **Block**.

### DNS Filtering By VLAN

When the **DNS** module is on, tick which VLANs should use FoilGateway DNS filtering.

## Port Forwards, UPnP, and NAT Loopback

Go to **Router → Port Forwards** to let incoming internet traffic reach a specific device on your network:

1. Click **Add Forward**.
2. Enter a **Name**, **Protocol** (`TCP`, `UDP`, or `TCP + UDP`), **External Port** (or range), **Internal IP** (or pick a device), and **Internal Port**.
3. Click **Save**.

Toggle any forward on or off, or click **Remove** to delete it.

- **UPnP** - Turn on to let devices (such as game consoles) open temporary port forwards automatically. Active UPnP mappings appear below the switch.
- **NAT Loopback** - Turn on so devices inside your home network can open your forwarded services using your public IP address or domain name.

## WireGuard VPN

Go to **Router → VPN** to connect to your home network securely when away.

### Set Up the Server

1. Turn **WireGuard** on.
2. Enter the **Listen Port** (`51820` default) and your **Public Endpoint** (your public IP address or dynamic DNS hostname).
3. Click **Save**.

### Add a Device (Peer)

1. Click **Add Peer**.
2. Enter a name (for example `Phone` or `Laptop`) and choose **All Traffic** (sends all internet traffic through home) or **Home Network Only** (only reaches home devices).
3. Click **Save**.
4. On a phone or tablet, scan the **QR Code** in the WireGuard app. On a computer, click **Download Config** and import the file into WireGuard.

You can turn a peer off or **Remove** it at any time.

## QoS and SQM

Go to **Router → QoS** to keep video calls, gaming, and browsing smooth when someone downloads or uploads large files.

### Smart Queue Management (SQM)

1. Turn **SQM** on.
2. Either click **Auto-Tune** to measure your internet speed and fill in limits automatically, or type your **Download** and **Upload** speeds (about 90% to 95% of your real connection speed) and click **Save**.
3. Check **Latency Under Load** to see responsiveness while traffic is running.

### Device Priorities

Set any device to **Highest**, **High**, **Normal**, or **Low** priority. You can also change a device's priority on its own page under **Devices**.


# DNS

Copyright (C) 2026 iBGeek

## Turning On the DNS Module

Go to **Settings → Modules** and turn **DNS** on. A **DNS** tab appears in the top navigation bar.

## Overview

Go to **DNS → Overview** to view total lookups today, percentage blocked, active blocklists, top blocked domains, and top devices.

### Pause Blocking

If a website or app is broken by a blocklist and you need it immediately, click **15 Min**, **1 Hour**, or **Until I Resume** under **Pause Blocking**. Click **Resume** to turn blocking back on early.

You can also pause DNS blocking for a single device on its page under **Devices**.

## Query Log

Go to **DNS → Query Log** to see the newest 500 domain lookups from your devices.

- Filter by search text, device, or result (**All**, **Allowed**, **Blocked**).
- Click **Allow** on any blocked row to whitelist that domain immediately.
- Click **Block** on any allowed row to block that domain immediately.

## Blocklists

Go to **DNS → Blocklists** to manage domain blocklists (ads, trackers, malware).

### Add Blocklists

- **Quick start** - Click **Add Starter Set (StevenBlack, OISD Small)** to add a ready-to-use set.
- **Add your own** - Paste a list URL (hosts file, domain list, or Adblock format), add an optional name, and click **Add List**.

### Manage Blocklists

- Lists update automatically once per day.
- Click **Update** on a single list or **Update All Now** to fetch fresh copies immediately.
- Click **Turn off**, **Turn on**, or **Remove** on any list.
- To pick which blocklists apply to a specific device, open that device under **Devices → All Devices**.

## Upstreams

Go to **DNS → Upstreams** to choose which DNS servers FoilGateway asks when looking up uncached domains.

### Add an Upstream

1. Pick a provider from the dropdown, or choose **Other server, by IP address**.
2. Pick a protocol: **Plain**, **DNS over TLS**, or **DNS over HTTPS**.
3. If using a custom encrypted server, enter its IP address and TLS certificate name.
4. Click **Add**.

Use **Turn off**, **Turn on**, or **Remove** on any upstream row.

### Lookup Security

- **DNSSEC** - Verifies signed DNS answers and drops invalid ones.
- **Encrypted Only** - Skips Plain upstreams so all lookups stay encrypted.
- **Which Upstream Answers** - Choose **Share the Load**, **Fastest**, or **In Order**.

## Local Records and Conditional Forwarding

Go to **DNS → Local Records**:

- **Local Records** - Give local devices easy names (like `nas.home`). Enter the name, pick `A` (IPv4), `AAAA` (IPv6), or `CNAME` (alias), enter the IP or target name, and click **Add**. Click **Edit** or **Remove** to update existing records.
- **Conditional Forwarding** - Send lookups for a specific domain or IP range to a chosen DNS server (such as a work network or another router). Enter the domain or range and the server IP, then click **Add**.

## DNS Settings

Go to **DNS → DNS Settings**:

- **How Devices Use FoilGateway DNS**:
  - In Bridge mode, this stays on **Caught** (FoilGateway answers all port 53 lookups automatically, even on devices with a hard-coded DNS server).
  - In Router mode, choose **Handed Out** (given to devices via DHCP), **Caught** (catches port 53 lookups), or **Both**.
- **Cache** - Turn on to speed up repeat lookups. Set **Cache Size** and click **Save**, or click **Flush Cache** to clear saved answers.
- **Rate Limit** - Slows down and flags any device that exceeds the queries-per-minute limit.
- **Keep Query Log** - Choose **1 Day**, **7 Days**, or **30 Days**.
- **Block Encrypted DNS (Port 853)** - Blocks DNS over TLS on port 853 so devices cannot bypass DNS blocking.
- **DNS Rebinding Protection** - Blocks public domain names from returning private local IP addresses. Add trusted domain exceptions (one per line) and click **Save** if a local service needs one.
- **Restart DNS** - Restarts the DNS service if needed.
- **Encrypted DNS in Browsers** - Follow the on-page steps to turn off Secure DNS / DoH in Chrome, Edge, Firefox, Safari, iOS, or Android so those apps use FoilGateway DNS.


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

Go to **Settings → View** to turn individual Dashboard status cards on or off.

## Modules

Go to **Settings → Modules** to turn optional modules on or off:

- **Router** - Turns FoilGateway into your network router (DHCP, WAN, Multi-WAN, VLANs, Port Forwards, WireGuard VPN, QoS). Starts the guided 5-step setup wizard when turned on.
- **DNS** - Turns on built-in DNS ad/tracker blocking, query logging, upstreams, and local DNS records.

## Setup

Go to **Settings → Setup** to:

- **Run Setup Again** - Type `YES` to re-run the initial setup wizard (keeps users and API keys).
- **Restart FoilGateway** - Restarts the gateway service.
- **Download Backup / Restore** - Save a settings backup file or restore one from your computer.
- **Roll Back** - Return to the previous software version when available.

## Updates

Go to **Settings → Updates** to check for and install new releases from GitHub.

- **Check Now** - Checks GitHub immediately for a newer release.
- **Install Update** - Downloads, verifies the signature, installs, and restarts FoilGateway. Sign in within 10 minutes after restarting; if nobody signs in, FoilGateway rolls back automatically.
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

## If You Can't Reach This Page

1. **Use a Safety computer.** Open the settings URL from a computer listed under **Management Safety** and sign in.
2. **Wait about 3 minutes.** Risky network changes undo themselves automatically if your browser loses contact before you click **Keep**. (Router switch-over uses a 5-minute timer.)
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

