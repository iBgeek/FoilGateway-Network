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
