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
