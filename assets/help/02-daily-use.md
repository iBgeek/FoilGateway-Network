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
