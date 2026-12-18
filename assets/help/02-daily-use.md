# Daily Use

Copyright (C) 2026 iBGeek

What you see on your screens depends on which modules are turned on under **Settings → Modules**.

## Every Setup (Gateway, Router, and DNS)

### Dashboard

Home screen after sign-in. Choose which top status cards appear under **Settings → View**:

- **Mode** - Current Protection Mode and telemetry blocking state.
- **Traffic Path** - Shows if traffic is crossing the gateway and if filtering is active.
- **WAN Speed / LAN Speed** - Live upload and download rates.
- **Countries Now** - Countries with active traffic. Click to view the list.
- **Devices Online** - Count of recently active devices.
- **CPU Load, CPU Temperature, Disk, Memory** - Gateway hardware status.
- **Blocked Today** - Total packets blocked today. Click to open today's blocked rows in **Capture Log**.

Below the cards are the **Map** and live **Connections** table.

### Map

- **Traffic Only** - Shows live traffic passing through the gateway. Hover over a dot for devices, destinations, direction, and speed.
- **Blocked Connection Attempts** - Shows recently blocked attempts (last 1 to 2 minutes).
- **Pause Motion / Play Motion** - Pauses or resumes animation.
- **Full Screen** - Expands the map (`Esc` exits).

### Alerts

- **Clear** - Removes one alert from the Dashboard (stays in **Capture Log**).
- **Clear All Shown** - Clears all currently filtered alerts.
- **Mark Handled / Keep It Blocked** - Stops repeat alerts for that exact device, address, and port.
- **Hear About This Again** - Re-enables alerts for that device, address, and port.

### Devices

Go to **Devices → All Devices**. Search or filter by **Online**, **New**, **Blocked or Local Network Only**, or **Trusted**. Click any device to manage:

- **Name** - Enter a name and click **Save Name**.
- **Policy** - Set **Trusted**, **Normal**, **Local Network Only**, or **Block All**, then confirm.
- **Telemetry** - Choose **Follow Firewall**, **Always Block**, or **Never Block**.
- **Audit** - Put just this device into Audit mode.
- **Websites and Addresses** - Add entries to **Block It** or **Allow It** for this device only.
- **Connections Now** - Live connections for this device.
- **Ports** - Open **Port Settings For This Device**.
- **More** - Forget or block the device immediately.

### Troubleshooter

Use **Devices → Troubleshooter** when an app or site fails on a device:

1. Select the device.
2. Filter by **All attempts**, **Stopped only**, or **Audit allowed only**.
3. Check the likely-cause line and click **Allow** beside any blocked address or port the device needs.

### Capture Log

Go to **Capture Log** to search and export history. Filter by **Needs a Look**, kind (**All**, **Blocked**, **Devices**, **Alerts**, **Audit**, **DHCP**, **Settings**, **Downloads**), search text, **Today**, or date range. Click **Download** to export.

## When Router Module Is On (Routing & DHCP)

These extra controls appear when **Router** is turned on under **Settings → Modules**:

- **On a Device's Page (Devices → All Devices)**:
  - **DHCP Reservation** - Tick **Reserve** to always give the device the same IP address.
  - **VLAN** - Shown when more than one VLAN exists; click a VLAN to move the device.
  - **QoS Priority** - Set device priority to **Highest**, **High**, **Normal**, or **Low**.
- **Router → Overview** - Check WAN status, active DHCP leases, VLANs, port forwards, WireGuard VPN peers, and SQM at a glance.
- **Router → DHCP** - View active **DHCP Leases** and lease expiration times.

## When DNS Module Is On (DNS Filtering)

These extra controls appear when **DNS** is turned on under **Settings → Modules**:

- **On a Device's Page (Devices → All Devices)**:
  - **DNS Blocklists** - Tick or untick which blocklists apply to this device.
  - **Pause DNS blocking for this device** - Pause for **15 Min**, **1 Hour**, or **Until I Resume**.
- **DNS → Overview** - Check total lookups, block percentage, and use **Pause Blocking** network-wide if a site breaks temporarily.
- **DNS → Query Log** - Search recent lookups by device or domain, and click **Allow** or **Block** directly on any row.
