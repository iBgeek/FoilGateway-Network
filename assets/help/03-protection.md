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
