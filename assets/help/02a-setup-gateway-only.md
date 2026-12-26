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
