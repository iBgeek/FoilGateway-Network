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
