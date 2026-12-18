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
