# Router & DHCP

Turn on the **Router** module under **Settings → System → Modules** (Classic v2: **Settings → Modules**) when you want FoilGateway to replace your existing home router. It provides NAT (sharing one internet IP with your home devices), DHCP (handing out LAN IP addresses automatically), VLANs, Port Forwards, WireGuard VPN, QoS/SQM traffic shaping, and Dual-WAN failover.

## Overview

Open **Router → Overview** to see:

- **WAN** status (**Up**, **Failover**, **Connecting**, or **Down**) and **WAN IP** (including **CGNAT** or **Double NAT** indicators if your upstream connection is behind another router or carrier NAT).
- **DHCP Leases** count, live tracked **Connections**, and live **Download** / **Upload** speeds.
- **Ports** tiles showing link speed and live traffic per physical Ethernet port.
- **WAN** summary details and recent **WAN Events**.

## WAN & IPv6

Open **Router → WAN** to configure your primary internet connection:

- **Connection type** — Choose **DHCP** (most cable and fiber modems), **Static IP** (enter Address, Subnet mask, and Gateway from your ISP), or **PPPoE** (enter ISP Username and Password; requires `pppd` on the gateway).
- **MTU** — Leave at the default unless your ISP specifies a custom MTU.
- **MAC address clone (optional)** — Available on **DHCP** WAN if your ISP locks service to your previous router's MAC address.
- **WAN IPv6** — Choose **DHCPv6-PD** (prefix delegation `/56`, `/60`, or `/64`), **Static** (IPv6 address and gateway), or **Off**.

## Dual-WAN Failover

Open **Router → Dual-WAN** for continuous health checks, automatic failover, automatic failback, and manual switching between your primary and backup internet lines:

- **Dual-WAN Status** — Shows whether failover is **On**, which connection is active (**Primary WAN** or **Backup WAN**), whether each line is answering health checks, **Failovers so far**, and timestamps for **Last switch** and **Last health check**.
- **Switch Active WAN** — Click **Use Primary WAN**, **Use Backup WAN**, or **Automatic** anytime to test your backup line or hand control back to automatic failover.
- **Dual-WAN Settings** — Enable failover, choose the **Backup WAN port** and connection type (**DHCP** or **Static IP**), set **Health check targets (host:port)** (for example `1.1.1.1:53, 9.9.9.9:53`), configure **Check every (seconds, 2 to 60)**, **Failed checks before failover (1 to 20)**, **Good checks before moving back (1 to 30)**, and toggle **Move back to the primary WAN by itself when it recovers**.

## DHCP & Reservations

Open **Router → DHCP** to configure your home network addressing:

- Set **LAN IP**, **Subnet** (`/22` through `/26`), **DHCP range start**, **DHCP range end**, and **Lease time** (1 hour to 1 week).
- **DNS servers** — When the **DNS** module is on, FoilGateway hands out its own LAN IP by default (or another IP on the subnet). When the **DNS** module is off, choose **From ISP** or **Custom** DNS servers.
- **DHCP Leases** — Lists active leases with device name, MAC address, IP, and lease time remaining. To reserve a permanent IP for a device, open **Devices**, select the device, and tick **Reserve `<IP>` for this device**.

## VLANs (Separate Virtual Networks)

Open **Router → VLANs** to isolate groups of devices (such as IoT smart-home devices or guests) from your main computers. Your network switch must support **802.1Q VLAN tagging** to carry multiple VLANs over one cable.

- Click **Add VLAN** and enter a **Name**, **Tag (2 to 4094)**, **Subnet** (for example `192.168.20.0/24`), and **DHCP range start / end**.
- **Inter-VLAN Rules** — Click **Edit Rules** to set whether each VLAN is **Allowed** or **Blocked** from starting connections to another VLAN or to **WAN**. New VLANs start **Blocked** to other VLANs, **Allowed** from your main LAN, and **Allowed** to WAN.
- **DNS Filtering By VLAN** — When the **DNS** module is on, choose whether each VLAN uses **Every list that's on** or **Only these lists**.

## Port Forwards, UPnP & NAT Loopback

Open **Router → Port Forwards** to forward incoming internet traffic to a device on your LAN (for example, a game server or self-hosted service):

- Under **Add a port forward**, enter **Name**, **Protocol** (**TCP**, **UDP**, or **Both**), **External Port**, pick the target **Device**, enter **Internal Port**, and click **Add**.
- **UPnP** — Lets games and apps open ports automatically. **Off** is safer. When **On**, active UPnP mappings appear in the table with a **Close** button.
- **NAT Loopback** — Lets LAN devices reach your own port-forwarded services using your public WAN IP address.

## WireGuard VPN

Open **Router → VPN** to securely connect to your home network from your phone or laptop while away:

1. Toggle **WireGuard** **On**, review **Listen port** (default UDP port shown) and **Tunnel subnet**, and click **Save**.
2. Under **WireGuard Peers**, click **Add Peer**.
3. Enter a peer **Name** (for example `Phone` or `Laptop`), choose **Allowed IPs** (**Everything** to route all internet + LAN traffic through home, or **Trusted only** for trusted home access), and click **Add Peer**.
4. Scan the QR code with the **WireGuard** app on your phone or tablet, or click **Download Config** for a computer. You can display a peer's QR code again anytime with **Show QR**, or revoke access with **Remove**.

## QoS & SQM (Traffic Shaping)

Open **Router → QoS** to keep video calls and gaming smooth even when someone starts a large download or upload:

- Click **Set Up SQM For Me** to run a 20-second speed measurement and automatically tune SQM (Smart Queue Management) limits just below your real line speed.
- Once set up, you can adjust **Download** and **Upload** limits (`Mb/s`) or toggle **Auto-tune** manually.
- **QoS Priorities** — Calls and video meetings (**Highest**), games (**High**), general traffic (**Normal**), big downloads and updates (**Low**). You can also set per-device priority on each device's card under **Devices**.
- Note: SQM requires Linux kernel traffic-shaping modules (`CAKE` or `HTB/TBF + fq_codel`). If the host kernel lacks them, FoilGateway shows a notice and your network continues running normally without SQM.
