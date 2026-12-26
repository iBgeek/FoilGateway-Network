# Setup: Router + DHCP (ISP DNS)

Use this setup when you want FoilGateway to replace your existing home router, providing NAT (shares one internet connection among your devices) and DHCP (automatically gives devices IP addresses), while keeping your internet provider's DNS servers.

## Wiring

`Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP (in AP or Bridge Mode) / Devices`

If you have a separate Wi-Fi router, switch it to **Access Point (AP) mode** or **Bridge mode** (passes traffic through without acting as a router) so only FoilGateway is acting as the router and DHCP server.

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**).
   - On **Mode**, pick **Between Internet and Switch**.
   - On **Ports**, choose the ports for **WAN** (the cable going out to your internet/router) and **LAN** (the cable going to your switch, Wi-Fi, or devices).
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**).
3. Make sure **DNS** is **Off**, then click the switch next to **Router** to start the 5-step **Turn On Router** wizard:
   - **Check** — Verifies your WAN port, LAN port, whether another router is still answering, address clashes, and your Management safety computers. Nothing changes yet.
   - **WAN** — Pick your internet connection type (**DHCP** for most cable/fiber modems, **Static IP**, or **PPPoE** with username/password for DSL or some fiber providers) and IPv6 mode (**DHCPv6-PD**, **Static**, or **Off**).
   - **DHCP** — Review the LAN IP (for example `192.168.1.1`), subnet (`/24`), DHCP address range, and lease time. Because the **DNS** module is off, DHCP will hand out your ISP's DNS servers automatically.
   - **Review** — Verify all settings and note the new gateway address shown (`https://<LAN-IP>:8443`).
   - **Switch Over** — Click **Switch Over Now**.
4. Devices will briefly reconnect (up to a minute) to receive new DHCP leases. Open the new gateway address if prompted and click **Keep Router Setup** within the 3-minute countdown. If you do not click it, FoilGateway reverts to bridge mode automatically.
5. Open **Router → Overview** and confirm **WAN** shows **Up** and **DHCP Leases** is handing out addresses.
6. To give any device a permanent LAN IP, open **Devices**, select the device, and tick **Reserve `<IP>` for this device**.
7. Open **Firewall → Protection → Mode** (Classic v2: **Firewall → Protection Mode**) and choose **Normal** (or **Audit** first, which logs what would be blocked without blocking it).
