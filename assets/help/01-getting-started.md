# Getting Started

Copyright (C) 2026 iBGeek

## Choose Your Setup

FoilGateway Network can run in several setups depending on which jobs you want it to handle. Pick the setup that matches your network:

- **1. Gateway Only (Firewall Bridge)** - FoilGateway filters traffic between your existing router and your switch/Wi-Fi. Your existing router keeps handling routing, DHCP, and DNS.
- **2. Gateway + DNS Server** - FoilGateway filters traffic as a bridge AND blocks ads/trackers by domain name. Your existing router keeps handling routing and DHCP.
- **3. Gateway + Router + DHCP (External or ISP DNS)** - FoilGateway replaces your router and hands out IP addresses (DHCP). Devices use your ISP's DNS or another DNS server you specify (such as Pi-hole or Quad9).
- **4. Gateway + Router + DNS Server + DHCP Server (All-in-One)** - FoilGateway handles everything: firewall, routing, DHCP, and DNS blocking.

Every setup starts with the **First Setup** wizard below (which starts in **Gateway Only** mode). Then follow the section for your chosen setup.

## First Setup (Required for All Setups)

Open FoilGateway in a browser over HTTPS (for example `https://10.10.10.3:8443`). Continue past the first-time browser certificate warning (you can install the gateway certificate later under **Settings → Certificates**).

Complete the setup wizard in order:

1. **Welcome** - Click **Start**.
2. **Admin** - Create your sign-in name and a password of at least 10 characters.
3. **Mode** - Pick where FoilGateway sits: **Between Internet And Switch** or **Between Router And Switch**.
4. **Ports** - Pick your **WAN** port (toward your modem or router) and one or more **LAN** ports (toward your switch, Wi-Fi, or devices). Click **Blink** to flash a port's light to identify the socket.
5. **Settings Port** - Keep `8443` or enter another HTTPS port.
6. **Safety** - Leave **Management Safety** on, confirm your current computer's IPv4 or IPv6 address is listed, and pick what **New Devices** get (**Normal** or **Local Network Only**).
7. **Review** - Check your settings.
8. **Apply** - Saves and connects the ports. When the page reloads, sign in and open **Dashboard**.

Fresh installs start in **Audit** mode (logs what would be blocked without blocking yet).

## Setup 1: Gateway Only (Firewall Bridge)

Use this when you already have a router, DHCP server, and DNS server you want to keep.

1. Connect your existing router's LAN port to FoilGateway's **WAN** port.
2. Connect FoilGateway's **LAN** port to your switch, Wi-Fi access point, or devices.
3. Keep both **Router** and **DNS** turned **Off** under **Settings → Modules**.
4. Open **Devices**, click unnamed devices, and click **Save Name**.
5. When ready to block traffic, click **Leave Audit · Apply Normal** and confirm.
6. Optional: Go to **Settings → Network & Access** and set **Who Can Open This Page** to **Only Devices Behind the Gateway**.

## Setup 2: Gateway + DNS Server (Bridge + DNS)

Use this when you want to keep your existing router and DHCP server, but want FoilGateway to handle DNS filtering and query logging.

1. Complete **Setup 1** above.
2. Go to **Settings → Modules** and turn **DNS** **On** (keep **Router** **Off**).
3. Go to **DNS → Blocklists** and click **Add Starter Set (StevenBlack, OISD Small)**, or add your own list URLs.
4. Go to **DNS → Upstreams** and verify or add your preferred upstream DNS servers.
5. FoilGateway automatically catches port 53 DNS lookups (**Caught** mode under **DNS → DNS Settings**). You do not need to change your router's DHCP or DNS settings.

## Setup 3: Gateway + Router + DHCP (External or ISP DNS)

Use this when FoilGateway replaces your router and runs DHCP, while your ISP or another DNS server (such as Pi-hole) handles DNS.

1. Complete **First Setup** above.
2. Go to **Settings → Modules** and turn **Router** **On** (keep **DNS** **Off**).
3. Follow the 5-step **Turn On Router** wizard:
   - **Check** - Verifies WAN/LAN ports, subnet clashes, and Safety computers.
   - **WAN** - Pick **DHCP**, **Static IP**, or **PPPoE**, plus IPv6 (**DHCPv6-PD**, **Static**, or **Off**).
   - **DHCP** - Set your **LAN IP**, **Subnet**, **DHCP range start / end**, and **Lease time**.
   - **Review** - Check all values and the new gateway URL.
   - **Switch Over** - Applies Router mode and starts a 3-minute undo timer.
4. Plug your modem directly into FoilGateway's **WAN** port, open the new gateway URL shown on screen, sign in, and confirm before the 3-minute timer runs out.
5. To use a custom DNS server (instead of your ISP's), go to **Router → DHCP**, set **DNS servers (DHCP option 6)** to **Custom**, enter the server IP addresses, and click **Save**.
6. When ready to start firewall blocking, click **Leave Audit · Apply Normal** and confirm.

## Setup 4: Gateway + Router + DNS Server + DHCP Server (All-in-One)

Use this when you want FoilGateway to handle firewall, routing, DHCP, and DNS blocking in one box.

1. Complete **First Setup** above.
2. Go to **Settings → Modules** and turn **DNS** **On** first (or turn it on after Router).
3. On **Settings → Modules**, turn **Router** **On** and complete the 5-step **Turn On Router** wizard. On the **DHCP** step, leave the **DNS address** set to FoilGateway's LAN IP (or enter a dedicated IP on the same subnet).
4. Plug your modem into FoilGateway's **WAN** port, open the new gateway URL, sign in, and confirm before the 3-minute timer runs out.
5. Go to **DNS → Blocklists** and add the starter set or your own lists.
6. Go to **DNS → DNS Settings** and set **How Devices Use FoilGateway DNS** to **Handed Out** (DHCP only), **Caught** (catches hard-coded port 53 DNS), or **Both**.
7. When ready to start firewall blocking, click **Leave Audit · Apply Normal** and confirm.

## Using an External DHCP Server

FoilGateway's **Router** module includes its built-in DHCP server.

- If you already have another router or DHCP server you want to keep in charge of IP addresses, leave **Router** turned **Off** (**Setup 1** or **Setup 2**).
- If you run **Router** mode and assign static IPs on devices yourself, keep those static IPs outside the **DHCP range start / end** set on **Router → DHCP**, or reserve them per device on **Devices**.

## Management Safety and Undo Timer

- **Management Safety** (**Settings → Network & Access**) - Computers listed here (by IPv4 or IPv6 address) can always reach these settings pages and SSH, even if a firewall mode blocks everything else.
- **Undo Timer** - Risky network changes start a countdown (3 minutes). Click **Keep** to confirm; if your browser loses access before then, the change undoes itself automatically.
