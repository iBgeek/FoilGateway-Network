# Getting Started

Copyright (C) 2026 iBGeek

This guide walks you through setting up FoilGateway Network from scratch, whether you are installing your first home firewall or deploying it on a managed LAN.

## Step 1: Plug In the Cables

FoilGateway uses at least two Ethernet ports:

- **WAN port** - Connects upstream toward your internet source (your modem/ONT if FoilGateway will be your router, or your existing router's LAN port if FoilGateway will run as an inline bridge).
- **LAN port(s)** - Connect downstream toward your network switch, Wi-Fi access point, or endpoints.

If you are building a brand-new network, you can connect a single computer directly to a LAN port during initial setup.

## Step 2: Run the First Setup Wizard

Open FoilGateway in a browser over HTTPS using its management IP and port (for example `https://10.10.10.3:8443`). Accept the initial self-signed certificate warning (you can install the gateway CA certificate later under **Settings → Certificates**).

Complete the 8 wizard steps in order:

1. **Welcome** - Click **Start**.
2. **Admin** - Create your admin username and a password of at least 10 characters.
3. **Mode** - Select where FoilGateway sits in your topology:
   - **Between Internet And Switch** (connected directly to your modem/ONT)
   - **Between Router And Switch** (inline behind an existing router)
4. **Ports** - Assign your **WAN** port and one or more **LAN** ports. Click **Blink** next to any port to flash its physical link LED and verify the socket.
5. **Settings Port** - Keep `8443` or set another HTTPS port for the web UI.
6. **Safety** - Keep **Management Safety** enabled, verify your current workstation's IPv4 or IPv6 address is listed (this guarantees UI and SSH reachability regardless of firewall rules), and pick the default policy for **New Devices** (**Normal** or **Local Network Only**).
7. **Review** - Confirm port assignments, management port, and safety addresses.
8. **Apply** - Commits the initial bridge configuration and brings the ports up. When the page reloads, sign in with your new admin account.

After First Setup completes, FoilGateway runs in **Gateway Only** mode (transparent Layer 2 firewall bridge) with **Audit** mode active so you can verify traffic before enforcing blocks.

## Step 3: Choose What Modules You Would Like to Set Up

FoilGateway has two optional modules under **Settings → Modules**: **Router** (Layer 3 routing, NAT, and built-in **DHCP Server**) and **DNS** (local DNS server and domain filtering).

Pick the numbered option below that matches your network, then open its matching page in the side menu:

1. **Setup: Gateway Only** - Firewall bridge only. Your existing router continues handling routing, DHCP, and DNS.
2. **Setup: Gateway + DNS** - Firewall bridge plus FoilGateway DNS filtering (transparent port 53 interception). Your existing router keeps handling routing and DHCP.
3. **Setup: Router + DHCP (ISP DNS)** - FoilGateway replaces your router and DHCP server, and hands out your ISP's DNS servers via DHCP Option 6.
4. **Setup: Router + DHCP (Custom DNS)** - FoilGateway replaces your router and DHCP server, and hands out custom DNS servers you specify (such as Pi-hole, AdGuard Home, Active Directory DNS, or Quad9) via DHCP Option 6.
5. **Setup: All-in-One (Router + DNS + DHCP)** - FoilGateway handles everything: firewall, routing/NAT, DHCP server, and DNS filtering/local records.
6. **Setup: External DHCP Server** - How to deploy FoilGateway when a separate server (Windows Server, Linux `dhcpd`, Pi-hole, or an ISP router) must remain your DHCP server.

If you change your mind later, open **Changing Your Setup Later** in the side menu.
