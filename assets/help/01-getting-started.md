# Getting Started

Copyright (C) 2026 iBGeek

This guide walks you through setting up FoilGateway Network on a brand-new network, from plugging in the cables to turning on the exact modules you want.

## Step 1: Plug In the Cables

FoilGateway has at least two network ports:

- **WAN port** - Connects toward your internet source (your modem if FoilGateway will be your router, or your existing router if FoilGateway will sit behind it).
- **LAN port(s)** - Connect toward your network switch, Wi-Fi access point, or computers.

You can plug in one computer directly to a LAN port for first setup if you are building the network from scratch.

## Step 2: Run the First Setup Wizard

Open FoilGateway in a web browser over HTTPS using its IP address and port (for example `https://10.10.10.3:8443`). Accept the browser's first-time certificate warning (you can install the gateway certificate later under **Settings → Certificates**).

Complete the 8 wizard steps in order:

1. **Welcome** - Click **Start**.
2. **Admin** - Enter your admin sign-in name and a password of at least 10 characters.
3. **Mode** - Pick where FoilGateway sits on your network:
   - **Between Internet And Switch** (if FoilGateway connects to your modem/ISP)
   - **Between Router And Switch** (if FoilGateway sits between an existing router and your switch/Wi-Fi)
4. **Ports** - Pick your **WAN** port and one or more **LAN** ports. Click **Blink** beside any port to flash its light and confirm which physical socket it is.
5. **Settings Port** - Keep `8443` or enter another HTTPS port for this web interface.
6. **Safety** - Leave **Management Safety** on, confirm your current computer's IPv4 or IPv6 address is listed so you cannot lock yourself out, and pick what **New Devices** receive (**Normal** or **Local Network Only**).
7. **Review** - Check your selections.
8. **Apply** - Saves your settings and connects the ports. When the page reloads, sign in with your new admin account.

After First Setup finishes, FoilGateway starts in **Firewall Only** mode with **Audit** enabled (logging what would be blocked without blocking anything yet).

## Step 3: Pick Your Network Combination

FoilGateway has two optional modules under **Settings → Modules**: **Router** (which includes the built-in **DHCP Server**) and **DNS** (DNS Server & ad/tracker blocking).

Find the row below that matches the network you want to build, then open **Network Setup Guides** in the side menu and follow that exact section:

| Combination | Firewall | Router | DHCP Server | DNS Server | Setup Guide |
| --- | --- | --- | --- | --- | --- |
| **1. Gateway Only** | FoilGateway | Existing router | Existing router / server | Existing router / ISP | Setup 1 |
| **2. Gateway + DNS Server** | FoilGateway | Existing router | Existing router / server | FoilGateway (Caught) | Setup 2 |
| **3. Gateway + Router + DHCP (ISP DNS)** | FoilGateway | FoilGateway | FoilGateway | ISP DNS | Setup 3 |
| **4. Gateway + Router + DHCP (Custom External DNS)** | FoilGateway | FoilGateway | FoilGateway | External DNS (e.g. Pi-hole, Quad9) | Setup 4 |
| **5. Gateway + Router + DNS Server + DHCP Server** | FoilGateway | FoilGateway | FoilGateway | FoilGateway (All-in-One) | Setup 5 |
| **6. Separate / External DHCP Server** | FoilGateway | Existing router or FoilGateway | External DHCP server / Static IPs | Existing or FoilGateway | Setup 6 |
