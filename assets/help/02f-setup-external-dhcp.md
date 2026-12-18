# Setup: External DHCP Server

Copyright (C) 2026 iBGeek

Use this guide if your network relies on an existing dedicated DHCP server (such as Windows Server DHCP, Linux `isc-dhcp-server`/`kea`, Pi-hole DHCP, or an ISP gateway you cannot put in bridge mode).

## Rule of Thumb: Never Run Two DHCP Servers on the Same Subnet

Two active DHCP servers on the same Layer 2 broadcast domain cause IP address collisions, split gateways, and intermittent connectivity.

## Option A: Keep FoilGateway in Bridge Mode (Recommended)

When **Router** is **Off**, FoilGateway does not run a DHCP server at all. DHCP broadcasts pass transparently across the bridge to your existing DHCP server.

1. Open **Settings → Modules** and ensure **Router** is **Off**.
2. Leave **DNS** **Off** for **Setup: Gateway Only**, or turn **DNS** **On** for **Setup: Gateway + DNS** (FoilGateway intercepts port 53 DNS transparently in **Caught** mode without touching your external DHCP server).
3. Manage all DHCP pools, lease times, and static reservations on your existing DHCP server.

## Option B: Using Static IPs Alongside FoilGateway Router Mode

When **Router** is **On**, FoilGateway's built-in DHCP server is active for the configured **DHCP range start** to **DHCP range end**.

If you have servers, switches, or access points with manually configured static IPs:

1. Open **Router → DHCP** and keep the DHCP pool scoped to part of the subnet (for example `.100`–`.240` on a `/24` LAN).
2. Assign static IP addresses inside the same subnet **outside** that DHCP range (for example `.2`–`.99`).
3. Do not leave another DHCP server enabled on the same LAN or VLAN.
