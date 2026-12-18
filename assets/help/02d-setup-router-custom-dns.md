# Setup: Router + DHCP (Custom DNS)

Copyright (C) 2026 iBGeek

Use this setup when FoilGateway is your router and DHCP server, but you want clients to use a specific external or on-LAN DNS server instead of FoilGateway's DNS module (for example a dedicated Pi-hole, AdGuard Home, Windows Active Directory DNS, Quad9, or Cloudflare).

## Topology & Roles

- **FoilGateway:** Layer 3 router, NAT gateway, stateful firewall, and DHCP server (`Router` On, `DNS` Off).
- **Custom DNS Server:** Handles all client DNS lookups, advertised via DHCP Option 6.

## Step-by-Step Setup

1. **Enable Router mode first:** Complete Steps 1–4 of **Setup: Router + DHCP (ISP DNS)** with **Router** **On** and **DNS** **Off**, and confirm you can reach FoilGateway at its new LAN IP within the 3-minute rollback window.
2. **Reserve an IP for any on-LAN DNS server:** If your DNS server sits on your local network (such as a Pi-hole or domain controller), give it a static IP outside FoilGateway's DHCP pool or set a **DHCP Reservation** for it under **Devices → All Devices** so its address never changes.
3. **Set custom DNS in DHCP Option 6:** Open **Router → DHCP**.
4. Under **DNS servers (DHCP option 6)**, select **Custom**.
5. Enter one or more DNS server IP addresses separated by commas (for example `192.168.1.10` for a local resolver, or `9.9.9.9, 149.112.112.112` for Quad9).
6. Click **Save**. Devices pick up the new DNS server on their next DHCP renewal (or immediately after toggling Wi-Fi/Ethernet).
7. **Enable firewall enforcement:** Review **Devices → Would Have Been Blocked**, then open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

## Technical Notes

- When **DNS** module is Off, every VLAN configured under **Router → VLANs** inherits the DNS servers configured on **Router → DHCP**.
- Ensure your custom on-LAN DNS server is allowed to reach its own upstream resolvers if you later enable **Strict Outbound** mode.
