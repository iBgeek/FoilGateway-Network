# Setup: Gateway Only

Copyright (C) 2026 iBGeek

Use this setup when you already have a router and want FoilGateway to sit inline as a transparent Layer 2 firewall bridge without changing IP subnets, DHCP, or DNS.

## Topology & Roles

- **FoilGateway:** Transparent L2 firewall bridge (`Router` Off, `DNS` Off). Inspects and filters forwarded traffic between WAN and LAN ports without performing NAT or renumbering hosts.
- **Existing Router:** Continues handling internet routing, NAT, DHCP leases, and DNS.

## Step-by-Step Setup

1. **Cable the bridge:** Connect `Modem → Existing Router LAN → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
2. **Verify modules:** Open **Settings → Modules** and confirm both **Router** and **DNS** are **Off**.
3. **Confirm device visibility:** Open **Devices → All Devices**. Active hosts behind the LAN port(s) appear automatically as they send traffic across the bridge.
4. **Audit before enforcing:** Open **Devices → Would Have Been Blocked** to inspect connections that **Normal** protection would drop. Click **Allow** on any legitimate internal or external service that must stay reachable.
5. **Verify management access:** Confirm your admin workstation IP is listed under **Settings → Management Safety** so UI (`:8443`) and SSH remain reachable even if a rule blocks other traffic.
6. **Enable enforcement:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

## Next Steps

- To restrict IoT or camera devices to LAN-only access, open **Devices → All Devices**, select the device, and set its policy to **Local Network Only**.
- To tune threat lists, geo-blocking, or strict outbound rules, open **Firewall & Protection** in the side menu.
