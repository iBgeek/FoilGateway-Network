# Setup: Gateway + DNS

Copyright (C) 2026 iBGeek

Use this setup when you want to keep your existing router and DHCP server, while adding both inline firewall filtering and domain-level DNS blocking (ads, trackers, malware, and local hostnames).

## Topology & Roles

- **FoilGateway:** Transparent L2 firewall bridge (`Router` Off) plus built-in DNS resolver (`DNS` On).
- **Existing Router:** Continues handling internet routing, NAT, and DHCP leases.
- **How DNS traffic reaches FoilGateway:** With **Router** Off, FoilGateway automatically runs DNS in **Caught** mode, transparently intercepting standard DNS lookups (UDP/TCP port 53) crossing the bridge and answering them directly. You do **not** need to edit DHCP Option 6 on your existing router.

## Step-by-Step Setup

1. **Cable the bridge:** Connect `Modem → Existing Router LAN → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
2. **Enable the DNS module:** Open **Settings → Modules**. Leave **Router** **Off** and turn **DNS** **On**.
3. **Configure upstream resolvers:** Open **DNS → DNS Settings**. Confirm DNS mode shows **Caught**, choose your upstream DNS servers (such as Cloudflare, Quad9, Google, or a custom resolver IP), and click **Save**.
4. **Enable blocklists:** Open **DNS → Blocklists** and turn on the categories you want (ads, trackers, malware, telemetry).
5. **Add local DNS records (optional):** Open **DNS → Local DNS** to map internal hostnames (such as `nas.lan` or `printer.lan`) to LAN IP addresses.
6. **Verify queries:** Open **DNS → Query Log** and load a webpage from a client device to confirm queries are being answered and blocked domains show as blocked.
7. **Enable firewall enforcement:** Review **Devices → Would Have Been Blocked**, then open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

## Technical Notes

- Devices using encrypted DNS (DoH/DoT) bypass port 53 interception unless blocked by firewall rules or configured to use FoilGateway's resolver.
- Because DHCP stays on your existing router, set any static DHCP reservations on that router.
