# Setup: All-in-One (Router + DNS + DHCP)

Copyright (C) 2026 iBGeek

Use this setup when you want FoilGateway to run your entire network edge: firewall, Layer 3 router/NAT, DHCP server, and built-in DNS server with ad/tracker blocking and local DNS records.

## Topology & Roles

- **FoilGateway:** Firewall + Router/NAT + DHCP Server + DNS Server (`Router` On, `DNS` On).
- **Modem / ONT:** Connects directly to FoilGateway's WAN port (in bridge/passthrough mode if it is an ISP combo gateway).
- **Switch / Wi-Fi AP:** Connects to FoilGateway's LAN port(s) in pure L2 / Access Point mode.

## Step-by-Step Setup

1. **Cable the gateway:** Connect `Modem (or ONT) → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP (AP mode) / Devices`.
2. **Turn on Router:** Open **Settings → Modules**, click **Turn On** next to **Router**, and complete the 5-step Router wizard (**Check → WAN → DHCP → Review → Switch Over**). Reconnect at the new LAN IP within **3 minutes** to lock in the switch-over.
3. **Turn on DNS:** Open **Settings → Modules** and turn **DNS** **On**.
4. **Choose DNS Mode:** Open **DNS → DNS Settings** and pick how clients reach FoilGateway's resolver:
   - **Handed Out** - DHCP Option 6 advertises FoilGateway's DNS IP to every client.
   - **Caught** - Transparently intercepts UDP/TCP port 53 lookups even from clients with hardcoded DNS servers.
   - **Both** (recommended) - Advertises FoilGateway's DNS IP via DHCP **and** intercepts any client that tries to bypass it on port 53.
5. **Optional dedicated DNS IP:** By default, FoilGateway serves DNS on its own LAN IP (for example `192.168.1.1`). If you want a separate DNS listener IP, open **Router → DHCP** and set a **DNS address** inside your LAN subnet that is outside the DHCP range and not used by any reservation.
6. **Configure Upstream DNS & Blocklists:**
   - On **DNS → DNS Settings**, select your upstream resolvers and click **Save**.
   - On **DNS → Blocklists**, enable the domain blocklists you want.
   - On **DNS → Local DNS**, add local hostnames for internal servers, printers, and NAS devices.
7. **Add Optional Router Services:** Configure **VLANs** (`Router → VLANs`), **Port Forwards** (`Router → Port Forwards`), **WireGuard VPN** (`Router → VPN`), or **QoS / SQM** (`Router → QoS`) as needed. With both Router and DNS enabled, you can also set per-VLAN DNS filtering rules.
8. **Enable firewall enforcement:** Review **Devices → Would Have Been Blocked**, then open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.
