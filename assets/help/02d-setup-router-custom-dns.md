# Setup: Router + DHCP (Custom DNS)

Use this setup when you want FoilGateway to act as your router with DHCP (automatically gives devices IP addresses), and hand out specific DNS servers of your choice (such as Quad9, Cloudflare, NextDNS, or a local Pi-hole / AdGuard Home server) instead of your ISP's DNS.

## Wiring

`Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP (in AP Mode) / Devices`

## Step-by-Step

1. Complete **Setup: Router + DHCP (ISP DNS)** first so FoilGateway is routing and handing out DHCP leases with the **DNS** module **Off**.
2. Open **Router → DHCP**.
3. Under **DNS servers given to devices**, switch from **From ISP** to **Custom**.
4. Enter one or two DNS server IP addresses (for example `9.9.9.9` and `149.112.112.112`, or the LAN IP of your own DNS server).
5. Click **Save**.
6. Wait for devices to renew their DHCP lease (or toggle Wi-Fi off and on on one test device) and verify it receives the new DNS server.
7. Open **Firewall → Protection → Hardening** (Classic v2: **Firewall → Hardening**) and decide whether to enable **Block Encrypted DNS (Port 853)** if you want to keep devices from bypassing your chosen DNS server via DNS over TLS.
8. Check **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**) if you are running in **Audit** (logs what would be blocked without blocking it), then switch to **Normal** when ready.
