# Setup: External DHCP

Use this setup when another device on your network provides DHCP (automatically gives devices IP addresses), such as Windows Server, a dedicated address server, or a managed switch, and you want FoilGateway to filter traffic (and optionally serve DNS) without conflicting DHCP servers.

## Wiring

- **Bridge mode (keeping existing router; a transparent connection that filters traffic without changing IP addresses):** `Router` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / External DHCP Server / Devices`
- **Router mode (FoilGateway is the gateway and provides NAT, which shares one internet connection among your devices; external server does DHCP):** `Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / External DHCP Server / Devices`

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**).
2. If you are keeping your existing router, leave **Router** **Off** in **Settings → System → Modules** (Classic v2: **Settings → Modules**). Your external DHCP server continues handing out leases through the bridge unchanged.
3. If you want FoilGateway to filter DNS too, turn **DNS** **On** under **Settings → System → Modules**:
   - In bridge mode (**Router** off), FoilGateway automatically catches port 53 DNS lookups in transit (**Caught** mode). You can also set **DHCP Option 6 (DNS Server)** on your external DHCP server to FoilGateway's IP address so devices talk to it directly.
   - Make sure your external DHCP server's **Option 3 (Default Gateway)** points to your router's IP (or FoilGateway's LAN IP if FoilGateway is your router).
4. Keep **only one DHCP server** active per LAN subnet or VLAN. Two DHCP servers on the same subnet cause duplicate IP addresses and dropped connections.
5. Open **Devices** and confirm FoilGateway sees all devices and their IPs correctly.
