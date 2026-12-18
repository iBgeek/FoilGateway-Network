# Changing Your Setup Later

Copyright (C) 2026 iBGeek

You can add or remove modules at any time under **Settings → Modules** without reinstalling FoilGateway.

## Before Any Major Topology Change

- Download a configuration backup under **Settings → Backup & Restore** so you can restore your exact rules and settings if needed.
- Confirm your workstation's current IPv4 or IPv6 address is listed under **Settings → Management Safety**.

## Turning DNS On or Off

- **Bridge → Bridge + DNS (or Router → All-in-One):** Open **Settings → Modules** and turn **DNS** **On**. Active network connections stay up. Configure upstream resolvers and blocklists under **DNS → DNS Settings** and **DNS → Blocklists**.
- **Turning DNS Off:** Open **Settings → Modules** and turn **DNS** **Off**. In Bridge mode, port 53 traffic passes straight through again. In Router mode, **Router → DHCP** automatically falls back to **From ISP** (or your custom Option 6 DNS servers).

## Switching from Bridge Mode to Router Mode

1. Open **Settings → Modules** and click **Turn On** next to **Router**.
2. Complete the 5-step Router wizard (**Check → WAN → DHCP → Review → Switch Over**).
3. Disconnect your old router (or switch it to AP/Bridge mode with DHCP disabled) and connect your modem/ONT to FoilGateway's WAN port.
4. Reconnect to FoilGateway at its new LAN IP within **3 minutes** to confirm the change. If your browser does not reach the gateway in 3 minutes, FoilGateway automatically rolls back to Bridge mode.

## Switching from Router Mode Back to Bridge Mode

1. Open **Settings → Modules** and turn **Router** **Off**.
2. Reconnect your external router between your modem and FoilGateway's WAN port so your external router resumes routing and DHCP.
3. Renew DHCP leases on your client devices (or reconnect Wi-Fi/Ethernet) if your LAN subnet changed.
