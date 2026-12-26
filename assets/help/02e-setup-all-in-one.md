# Setup: All-in-One

Use this setup when you want FoilGateway to do everything on one box: router with NAT (shares one internet connection among your devices), DHCP (automatically gives devices IP addresses), firewall, and built-in DNS ad/tracker blocker.

## Wiring

`Modem / Fiber Box (ONT)` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP (in AP Mode) / Devices`

## Step-by-Step

1. Complete the first-time Setup Wizard (see **Getting Started**) with **Mode** set to **Between Internet and Switch**.
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**).
3. Click the switch next to **DNS** to turn it **On** first.
4. Click the switch next to **Router** to run the 5-step **Turn On Router** wizard:
   - **Check** — Confirm WAN port, LAN port, no address clash, and Management safety computer.
   - **WAN** — Choose **DHCP**, **Static IP**, or **PPPoE**, plus IPv6 preference.
   - **DHCP** — Review LAN IP, subnet, DHCP range, and **DNS IP** (defaults to the router's own LAN IP so DHCP hands FoilGateway DNS to every device).
   - **Review** — Verify the summary and new gateway URL.
   - **Switch Over** — Click **Switch Over Now**, then click **Keep Router Setup** within 3 minutes.
5. Open **DNS → Upstreams** and pick your upstream DNS providers (encrypted DoT/DoH or plain DNS).
6. Open **DNS → Blocklists**, enable your blocklists (or click **Add Starter Set (StevenBlack, OISD Small)**), and click **Update All**.
7. Open **DNS → Local Records** to add any local hostnames (like `printer.home` or `nas.home`).
8. Open **DNS → DNS Settings** and confirm **How Devices Use FoilGateway DNS** is set to **Handed out by DHCP** (or **Caught** if you also want FoilGateway to intercept hard-coded port 53 lookups).
9. Open **Router → Overview** and **DNS → Overview** to confirm WAN is **Up**, DHCP leases are active, and DNS is **Running**.
10. Open **Firewall → Protection → Mode** (Classic v2: **Firewall → Protection Mode**) and select **Normal**, or start with **Audit** (logs what would be blocked without blocking it) and review **Firewall → Advanced → Audit** before switching to **Normal**.
