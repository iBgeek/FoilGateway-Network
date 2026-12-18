# Setup: Router + DHCP (ISP DNS)

Copyright (C) 2026 iBGeek

Use this setup when FoilGateway replaces your existing router and DHCP server, while clients use the DNS servers provided automatically by your ISP.

## Topology & Roles

- **FoilGateway:** Layer 3 router, NAT gateway, stateful firewall, and built-in DHCP server (`Router` On, `DNS` Off).
- **ISP:** Provides WAN IP addressing and upstream DNS servers (handed out to LAN clients via DHCP Option 6).

## Step-by-Step Setup

1. **Prepare downstream Wi-Fi (if reusing a router):** If you are reusing an old Wi-Fi router for wireless coverage, switch it to **Access Point (AP) / Bridge mode** and disable its DHCP server to prevent double-NAT and DHCP conflicts.
2. **Cable the gateway:** Connect `Modem (or ONT) → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
3. **Start the Router module:** Open **Settings → Modules**, keep **DNS** **Off**, and click **Turn On** next to **Router**.
4. **Complete the 5-step Router Wizard:**
   - **Check:** Confirms the chosen LAN subnet does not clash with an existing reachable network.
   - **WAN:** Select your ISP uplink type:
     - **DHCP** (standard for most cable and fiber modems)
     - **Static IP** (enter ISP-assigned IP, prefix/mask, gateway, and DNS)
     - **PPPoE** (enter ISP PPPoE username and password)
     - Set **IPv6** to **DHCPv6-PD**, **Static**, or **Off**.
   - **DHCP:** Configure FoilGateway's **LAN IP** (for example `192.168.1.1`), **Subnet** (`/22` through `/26`, typically `/24`), **DHCP range start** and **DHCP range end** (for example `192.168.1.50` to `192.168.1.240`), and **Lease time**.
   - **Review:** Verify WAN type, LAN CIDR, and DHCP pool.
   - **Switch Over:** Click **Switch Over**. LAN clients drop briefly (up to 1 minute) while renewing DHCP leases. Open FoilGateway at its new LAN IP (for example `https://192.168.1.1:8443`). If the browser does not reconnect within **3 minutes**, FoilGateway automatically rolls back to its previous configuration.
5. **Confirm DHCP Option 6:** Open **Router → DHCP** and verify **DNS servers (DHCP option 6)** is set to **From ISP**.
6. **Add DHCP Reservations (optional):** For servers, printers, or NAS devices needing fixed IPs, open **Devices → All Devices**, select the device, and save its **DHCP Reservation**.
7. **Enable firewall enforcement:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.
