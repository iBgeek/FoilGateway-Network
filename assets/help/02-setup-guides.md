# Network Setup Guides

Copyright (C) 2026 iBGeek

Follow the exact section below for the combination of **Firewall**, **Router**, **DNS Server**, and **DHCP Server** you want on your network. Complete **Getting Started** (the First Setup wizard) first.


## Setup 1: Gateway Only (Firewall Bridge)

**What FoilGateway does:** Filters traffic as a transparent firewall bridge.
**What your existing router does:** Routing, NAT, DHCP, and DNS.

### How to Set It Up

1. **Cables:** Connect `Modem → Existing Router → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
2. **Modules:** Open **Settings → Modules** and confirm both **Router** and **DNS** are **Off**.
3. **Check devices:** Open **Devices → All Devices** and verify your connected computers and phones appear.
4. **Check Audit log:** Open **Devices → Would Have Been Blocked** to confirm normal traffic is not being flagged. Click **Allow** on any legitimate service you need.
5. **Turn on Protection:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.

Your firewall bridge is now active.


## Setup 2: Gateway + DNS Server (Firewall Bridge + DNS)

**What FoilGateway does:** Filters traffic as a firewall bridge **and** blocks ads, trackers, and unwanted domains using its built-in DNS server.
**What your existing router does:** Routing, NAT, and DHCP.

### How to Set It Up

1. **Cables:** Connect `Modem → Existing Router → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP / Devices`.
2. **Modules:** Open **Settings → Modules**. Leave **Router** **Off** and turn **DNS** **On**.
3. **How DNS works in this setup:** Open **DNS → DNS Settings**. Because Router is Off, DNS automatically runs in **Caught** mode — FoilGateway intercepts standard DNS lookups (port 53) passing through the bridge and answers them directly. You do **not** need to change DHCP or DNS settings on your existing router.
4. **Pick Upstream DNS:** On **DNS → DNS Settings**, choose which external DNS servers FoilGateway asks for allowed domains (for example Cloudflare, Quad9, Google, or a custom IP), then click **Save**.
5. **Turn on Blocklists:** Open **DNS → Blocklists** and enable the lists you want (ads, trackers, malware, telemetry).
6. **Add Local Names (optional):** Open **DNS → Local DNS** to give local devices easy names (like `nas.lan`).
7. **Turn on Firewall Protection:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.


## Setup 3: Gateway + Router + DHCP Server (ISP DNS)

**What FoilGateway does:** Replaces your router — handles firewall, internet routing (NAT), and hands out IP addresses to all devices (DHCP Server).
**What handles DNS:** Your ISP's DNS servers (handed out automatically via DHCP Option 6).

### How to Set It Up

1. **Cables:** Connect `Modem (or ONT) → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP (in AP / Bridge mode) / Devices`.
   - If you reuse an old Wi-Fi router for Wi-Fi, switch it to **Access Point (AP) mode** and turn off its DHCP server so it does not conflict with FoilGateway.
2. **Modules:** Open **Settings → Modules**, keep **DNS** **Off**, and click **Turn On** next to **Router**.
3. **Complete the Router Setup Wizard:**
   - **Check:** Confirm there is no LAN subnet address clash with your existing network.
   - **WAN:** Pick your ISP connection type:
     - **DHCP** (most cable and fiber modems)
     - **Static IP** (enter the IP, subnet, gateway, and DNS from your ISP)
     - **PPPoE** (enter your ISP username and password)
     - Pick your **IPv6** setting (**DHCPv6-PD**, **Static**, or **Off**).
   - **DHCP:** Set FoilGateway's **LAN IP** (for example `192.168.1.1`), **Subnet** (for example `/24`), **DHCP range start** and **DHCP range end** (for example `192.168.1.50` to `192.168.1.240`), and **Lease time**.
   - **Review & Switch Over:** Click **Switch Over**. Devices disconnect for up to a minute while picking up new DHCP leases. Reconnect to FoilGateway at its new LAN IP (for example `https://192.168.1.1:8443`). If your browser does not reach the gateway within **3 minutes**, FoilGateway automatically rolls back to bridge mode.
4. **Verify DNS Option 6:** Open **Router → DHCP** and confirm **DNS servers (DHCP option 6)** is set to **From ISP**.
5. **Set Static Reservations (optional):** For servers, printers, or NAS devices that need fixed IPs, open **Devices → All Devices**, click the device, and set its **DHCP Reservation**.
6. **Turn on Firewall Protection:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.


## Setup 4: Gateway + Router + DHCP Server (Custom External DNS)

**What FoilGateway does:** Handles firewall, internet routing (NAT), and DHCP Server.
**What handles DNS:** A custom external DNS server you specify (such as a local Pi-hole, AdGuard Home, Windows DNS server, Quad9, or Cloudflare).

### How to Set It Up

1. Follow Steps 1–3 of **Setup 3** above to turn on the **Router** module (keeping **DNS** **Off**) and finish the Router wizard.
2. Open **Router → DHCP**.
3. Under **DNS servers (DHCP option 6)**, select **Custom**.
4. Enter one or more DNS server IP addresses separated by commas (for example `192.168.1.10` for a local Pi-hole, or `9.9.9.9, 149.112.112.112` for Quad9).
5. Click **Save**.
   - If your custom DNS server is a device on your LAN (such as a Pi-hole), give it a fixed IP outside the DHCP pool or set a **DHCP Reservation** for it on **Devices → All Devices**.
6. Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.


## Setup 5: Gateway + Router + DNS Server + DHCP Server (All-in-One)

**What FoilGateway does:** Everything — firewall, internet routing (NAT), DHCP server, and DNS server with ad/tracker blocking and local DNS names.

### How to Set It Up

1. **Cables:** Connect `Modem (or ONT) → FoilGateway WAN`, and `FoilGateway LAN → Switch / Wi-Fi AP (in AP / Bridge mode) / Devices`.
2. **Turn on Router:** Open **Settings → Modules**, click **Turn On** next to **Router**, and complete the 5-step Router wizard (**Check → WAN → DHCP → Review → Switch Over**). Reconnect at the new LAN IP within **3 minutes** to confirm the switch-over.
3. **Turn on DNS:** Open **Settings → Modules** and turn **DNS** **On**.
4. **Configure DNS Mode:** Open **DNS → DNS Settings** and choose how devices reach FoilGateway's DNS:
   - **Handed Out** - FoilGateway's DHCP server tells every device to use FoilGateway's DNS IP.
   - **Caught** - Intercepts all port 53 DNS traffic, even from devices with hardcoded DNS servers.
   - **Both** *(recommended)* - Hands out FoilGateway's DNS IP via DHCP **and** catches any device that tries to bypass it on port 53.
5. **Check DNS IP (optional):** Under **Router → DHCP**, FoilGateway uses its own LAN IP for DNS by default. You can optionally enter a separate **DNS address** inside the LAN subnet (outside the DHCP range and reservations).
6. **Pick Upstream DNS:** On **DNS → DNS Settings**, choose your upstream DNS servers and click **Save**.
7. **Enable Blocklists & Local DNS:**
   - Open **DNS → Blocklists** and enable the blocklists you want.
   - Open **DNS → Local DNS** to add local hostnames for your network devices.
8. **Optional Router Features:** Set up **VLANs** (`Router → VLANs`), **Port Forwards** (`Router → Port Forwards`), **WireGuard VPN** (`Router → VPN`), or **QoS** (`Router → QoS`) as needed.
9. **Turn on Firewall Protection:** Open **Firewall → Mode**, click **Leave Audit · Apply Normal**, and confirm.


## Setup 6: Using a Separate / External DHCP Server

If your network already has a dedicated DHCP server (such as Windows Server, a Pi-hole running DHCP, or an ISP router you must keep):

- **Keep Router Off (recommended):** Leave **Router** **Off** under **Settings → Modules** so FoilGateway runs in bridge mode (**Setup 1** for Firewall Only, or **Setup 2** for Firewall + DNS Server). Your external DHCP server continues handing out IP addresses normally without any conflict.
- **If you need Router mode with static devices:** When **Router** is **On**, FoilGateway's built-in DHCP server is active for the configured **DHCP range start** to **DHCP range end**. To use manually configured static IPs on servers or network gear, assign them IP addresses inside your LAN subnet **outside** the DHCP start–end range (for example, set the DHCP pool to `.100`–`.240` and assign static IPs in `.2`–`.99`). Do not run a second active DHCP server on the same LAN or VLAN.


## Changing Your Setup Later

You can switch between setups at any time under **Settings → Modules**:

- **Adding DNS:** Turn **DNS** **On** — takes effect right away without dropping connections.
- **Removing DNS:** Turn **DNS** **Off** — in Router mode, DHCP automatically switches back to **From ISP** (or whatever you set on **Router → DHCP**).
- **Adding Router:** Turn **Router** **On** and run the Router wizard (3-minute automatic rollback if you lose connection).
- **Removing Router (returning to Bridge):** Turn **Router** **Off** under **Settings → Modules** and reconnect your external router.
