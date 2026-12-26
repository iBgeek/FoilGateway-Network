# Setup: Gateway + DNS

Use this setup when you want to keep your existing router to handle NAT (shares one internet connection among your devices) and DHCP (automatically gives devices IP addresses) while FoilGateway filters traffic AND acts as your network's DNS server for ad, tracker, and domain blocking.

## Wiring

`Modem / Fiber Box (ONT)` → `Your Existing Router` → `FoilGateway WAN` → `FoilGateway LAN` → `Switch / Wi-Fi AP / Devices`

## Step-by-Step

1. Complete the **Gateway Only** setup first so FoilGateway is in the traffic path.
2. Open **Settings → System → Modules** (Classic v2: **Settings → Modules**) and click the switch next to **DNS** to turn it **On**.
3. Wait a few seconds for the **DNS** item to appear in the left sidebar.
4. Open **DNS → Upstreams** and choose where FoilGateway sends allowed lookups (such as **Cloudflare**, **Quad9**, **Google**, or custom encrypted DNS-over-TLS / DNS-over-HTTPS servers).
5. Open **DNS → Blocklists** and enable the blocklists you want (or click **Add Starter Set (StevenBlack, OISD Small)** if no lists are added yet). Click **Update All** to download them.
6. Open **DNS → Local Records** if you want local hostnames (for example `nas.home` pointing to `192.168.1.50`).
7. Check how devices reach FoilGateway DNS:
   - While **Router** is **Off**, FoilGateway automatically catches plain DNS lookups on port 53 as they cross the bridge (a transparent connection that filters traffic without changing IP addresses). This is **Caught** mode on **DNS → DNS Settings**, and it works even for devices with hard-coded DNS. You do not have to change your router's DHCP settings.
   - To prevent browsers and phones from bypassing FoilGateway with encrypted DNS, leave **Block Encrypted DNS (Port 853)** **On** under **DNS → DNS Settings**, and disable browser DNS-over-HTTPS if desired (steps are listed on the right side of **DNS → DNS Settings**).
8. Open **DNS → Overview** and confirm **DNS Service** shows **Running** and queries are appearing.
9. If anything you use stops loading, check **Firewall → Advanced → Audit** (Classic v2: **Firewall → Audit**), which lists traffic from **Audit** (logs what would be blocked without blocking it), or check **DNS → Query Log**, and click **Allow** next to any domain you want to permit.
