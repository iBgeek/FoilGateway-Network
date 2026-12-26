# Changing Your Setup Later

You can turn **Router** or **DNS** on or off, swap physical ports, or change your network layout anytime without wiping FoilGateway.

## Before You Change Anything

1. Download a backup of your current settings: open **Settings → System → Setup** (Classic v2: **Settings → Setup**), optionally enter a passphrase (8+ characters) to encrypt it, and click **Download Backup**.
2. Check **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**) and make sure your current computer's IP is listed under **Management safety** so you can always get back in.
3. Note that FoilGateway also saves an **Automatic Config Snapshot** before important changes under **Settings → Security → Storage & Backups** (Classic v2: **Settings → Storage and Backups**).

## Turning Modules On or Off

Open **Settings → System → Modules** (Classic v2: **Settings → Modules**):

- **Turn Router On** — Click the switch next to **Router** to run the 5-step **Turn On Router** wizard (protected by a 3-minute rollback countdown).
- **Turn Router Off** — Click the switch next to **Router** to return to inline bridge mode (a transparent connection that filters traffic without changing IP addresses). Reconnect your previous router before switching if you still need routing and DHCP (automatically gives devices IP addresses).
- **Turn DNS On or Off** — Click the switch next to **DNS**. Your blocklists, upstreams, and local records are preserved if you turn it off and back on later. Turning DNS off never changes your firewall rules.

## Changing Ports or Re-Running the Wizard

- To change which physical Ethernet port is **WAN** (the cable going out to your internet/router) or **LAN** (the cable going to your switch, Wi-Fi, or devices), open **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**).
- To step through ports, management port, and safety computers again without touching admin accounts, open **Settings → System → Setup** (Classic v2: **Settings → Setup**) and click **Run Setup Again**.
