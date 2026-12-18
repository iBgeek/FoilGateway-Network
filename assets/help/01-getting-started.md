# Getting Started

Copyright (C) 2026 iBGeek

## What FoilGateway Does

**FoilGateway Network** sits on your network between your internet connection and your devices. It watches, logs, and blocks unwanted traffic for everything behind its **LAN** port (switches, Wi-Fi, and devices). Anything plugged in upstream of the **WAN** port is not covered.

You can run FoilGateway in two ways:

- **Bridge (default)** - Sits between your existing router and your switch or Wi-Fi. Your router keeps handing out IP addresses while FoilGateway filters traffic.
- **Router** - Replaces your router. FoilGateway connects to your modem, hands out IP addresses (DHCP), and adds VLANs, port forwards, WireGuard VPN, and QoS. Turn it on under **Settings → Modules**.

You can also turn on the **DNS** module under **Settings → Modules** to block ads and trackers by domain name across your network.

## First Setup

Open the gateway in a browser over HTTPS (for example `https://10.10.10.3:8443`). Your browser will show a certificate warning the first time. Continue past the warning, or install the gateway certificate later under **Settings → Certificates**.

Follow the setup steps in order:

1. **Welcome** - Click **Start**.
2. **Admin** - Enter a sign-in name and a password of at least 10 characters.
3. **Mode** - Pick where FoilGateway sits: **Between Internet And Switch** or **Between Router And Switch**.
4. **Ports** - Pick your **WAN** port (cable to your router or modem) and one or more **LAN** ports (cable to your switch, Wi-Fi, or devices). Click **Blink** to flash a port's light so you can tell which socket it is.
5. **Settings Port** - Pick the HTTPS port for these pages (`8443` by default).
6. **Safety** - Leave **Management Safety** on, check that your current computer's IP address is in the list (add others separated by commas), and choose what **New Devices** get (**Normal** or **Local Network Only**).
7. **Review** - Check your choices.
8. **Apply** - Saves your setup and connects the ports. When the page reloads, sign in and open the **Dashboard**.

## Management Safety

**Safety** keeps a list of computers (by IPv4 or IPv6 address) that can always open these settings pages and connect over SSH, even if a firewall mode blocks everything else. Signing in is still required.

To edit the list later, go to **Settings → Network & Access**.

## Undo Timer

Changes that could cut off your access start an undo countdown (about 3 minutes). Click **Keep** to confirm the change. If your browser loses the gateway before you confirm, the change undoes itself automatically.

## What to Do Right After Setup

1. Open **Dashboard**. Fresh installs start in **Audit** mode (watches traffic and logs what would be blocked without blocking yet).
2. Open **Devices**, click unnamed devices, and give them clear names (**Save Name**).
3. When you are ready to start blocking, click **Leave Audit · Apply Normal** and confirm.
4. Open **Firewall → Best Practices** to answer a few quick questions and apply recommended settings.
5. Optional: Open **Settings → Modules** to turn on the **Router** module or the **DNS** module.
6. When you no longer need to open settings from the router side, go to **Settings → Network & Access** and set **Who Can Open This Page** to **Only Devices Behind the Gateway**.
