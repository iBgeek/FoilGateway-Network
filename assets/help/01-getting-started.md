# Getting Started

FoilGateway sits on the network cable between your internet connection and your devices. It checks traffic going in and out, blocks known threats and tracking, and can also replace your home router and run your local DNS (the phonebook that turns website names into IP addresses).

## Before You Start

Install FoilGateway on a supported Linux device with at least two Ethernet ports (one for the internet or router side, and one for your home devices).

If FoilGateway is not installed yet, run the installer on the Linux device as root:

```
curl -fsSL https://raw.githubusercontent.com/codemonkey2k5/FoilGateway-Network/main/install.sh | sudo sh
```

After installation finishes, plug in the cables for the setup you want below and open FoilGateway in a web browser.

## Pick Your Setup

Choose the guide that matches how you want to wire your network:

- **Gateway Only** — Keep your existing router and DNS. FoilGateway sits invisibly between your router and your switch (an inline Layer 2 bridge) to filter traffic without changing IP addresses. See **Setup: Gateway Only**.
- **Gateway + DNS** — Keep your existing router, and let FoilGateway also answer DNS lookups and block ads and trackers across your network. See **Setup: Gateway + DNS**.
- **Router + DHCP (ISP DNS)** — Replace your home router with FoilGateway while using your internet provider's DNS servers. See **Setup: Router + DHCP (ISP DNS)**.
- **Router + DHCP (Custom DNS)** — Replace your home router with FoilGateway and point devices to a DNS server you choose (such as Cloudflare, Quad9, or an existing Pi-hole). See **Setup: Router + DHCP (Custom DNS)**.
- **All-in-One (Router + DHCP + DNS)** — Replace your home router and run FoilGateway's built-in DNS blocker on the same box. See **Setup: All-in-One**.
- **External DHCP Server** — Use FoilGateway as your gateway or router while another server (such as Windows Server or a dedicated DHCP appliance) hands out IP addresses. See **Setup: External DHCP**.

You can switch between setups later without reinstalling. See **Changing Your Setup Later**.

## First-Time Sign-In and Setup Wizard

1. Connect a computer to the same network as FoilGateway (or directly to its LAN port).
2. Open a web browser and go to `https://foilgateway.local:8443`.
   - If your computer does not resolve `.local` names, try the IP address your router gave FoilGateway, or the built-in fallback addresses `https://192.168.30.1:8443` (when no router is handing out addresses) or `https://169.254.42.1:8443`.
3. Your browser will show a security warning the first time because FoilGateway creates its own local HTTPS certificate. Click **Advanced** and continue to the page. You can install FoilGateway's local certificate later under **Settings → Network → Certificates** (Classic v2: **Settings → Certificates**) so your browser trusts it without a warning.
4. Follow the Setup Wizard:
   - **Welcome** — Review what the wizard will configure.
   - **Admin account** — Create your administrator username and password (10 or more characters).
   - **Mode** — Choose where FoilGateway is wired: **Between Router and Switch** (you are keeping your current router) or **Between Internet and Switch** (FoilGateway is plugged straight into your modem or fiber box).
   - **Ports** — Pick which physical port goes to the upstream side (**WAN**: your modem, fiber box, or existing router) and which port goes to your home devices (**LAN**: your switch, Wi-Fi access point, or computer).
   - **Settings port** — Keep the default `8443` unless you need a different HTTPS port.
   - **Safety** — Add at least one **safety computer** (an IP address that can always reach this sign-in page, even if a firewall change goes wrong).
   - **Review** — Check your choices and apply.

## Navigating FoilGateway (New v3 and Classic v2)

FoilGateway ships with two interface layouts. You can switch between them anytime under **Settings → System → View** (Classic v2: **Settings → View**) without changing any network rules:

- **New v3 Layout (default)** — Slim top status strip with live protection status, **Find** (`Ctrl+K`), **Notices**, and **Help** drawer; top-level **Updates** in the left sidebar; grouped tabs across the top of **Firewall** (`Overview`, `Protection`, `Telemetry`, `Lists`, `Countries`, `Advanced`) and **Settings** (`Network`, `Security`, `System`, `People`, `Help & About`).
- **Classic v2 Layout** — Original sidebar with all Firewall and Settings sub-pages listed directly underneath the active section.

Throughout this Help guide, menu paths show the default **New v3** path first (and note **Classic v2** where the path differs).

## Safe-Apply Countdown

Changes that could cut off your browser — such as changing ports, firewall modes, SSH access, or switching to Router mode — use a **Safe-Apply** countdown (60 seconds by default, or 3 minutes for the Router switch-over). If your browser cannot confirm the change before the timer runs out, FoilGateway automatically puts the previous working settings back.
