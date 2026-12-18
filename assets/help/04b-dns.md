# DNS

Copyright (C) 2026 iBGeek

The **DNS** pages appear only when **DNS** is turned on under **Settings → Modules**. DNS works in both **Bridge** mode (with your existing router) and **Router** mode.

## Turning DNS On or Off

- **Turn On** - Go to **Settings → Modules** and turn **DNS** **On**. If another DNS server is already running on the gateway box, stop it first and click **Try Again**.
- **Turn Off** - Go to **Settings → Modules**, turn **DNS** **Off**, and click **Turn Off DNS**. Your lists, records, and settings stay saved.

## Overview

Go to **DNS → Overview** to see total queries today, percentage blocked, active blocklists, top blocked domains, and top devices.

- **Pause Blocking** - Click **15 Min**, **1 Hour**, or **Until I Resume** to temporarily pause DNS blocking for the whole network. Click **Resume** to turn it back on early.
- To pause DNS blocking for one device only, open that device under **Devices → All Devices**.

## Query Log

Go to **DNS → Query Log** to view the newest 500 DNS lookups.

- Filter by search text, device, or result (**All**, **Allowed**, **Blocked**).
- Click **Allow** on a blocked row to whitelist that domain immediately.
- Click **Block** on an allowed row to block that domain immediately.

## Blocklists

Go to **DNS → Blocklists** to manage domain blocklists:

- **Quick start** - Click **Add Starter Set (StevenBlack, OISD Small)**.
- **Add a custom list** - Paste a list URL (hosts file, domain list, or Adblock format), enter an optional name, and click **Add List**.
- **Updates** - Lists update automatically once a day. Click **Update** on one list or **Update All Now** to fetch immediately.
- **Enable / Disable / Remove** - Click **Turn off**, **Turn on**, or **Remove** on any list.
- To choose which lists apply to a specific device, open that device under **Devices → All Devices**.

## Upstreams

Go to **DNS → Upstreams** to choose which external DNS servers FoilGateway queries:

1. Select a provider from the list, or pick **Other server, by IP address**.
2. Choose **Plain**, **DNS over TLS**, or **DNS over HTTPS**.
3. For a custom encrypted server, enter its IP address and TLS certificate name.
4. Click **Add**.

### Lookup Security

- **DNSSEC** - Verifies signed DNS answers and drops invalid ones.
- **Encrypted Only** - Skips Plain upstreams so all upstream lookups stay encrypted.
- **Which Upstream Answers** - Choose **Share the Load**, **Fastest**, or **In Order**.

## Local Records and Conditional Forwarding

Go to **DNS → Local Records**:

- **Local Records** - Give local devices custom names (like `nas.home`). Enter the name, pick `A` (IPv4), `AAAA` (IPv6), or `CNAME`, enter the IP or target name, and click **Add**. Use **Edit** or **Remove** to change entries.
- **Conditional Forwarding** - Send lookups for a specific domain or IP range to another DNS server (such as a work network or another router). Enter the domain/range and server IP, then click **Add**.

## DNS Settings

Go to **DNS → DNS Settings**:

- **How Devices Use FoilGateway DNS**:
  - **When Router is Off (Bridge + DNS)** - Always **Caught**: FoilGateway answers all port 53 lookups automatically, even on devices with a hard-coded DNS IP, without changing your router.
  - **When Router is On (Router + DNS + DHCP)** - Choose **Handed Out** (sent via DHCP), **Caught** (catches port 53 lookups), or **Both**.
- **Cache** - Turn on to speed up repeat lookups. Set **Cache Size** and click **Save**, or click **Flush Cache** to clear it.
- **Rate Limit** - Slows down and alerts if a device exceeds the queries-per-minute limit.
- **Keep Query Log** - Choose **1 Day**, **7 Days**, or **30 Days**.
- **Block Encrypted DNS (Port 853)** - Blocks DNS over TLS on port 853 so devices cannot bypass DNS blocking.
- **DNS Rebinding Protection** - Blocks public domain names from returning private local IP addresses. Add trusted domain exceptions (one per line) and click **Save** if a local service needs one.
- **Restart DNS** - Restarts the DNS service.
- **Encrypted DNS in Browsers** - Follow the on-page steps to turn off Secure DNS / DoH in browsers and phones so they use FoilGateway DNS.
