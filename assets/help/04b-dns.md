# DNS

Copyright (C) 2026 iBGeek

## Turning On the DNS Module

Go to **Settings → Modules** and turn **DNS** on. A **DNS** tab appears in the top navigation bar.

## Overview

Go to **DNS → Overview** to view total lookups today, percentage blocked, active blocklists, top blocked domains, and top devices.

### Pause Blocking

If a website or app is broken by a blocklist and you need it immediately, click **15 Min**, **1 Hour**, or **Until I Resume** under **Pause Blocking**. Click **Resume** to turn blocking back on early.

You can also pause DNS blocking for a single device on its page under **Devices**.

## Query Log

Go to **DNS → Query Log** to see the newest 500 domain lookups from your devices.

- Filter by search text, device, or result (**All**, **Allowed**, **Blocked**).
- Click **Allow** on any blocked row to whitelist that domain immediately.
- Click **Block** on any allowed row to block that domain immediately.

## Blocklists

Go to **DNS → Blocklists** to manage domain blocklists (ads, trackers, malware).

### Add Blocklists

- **Quick start** - Click **Add Starter Set (StevenBlack, OISD Small)** to add a ready-to-use set.
- **Add your own** - Paste a list URL (hosts file, domain list, or Adblock format), add an optional name, and click **Add List**.

### Manage Blocklists

- Lists update automatically once per day.
- Click **Update** on a single list or **Update All Now** to fetch fresh copies immediately.
- Click **Turn off**, **Turn on**, or **Remove** on any list.
- To pick which blocklists apply to a specific device, open that device under **Devices → All Devices**.

## Upstreams

Go to **DNS → Upstreams** to choose which DNS servers FoilGateway asks when looking up uncached domains.

### Add an Upstream

1. Pick a provider from the dropdown, or choose **Other server, by IP address**.
2. Pick a protocol: **Plain**, **DNS over TLS**, or **DNS over HTTPS**.
3. If using a custom encrypted server, enter its IP address and TLS certificate name.
4. Click **Add**.

Use **Turn off**, **Turn on**, or **Remove** on any upstream row.

### Lookup Security

- **DNSSEC** - Verifies signed DNS answers and drops invalid ones.
- **Encrypted Only** - Skips Plain upstreams so all lookups stay encrypted.
- **Which Upstream Answers** - Choose **Share the Load**, **Fastest**, or **In Order**.

## Local Records and Conditional Forwarding

Go to **DNS → Local Records**:

- **Local Records** - Give local devices easy names (like `nas.home`). Enter the name, pick `A` (IPv4), `AAAA` (IPv6), or `CNAME` (alias), enter the IP or target name, and click **Add**. Click **Edit** or **Remove** to update existing records.
- **Conditional Forwarding** - Send lookups for a specific domain or IP range to a chosen DNS server (such as a work network or another router). Enter the domain or range and the server IP, then click **Add**.

## DNS Settings

Go to **DNS → DNS Settings**:

- **How Devices Use FoilGateway DNS**:
  - In Bridge mode, this stays on **Caught** (FoilGateway answers all port 53 lookups automatically, even on devices with a hard-coded DNS server).
  - In Router mode, choose **Handed Out** (given to devices via DHCP), **Caught** (catches port 53 lookups), or **Both**.
- **Cache** - Turn on to speed up repeat lookups. Set **Cache Size** and click **Save**, or click **Flush Cache** to clear saved answers.
- **Rate Limit** - Slows down and flags any device that exceeds the queries-per-minute limit.
- **Keep Query Log** - Choose **1 Day**, **7 Days**, or **30 Days**.
- **Block Encrypted DNS (Port 853)** - Blocks DNS over TLS on port 853 so devices cannot bypass DNS blocking.
- **DNS Rebinding Protection** - Blocks public domain names from returning private local IP addresses. Add trusted domain exceptions (one per line) and click **Save** if a local service needs one.
- **Restart DNS** - Restarts the DNS service if needed.
- **Encrypted DNS in Browsers** - Follow the on-page steps to turn off Secure DNS / DoH in Chrome, Edge, Firefox, Safari, iOS, or Android so those apps use FoilGateway DNS.
