# DNS Server

Turn on the **DNS** module under **Settings → System → Modules** (Classic v2: **Settings → Modules**) to make FoilGateway your network's DNS server — answering website name lookups, caching answers for speed, and blocking ads, trackers, and malicious domains across every device.

## Overview

Open **DNS → Overview** to see:

- **DNS Service** status (**Running**, **Paused**, **Starting**, **Conflict**, or **Error**), total **Queries**, **Blocked** count, **Blocked Share**, **Answered From Cache** percentage and average reply time, and **Domains On Lists**.
- Charts and tables for **Queries Over Time**, **Top Domains**, **Top Blocked Domains**, and **Top Clients**.
- **Pause Blocking** (top right) — Temporarily pause all DNS blocking for **15 Min**, **1 Hour**, or **Until I Resume**. While paused, a banner at the top lets you click **Resume Now** at any time.

## Query Log

Open **DNS → Query Log** to watch live DNS lookups from every device:

- Search by domain or device name, filter by a specific device, filter by result (**All**, **Allowed**, **Blocked**, **Cached**), or switch between **Live** and **Paused**.
- Click **Allow** on any blocked domain to add it to the Firewall **Whitelist**, or **Block** on any allowed domain to add it to the **Blacklist**.
- The log keeps history for the number of days set under **DNS → DNS Settings** (1, 7, or 30 days).

## Blocklists

Open **DNS → Blocklists** to manage domain blocklists:

- If you have no lists yet, click **Add Starter Set (StevenBlack, OISD Small)** for a reliable, low-breakage baseline.
- To add another list, paste its `https://` URL (hosts file, plain domain list, or Adblock format), add an optional name, and click **Add List**.
- Click **Update** on a single list or **Update All** to refresh lists immediately, **Turn off** / **Turn on** to toggle a list without deleting it, or **Remove** to delete it.

## Upstreams

Open **DNS → Upstreams** to choose which upstream DNS servers FoilGateway queries for allowed domains:

- Pick built-in encrypted providers (DNS-over-TLS / DNS-over-HTTPS) or enter custom upstream addresses.
- Add **Conditional Forwarding** rules if you have an internal domain (for example `corp.local`) that should be answered by a specific local DNS server.

## Local Records

Open **DNS → Local Records** to give devices on your home network easy-to-remember names (such as `nas.home` → `192.168.1.50` or `printer.lan` → `192.168.1.60`) without needing external DNS.

## DNS Settings

Open **DNS → DNS Settings** to tune how FoilGateway DNS operates:

- **How Devices Use FoilGateway DNS** — When **Router** is off, FoilGateway works as a bridge (a transparent connection that filters traffic without changing IP addresses) and automatically runs in **Caught** mode (intercepting port 53 DNS lookups crossing it). When **Router** is on, you can choose **Handed out by DHCP** (automatically gives devices IP addresses) or **Caught**.
- **Cache** — Remembers recent DNS answers for instant repeat lookups. Adjust cache size (`100` to `1,000,000`) or click **Flush Cache** on the right.
- **Rate Limit** — Slows down and flags any device making more than the configured queries per minute (`10` to `100,000`).
- **Keep Query Log** — Choose **1 Day**, **7 Days**, or **30 Days**.
- **Block Encrypted DNS (Port 853)** — Stops devices from bypassing your blocklists via DNS-over-TLS on port 853.
- **DNS Rebinding Protection** — Strips private/local IP addresses (`192.168.x.x`, `10.x.x.x`, `127.0.0.1`) from public DNS answers so websites cannot use DNS to probe your home network. Add trusted domains you own under **Allowed domains** (up to 64) and click **Save Allowed Domains**.
- **Service** — Shows current status, listen address, uptime, and a **Restart DNS** button.
