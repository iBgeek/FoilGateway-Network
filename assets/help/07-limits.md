# Limits

Copyright (C) 2026 iBGeek

## Placement

FoilGateway only protects devices downstream of its **LAN** port (switches, Wi-Fi, and wired devices behind it). Devices plugged in upstream of the **WAN** port are not protected.

Traffic between two devices on the same switch or Wi-Fi access point stays local and does not pass through FoilGateway (unless separated onto different VLANs in Router mode).

## Encrypted DNS on Port 443 (DoH)

- **Block Encrypted DNS (Port 853)** blocks DNS over TLS (port 853). Devices requiring Private DNS / DoT will stop resolving names while it is on.
- Apps and browsers that use DNS over HTTPS (port 443) can bypass name-based DNS blocking unless you turn off Secure DNS in those apps (see **DNS → DNS Settings** for steps). IP, port, threat-list, and country rules still apply.

## Country Blocks (Geo-Blocking)

- Country blocking matches public IPv4 and IPv6 addresses using the installed location database. Unlisted IP ranges cannot be matched.
- A country match reflects the server's registered IP location, not necessarily where a company or person is physically located.
- **Audit** (logs what would be blocked without blocking it), **Trusted** devices, device **Allow** entries, **Whitelist** entries, and explicitly opened incoming ports take precedence over country blocks.

## IPv6

- With **Block IPv6** Off (default), IPv6 traffic passes through with the same protections as IPv4.
- With **Block IPv6** On, all forwarded IPv6 traffic is blocked (local IPv6 management to the gateway itself still works).

## VPN Tunnels

- FoilGateway cannot inspect traffic inside an encrypted VPN tunnel; rules apply only to the tunnel endpoint address.
- **Block VPN Ports** blocks standard VPN ports (`UDP 51820`, `UDP 1194`, `UDP 500`, `UDP 4500`). VPNs that run over port `443` or other ports still connect.

## Trusted Devices

- **Trusted** skips **Blacklist**, **Threat Lists**, and **Geo-Blocking**.
- Telemetry blocking and network-wide **Local Network Only** or **Block Everything** modes still apply.
