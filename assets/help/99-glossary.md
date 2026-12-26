# Glossary

Plain-English definitions of networking and security terms used in FoilGateway, with technical notes for experienced administrators.

- **802.1Q (VLAN Tagging)** — Standard way for a managed network switch to carry multiple separate virtual networks (VLANs) over one Ethernet cable using numeric tags (`2`–`4094`).
- **AES-256-GCM** — Strong authenticated encryption used when you add a passphrase (8+ characters) to a downloaded FoilGateway backup file.
- **Audit Mode** — Test mode where FoilGateway logs everything it would block without actually blocking traffic.
- **Automatic Config Snapshots** — Up to 10 automatic restore points saved by FoilGateway before important configuration changes under **Settings → Security → Storage & Backups**.
- **Bridge (Inline Layer 2 Bridge)** — Wiring FoilGateway between your existing router and your switch so traffic passes through transparently without changing IP addresses or replacing your router.
- **CA Certificate (Certificate Authority)** — FoilGateway's local signing certificate that you can install on your own computers so browsers trust the HTTPS management page without a warning. Strictly limited to local names and private IPs.
- **CGNAT (Carrier-Grade NAT)** — When your internet provider shares one public IPv4 address among multiple customers (common on cellular, satellite, and some fiber ISPs). Inbound port forwards usually cannot reach a CGNAT address directly.
- **CIDR** — Shorthand for a range of IP addresses, such as `192.168.1.0/24` (addresses `192.168.1.0` through `192.168.1.255`).
- **DHCP (Dynamic Host Configuration Protocol)** — Service that automatically hands out IP addresses, subnet masks, default gateway, and DNS servers to devices when they join your network.
- **DHCP Reservation** — Pins a specific LAN IP address to one device's MAC address so it always gets the same IP.
- **DHCPv6-PD (Prefix Delegation)** — Method ISPs use to assign an IPv6 address block (such as `/56`, `/60`, or `/64`) to your router for your home devices.
- **DNS (Domain Name System)** — The internet's phonebook that translates human-readable names like `example.com` into numeric IP addresses.
- **DNS Rebinding** — Attack where a malicious public website uses DNS to return a private home IP (like `192.168.1.1`) so a browser can probe devices inside your network. Blocked by **DNS Rebinding Protection**.
- **DoH / DoT (Encrypted DNS)** — DNS over HTTPS (TCP port 443) and DNS over TLS (TCP port 853). Encrypts DNS lookups; can bypass local DNS blocklists unless disabled or blocked.
- **Double NAT** — Two routers in a row both translating addresses (for example, FoilGateway's Router mode plugged behind an ISP router that is not in bridge mode). Usually works for browsing, but can complicate port forwarding and gaming.
- **Dual-WAN Failover** — Automatically switches internet traffic to a second internet line (Backup WAN) when health checks fail on the primary line, and moves back when the primary recovers.
- **FortNox** — FoilGateway's strictest built-in Protection Level, enabling **Strict Outbound** alongside strong hardening toggles.
- **LAN (Local Area Network)** — Your home or office side of the gateway (your switch, Wi-Fi access points, computers, phones, and smart devices).
- **MAC Address** — Hardware identifier burned into a network adapter (some phones rotate a "Private MAC address" on Wi-Fi for privacy).
- **Management Safety** — List of trusted computer IP addresses that can always reach FoilGateway's web UI and SSH (secure remote command-line access), even during a strict firewall lockdown.
- **Modem / Fiber Box (ONT, Optical Network Terminal)** — The fiber-optic "modem" box provided by a fiber ISP that converts the fiber line into an Ethernet port.
- **NAT (Network Address Translation)** — Lets many devices on your private LAN share one public internet IP address on your WAN port.
- **NAT Loopback (Hairpin NAT)** — Lets devices on your LAN reach your own port-forwarded servers using your public WAN IP address.
- **PPPoE (Point-to-Point Protocol over Ethernet)** — Internet sign-in method (username + password) used by DSL and some fiber providers on the WAN port.
- **Safe-Apply** — Automatic rollback countdown (60 seconds, or 3 minutes for Router switch-over) that undoes a risky change if your browser cannot confirm it in time.
- **Self-Heal** — One-click check and automatic repair tool on the Dashboard System Health card.
- **SQM / QoS (Smart Queue Management / Quality of Service)** — Shapes upload and download queues (using Linux `CAKE` or `fq_codel`) so video calls and games stay low-latency during heavy downloads.
- **SSH (Secure Shell)** — Encrypted remote command-line access to the gateway, which requires signing in.
- **Strict Outbound** — Hardening mode that blocks devices from opening new outbound connections except DNS, ports already in use when turned on, explicit Allows, Whitelist, and Trusted devices.
- **Telemetry** — Background analytics, diagnostics, and usage tracking sent by smart TVs, cameras, operating systems, GPU drivers, and apps.
- **UPnP (Universal Plug and Play)** — Lets apps and game consoles automatically request inbound port forwards from your router. Off by default for security.
- **VLAN (Virtual LAN)** — A separate isolated network (with its own subnet and DHCP range) sharing the same physical cables as your main LAN.
- **WAN (Wide Area Network)** — The upstream side of FoilGateway: the cable going to your modem / fiber box (ONT) or existing router.
- **WireGuard** — Fast, modern encrypted VPN built into FoilGateway's Router module for reaching your home network remotely.
