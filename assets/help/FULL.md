# Getting Started

Copyright (C) 2026 iBGeek

## What FoilGateway Does

**FoilGateway Network** - a bridge between the WAN port and the LAN port. Traffic that crosses that path can be watched, logged, and blocked. Your router still hands out addresses. The gateway gets its own address from the router.

Everything downstream of the LAN port (switches, Wi-Fi, and all devices behind FoilGateway) is protected. Anything upstream of the WAN port is not.

## First Setup

Open the gateway in a browser over HTTPS. The certificate is made on the box, so the browser warns once for each address. Trust it for this device, or install the gateway certificate authority from Settings → Certificates later.

Setup steps, in order:

1. **Welcome** - shows the product name and short product description.
2. **Admin** (first install) - creates the first sign-in name and a password of at least 10 characters.
3. **Mode** - sets placement to Between Internet And Switch or Between Router And Switch. The gateway runs as a bridge.
4. **Ports** - sets WAN (toward the router or modem) and one or more LAN ports. Blink flashes a socket's link light so you can identify it.
5. **Settings Port** - sets the HTTPS port for these pages (8443 unless you choose another).
6. **Safety** - turns Safety on and lists always-allowed IPv4 addresses. Add at least the computer you are using now. Sets what New Devices get: Normal or Local Network Only.
7. **Review** - shows WAN, LAN, Safety, and new-device policy for confirmation.
8. **Apply** - joins the ports into one bridge. The page must reach the gateway again. If it cannot within the rollback timer (usually about 3 minutes), the bridge comes apart and ports go back.

After Apply you land on Done. Sign in and open the Dashboard.

## Safety

**Safety** - Safety computers can open the settings pages and connect over SSH. Both require signing in.

**During setup:** Keep Management Safety On (Recommended), list always-allowed computers by IPv4 address (comma separated; the wizard fills in the computer you are on), and pick what New Devices get (Normal or Local Network Only).

**Later:** Settings → Network & Access.

## Undo Timer

Many changes that could lock you out arm a rollback timer (often about 3 minutes). If this browser cannot reach the gateway afterwards, the change undoes itself. Those confirms link to If You Can't Reach This Page.

## After Setup

1. Sign in. Open the Dashboard.
2. Leave Protection Mode on Audit while you watch traffic (fresh installs start in Audit).
3. Open Devices. Name anything that shows only a maker string (Give It a Name).
4. When you are ready to block for real, use Leave Audit · Apply Normal. A list of the settings that will change is shown with OK or Cancel. That applies the Normal protection level.
5. Open Firewall → Best Practices if you want guided suggestions.
6. When setup from the router side is finished, switch Who Can Open This Page to only devices behind the gateway (Settings → Network & Access).


# Daily Use

Copyright (C) 2026 iBGeek

## Dashboard

**Dashboard** - home screen after sign-in. Status cards across the top (on or off under Settings → View):

- **Mode** - current Protection Mode, and whether telemetry is blocked network-wide.
- **Traffic Path** - In path or Not in path, and whether filtering is on.
- **WAN Speed** / **LAN Speed** - in and out rates, two lines each.
- **Countries Now** - countries with fresh forwarded traffic. Click for the country names.
- **Devices Online** - count of devices seen recently.
- **CPU Load**, **CPU Temperature** (caption only when hot), **Disk**, **Memory**
- **Blocked Today** - packets blocked today. Click to open the log.

Below the cards are the map and the connections table. Connections are observed tracking entries; a listed connection alone does not prove that packets are still passing.

### Map

**Map** - shows traffic and stopped connection attempts by location.

- **Traffic Only** - shows traffic currently passing through the gateway. Selected when you open the Dashboard. Hovering a dot shows its current speed in bytes per second.
- **Blocked Connection Attempts** - shows recently logged stopped attempts. Counts cover the last one to two minutes.

Only one mode is On. Hover over a location for devices, destinations and direction. Traffic counts show active device/address paths.

**Buttons:**

- **Pause Motion** - stops the map animation.
- **Play Motion** - starts the map animation.
- **Full Screen** - expands the map. Press Escape to leave full screen.

**Using it:** Open Dashboard and choose a map mode. Traffic updates every few seconds. Quiet paths disappear as samples refresh. Public addresses with a known location appear on the map. Device uptime and FoilGateway uptime stay in the sidebar.

### Alerts

Alerts show things that still need attention, such as a new device, an allowed threat-list match in Audit, or a filtering failure. Already stopped traffic does not create a suspicious, new-port or volume-spike warning. Resolved warnings leave Alerts and Needs a Look. Raw history remains under Capture Log → All, and stopped attempts remain under Blocked.

**Clear** on an alert row takes it off the dashboard. **Clear All Shown** clears every alert the list shows right now, so search or filter first to clear only those; it asks before it clears. Cleared alerts stay in the Capture Log, marked handled. Only alerts can be cleared, and only by users allowed to mark alerts handled.

On a blocked, audit, or alert line with a device, address and port, **Mark Handled** and **Keep It Blocked** stop further alerts for that exact device, address and port. The history stays in the Capture Log. A later attempt to a different port or address still alerts. **Hear About This Again** on that line starts alerts for it again. Changing the device's policy, or using Allow or a list change for that address, does the same.

Refused calls show as one alert per user per 10 minutes, with the count. Each refused call is in the Capture Log. Old port observations without an outcome stay unclassified unless matching inbound drop evidence or a handled decision is available; they are not assumed stopped.

### Blocked Today

The number is every packet the gateway dropped today, counted by the kernel. It includes drops beyond the log's limit of 20 lines a second, so it can be higher than the number of rows in the Capture Log. If the count can't be read, the card shows the logged count instead. It does not turn high block volume into an attack warning. Click it to open today's blocked rows in the Capture Log.

## Devices

**Devices → All Devices** - everything FoilGateway has seen. Search, filter (Online, New, Blocked or Local Network Only, Trusted), and sort. Scroll loads more in batches of 100.

Each row shows a label, address, maker when known, policy label, and optional new / telemetry blocked labels. Unnamed devices get Give It a Name.

Open a device for:

- **Policy** - Trusted, Normal, Local Network Only, or Block All.
- **Audit** - lets that device's traffic through while writing down what would have been blocked.
- **Telemetry** - stops known telemetry for this device only.
- **Websites and Addresses** - Block It (default) or Allow It per entry.
- **Connections Now** - live connections for that device.
- **More** - Forget, Block All, and related actions.

## Troubleshooter

**Devices → Troubleshooter** - shows why a device's traffic is being blocked and lets you allow it.

Pick a device, then choose a filter beside the device picker:

- **All attempts** - shows stopped attempts and traffic allowed during Audit.
- **Stopped only** - shows traffic FoilGateway blocked.
- **Audit allowed only** - shows traffic that Audit let through and would otherwise have blocked.

The page shows status notes, a likely-cause strip when one is known, and Allow actions beside that line. Stopped and Audit-allowed attempts stay on separate lines, even for the same address. Blocked apps can be allowed from here.

## Capture Log

**Capture Log** - searchable history of blocks, device events, alerts, audit rows, DHCP, settings changes, and list downloads.

Filters: Needs a Look; kind (All, Blocked, Devices, Alerts, Audit, DHCP, Settings, Downloads); search; Today; date range; sort; Download.

Retention and download controls also sit under Settings → Capture Log.


# Protection

Copyright (C) 2026 iBGeek

## Firewall Home

**Firewall → Status** shows:

- **Protection** - Protection Mode and Protection Level.
- **Hardening settings** - Threat Lists, Telemetry Block, Encrypted DNS (DoT 853), Strict Outbound, Block VPN Ports, Block IPv6, Whitelist Expiry, Stronger Identity, Deeper Detection, Remote Desktop Outside, Remote Desktop On LAN.
- **Network Health**
  - **In Path** - Yes when traffic is crossing the gateway; Not Yet when it is not.
  - **Filtering** - On when filtering rules are loaded; Off when they are not.
  - **Bridge** - Up when the bridge is up; None when there is no bridge.
  - **Settings Reachable From** - Local Network Only, or Home Network Or Router Side.
  - **Pending Undo** - the change waiting to be kept and seconds left, or None.
  - **Device uptime** and **FoilGateway uptime**.

When Threat Lists or Block Encrypted DNS (Port 853) are On, a notice about encrypted DNS on port 443 appears. Some apps still use encrypted DNS on port 443. FoilGateway often misses those names. Names already on your lists still become address blocks. When Block Encrypted DNS is On, the notice also states that encrypted DNS on port 853 is blocked.

## Protection Mode

**Protection Mode** - sets how much traffic is allowed to and through the gateway.

- **Normal** - applies the Normal protection level. Settings can be changed afterward.
- **Audit** - lets all traffic through and logs what would have been blocked. Safety rules still apply. Fresh installs start here.
- **Local Network Only** - blocks traffic between the LAN and the internet. Devices can still reach FoilGateway. Trusted devices are included.
- **Block Everything** - blocks all traffic to and through the gateway. Safety computers can open the settings pages and connect over SSH. Both require signing in.

**Changing the mode:** Firewall → Protection Mode, choose a mode. A list of the settings that will change is shown with OK or Cancel. Block Everything also asks you to type BLOCK.

**Leave Audit · Apply Normal** applies the Normal protection level. A list of the settings that will change is shown with OK or Cancel.

## Protection Levels

**Protection Level** - a named set of Hardening settings. Applying a level also sets Protection Mode to Normal.

- **Normal** - Threat Lists On, Block All Telemetry Off, Block Encrypted DNS (Port 853) Off, Whitelist Expiry On, Strict Outbound Off, Block VPN Ports Off, Block IPv6 Off. Remote Desktop from outside is blocked. Remote Desktop on the LAN is allowed.
- **FortNox** - the Normal settings, plus Block Encrypted DNS (Port 853) On, Block All Telemetry On, Strict Outbound On, and Remote Desktop on the LAN blocked.
- **Custom** - at least one Hardening setting differs from Normal and from FortNox.

**Applying a level:** Firewall → Protection Levels, Review And Apply. A list of the settings that will change is shown with OK or Cancel. Reset To Normal applies the Normal level the same way. Settings can be changed afterward under Hardening.

## Hardening

**Hardening** - the individual settings that Normal and FortNox set. Changing one moves the Protection Level to Custom.

**Opening it:** Firewall → Hardening.

**Block All Telemetry** - stops known tracking and telemetry addresses for every device, both ways.

- **On** - those addresses are blocked.
- **Off** - telemetry addresses pass unless a device has its own telemetry block.

**Threat Lists** - stops known bad networks (Spamhaus DROP and DROPv6) and botnet servers (abuse.ch Feodo), both ways. Lists download about once a day.

- **On** - threat list addresses are blocked.
- **Off** - connections to threat-list addresses pass unless another rule stops them.

**Block Encrypted DNS (Port 853)** - stops DNS over TLS on port 853. Off by default and in the Normal protection level. On in FortNox. It applies to every device, including Trusted devices, Whitelist addresses and Allows.

- **On** - port 853 is blocked through the gateway. Devices set to require DNS over TLS (for example Android Private DNS set to a provider name) cannot look up names.
- **Off** - port 853 passes through the gateway.

**Strict Outbound** - devices can start new connections only for DNS, the ports they were already using when it was turned on (the last 30 days), their own Allows, the Whitelist, and Trusted devices. Anything new, such as a new app using a different port, is blocked until you add an Allow on the Troubleshooter (Allow This Address). Black, Threat, Country, VPN and DoT blocks still apply to the ports kept open. Turning it on shows how many ports stay open and asks first. Turning it off and on again takes a fresh list.

- **On** - new outbound that matches no rule is blocked. Blocked apps can be allowed from Devices → Troubleshooter.
- **Off** - new outbound follows Whitelist, Blacklist, threat lists, geo, Ports, and the other Hardening settings only.

**Block VPN Ports** - stops VPNs that use their standard ports: WireGuard (UDP 51820), OpenVPN (UDP 1194) and IPsec (UDP 500 and 4500). It does not stop every VPN: many VPN apps use other ports, such as 443, and still work. It applies to every device, including Trusted devices, Whitelist addresses and Allows.

- **On** - those ports are blocked through the gateway.
- **Off** - those ports pass through the gateway.

**Block IPv6** - controls IPv6 through the gateway onto the LAN. Default Off.

- **On** - no IPv6 traffic is forwarded across the gateway, including neighbour discovery and DHCPv6. Neighbour discovery to the gateway itself still works for local management.
- **Off** - IPv6 is allowed through the gateway with the same hardening that applies to IPv4.

**Whitelist Expiry For Auto Allows** - time limit for Allows created from Audit or the Troubleshooter. Default Off.

- **On** - Allows for an address expire after 30 days. Opening a port for a device, or taking an entry off its deny list, never expires, so those show a single Allow button.
- **Off** - those Allows stay until you remove them.

**Allow · Permanent** - creates an Allow that stays until you remove it, whether Whitelist Expiry is On or Off.

**Stronger Device Identity** - when a phone switches to a new private MAC address, it keeps its earlier name sooner: once the old address has been quiet for 30 seconds instead of 60. It matches by the same IP address or host name. The device's setting is not copied. Default Off.

- **On** - those hints are used for returning devices.

**Deeper Detection** - looks for port sweeps and repeated TCP connection failures in traffic passing through the gateway. Default Off.

- **On** - checks forwarded TCP connections for port sweeps, repeated connection failures and fan-outs (one port tried across many addresses).
- **Off** - stops new checks and clears pending attempts. Capture Log history stays.

A port sweep is twelve different ports tried on one remote address within sixty seconds. Repeated connection failures are eight refused or unanswered attempts to one service within sixty seconds. A fan-out is one port tried on twenty or more different addresses within sixty seconds, with every attempt refused or unanswered: the way worms and network scans spread. An unanswered attempt has had no observed connection reply for ten seconds while observation is healthy. Retransmissions count as the same attempt. Detection checks up to about 500 new connections at a time. A burst bigger than that, such as a fast scan, is too much to check one by one: alerts already found stay, and one possible-scan alert names the device and remote address that sent the most (at most one per source per hour).

Already blocked traffic and traffic covered by an Allow, Trusted, Whitelist, infrastructure or open-port rule are excluded. Traffic allowed by Audit is still checked.

**Observation** - the current state, shown below the switch. Watching means observation is active. A degraded or unavailable state includes a message about the problem. Interrupted observation clears pending checks.

New warnings for the same subject have a five-minute cooldown. A later successful reply resolves the matching failed attempt. Alerts show the attempts still needing attention; Capture Log keeps the original record.

**Using it:** Firewall → Hardening, Deeper Detection. Default Off.

**New Devices** - what a device gets the first time its MAC shows up. The device is flagged as new either way.

- **Normal** - the device starts with the Normal device policy.
- **Local Network Only** - the device starts with the Local Network Only device policy.

## Other Traffic

**Other Traffic** - frames that aren't IP, such as LLDP, Spanning Tree, 802.1X or Wake-on-LAN. The page lists each type seen, which devices sent it, how many packets and how much data, and when it was last seen. Hover over Sent By to see each device's own counts.

- **Allowed** - the default for every type. Click to block it; a confirmation lists the devices that use it.
- **Blocked** - every port drops the type, both ways. Click to allow it again.

IPv4, IPv6, ARP, VLAN and PPPoE aren't listed because the IP rules already check them. Block Everything blocks every type. The first time a device sends a new type, the Log gets a note.

**Opening it:** Firewall → Other Traffic.

## Best Practices

**Best Practices** - Firewall → Best Practices. You will be presented with several questions. After which you will be given a list of best practices that match your answers and an opportunity to instate those changes or ignore the recommendations.

## Geo-Blocking

**Geo-Blocking** - stops traffic to and from ticked countries, both ways. Trusted devices skip geo-blocking.

**Using it:** Firewall → Geo-Blocking. Tick a country to block it. Changes apply as you tick. Country blocking needs the location database. If the database is Off, the page links to Settings → Time and Location.

## Whitelist and Blacklist

**Whitelist** - always lets the listed hosts, URLs, or addresses through. Whitelist beats telemetry blocks, Blacklist, threat lists, and countries. Local Network Only and Block Everything still apply when a Whitelist entry is present. Names are looked up again every few minutes. A name becomes the addresses it resolves to, and an address not seen for 30 days is dropped. Sites on shared servers (big hosting and CDN companies) can share addresses, so listing one can also block or allow another site on the same servers; the list says when two listed sites share addresses. When Whitelist Expiry is On, Allows created from Audit or the Troubleshooter expire after 30 days unless you used Allow · Permanent.

**Blacklist** - always stops the listed hosts, URLs, or addresses, both ways. Trusted devices skip the Blacklist.

**Editing lists:** Firewall → Whitelist or Firewall → Blacklist.

## Audit

**Audit** - while Audit is on for the whole network or for one device, the list shows traffic that would have been blocked but was let through.

**Buttons on each row:**

- **Allow · Permanent** - keeps that destination allowed. The Allow stays until you remove it.
- **Mark Handled** - marks those lines as looked at without allowing anything. When Audit is off, the normal rules block that destination again.

**Leave Audit · Apply Normal** applies the Normal protection level. A list of the settings that will change is shown with OK or Cancel.

**Opening it:** Firewall → Audit.

## Rules as Loaded

**Rules as Loaded** - shows the live rules FoilGateway has loaded.

**Opening it:** Firewall → Rules as Loaded.

## Device Policies

**Device Policy** - per-device setting on the device page.

- **Trusted** - skips Blacklist, threat lists, and countries. Telemetry blocking can still apply. Local Network Only and Block Everything still apply at the network level.
- **Normal** - follows the network Protection Mode, Hardening settings, Whitelist, Blacklist, threat lists, geo-blocking, and Ports.
- **Local Network Only** - that device cannot reach the internet through the gateway.
- **Block All** - that device is cut from traffic to and through the gateway.

## DNS Proxy (Addon)

A DNS Proxy addon for FoilGateway Network is in development and will be available in the future.

**Fits when**

- You have no DNS filter such as Pi-hole and want FoilGateway to own DNS filtering and learn which names devices look up.
- Clients resolve over HTTPS on port 443, so ordinary DNS on port 53 never shows those names to FoilGateway.

**Already covered when**

- You already run a DNS filter such as Pi-hole.
- LAN↔WAN blocking alone is enough (threat lists, telemetry addresses, ports, geo, Strict Outbound).


# Ports

Copyright (C) 2026 iBGeek

## What Ports Control

**Ports** - whether the router side (WAN) may start connections into your devices on a TCP or UDP port, and whether your devices may start those ports toward the router side. A device's own setting wins over the Global setting for that port. The Global tab shows how many devices have their own setting.

In Normal and Audit, these choices apply. In Local Network Only or Block Everything, those modes block traffic to and through the gateway; the Ports page shows a notice.

## Global and Per Device

- **Global** - one setting for every device on that port.
- **Per Device** - every device listed; open a row for overrides. Filter All / With Own / Same as Global. Same as Global clears an override.

Per-device choices: Same as Global, Allow, Block Incoming, Block Outgoing, Block Both.

## Choices

"Incoming" means the internet (router side) starting a connection to a device behind FoilGateway. "Outgoing" means a device behind FoilGateway starting a connection out to the internet (router side).

- **Allow** - open both ways.
- **Block Incoming** - the internet cannot start connections to your devices on that port. Your devices can still connect out.
- **Block Outgoing** - your devices cannot start connections out on that port. Incoming stays open, so the internet can still connect in. To close the port both ways, choose **Block Both**.
- **Block Both** - closed both ways.

Hover over a choice to see what it does.

FoilGateway only controls traffic that passes through it. Devices behind it talk to each other through your switch or Wi-Fi, so these choices never block one of your devices from reaching another.

Unset ports are treated as Block Incoming until you set them.

**Adding a port:** Add a Port by Hand (protocol + number + choice). Custom ports can be removed.

## WAN and LAN

**WAN** - the port toward your router or modem. **LAN** - toward your switch, Wi-Fi, and devices. From the router side means something on the WAN side of FoilGateway trying to reach in.

## Remote Desktop (TCP 3389)

Remote Desktop from outside starts blocked. Devices behind the LAN port can still use it. FortNox also blocks Remote Desktop from your devices to the router side and between devices on different gateway ports. Devices on the same switch or Wi-Fi reach each other directly, so FoilGateway cannot block Remote Desktop between them.

**Opening it for one device:** Ports, that device, set the port as needed.

## Risky Ports and Alerts

Other ports show risk notes when known. When a new port shows up in traffic, the Dashboard can alert. Open Ports or the Troubleshooter from the alert.

## Placement

Everything downstream of the LAN port (switches, Wi-Fi, and all devices behind FoilGateway) is protected. Anything upstream of the WAN port is not.


# Settings

Copyright (C) 2026 iBGeek

**Settings** - gateway configuration. Sub-topics, in order: Network & Access, Certificates, Time and Location, Capture Log, Users, Notifications, View, Setup, Updates, Help, About (always last). The API Reference opens from Users.

## Network & Access

**Ports (WAN / LAN)** - which interfaces are WAN and LAN. WAN is locked until you Unlock WAN (confirm; undo timer). Whether this settings page and SSH answer from the router side depends on Who Can Open This Page.

**Gateway Address** - DHCP from the router, or a fixed address with gateway and DNS. After a fixed-address change, open the new URL within the countdown and sign in to keep it.

**Internet speed test** - measures the gateway's internet download speed, upload speed and HTTP response latency using Cloudflare.

The panel shows:

- **Download** and **Upload** - measured speed in Mbps.
- **HTTP response latency** - the median time from sending a request to the first byte of the reply, in milliseconds. Name lookup, connection and encryption setup are not counted. This is not an ICMP ping.
- **Progress** and **elapsed time** - the current test stage and time spent running.
- **Last result** - the most recent completed test and its time. Kept until FoilGateway restarts.

**Buttons:**

- **Run speed test** - starts a test. Needs an admin, or a user with the "Run a speed test" permission.
- **Cancel** - stops the test. Wait for cleanup to finish before starting another.

A test can transfer up to 64 MiB down and 16 MiB up, plus protocol overhead, and may slow other traffic. Download is measured for up to 8 seconds from its first byte, or until 64 MiB arrives. Upload sends a short trial first, then an upload sized to last about 8 seconds at that rate (up to 16 MiB); the server's reply time after the last byte is not counted. Connection setup is not counted in either speed. It has a forty-second overall limit. If a test fails or is cancelled, the earlier completed result stays.

The gateway uses HTTPS certificate checks. Cloudflare receives its public address and measurement requests. Results estimate the gateway's connection to Cloudflare.

**Using it:** Settings → Network & Access, below Gateway Address.

**Who Can Open This Page**

- **Anyone on the Home Network or the Router Side** - default after the wizard.
- **Only Devices Behind the Gateway** - the router side cannot reach the sign-in page or SSH. Safety computers can open the settings pages and connect over SSH. Both require signing in.

Pick one and press **Save**. Switching to Only Devices Behind the Gateway asks first, because a browser on the router side loses this page.

**Settings Port** - HTTPS port for these pages. Kept open for Safety computers.

**Safety** - toggle Safety and edit always-allowed IPv4 hosts. Safety computers can open the settings pages and connect over SSH. Both require signing in.

## Certificates

Download the gateway certificate authority and install it so browsers stop warning. Windows, macOS, iPhone/iPad, and Android steps are on the page. The certificate is generated on the gateway. Only install it on your own computers. It is limited to local names (like foilgateway.local) and private addresses, so it can never vouch for other websites, even if someone copied the gateway's files. Gateways that had the older, unlimited certificate authority get a new limited one when they update; admins see a notice, and computers that installed the old one should install the new one.

## Time and Location

Clock display (12/24h, date formats) and the location database used for Geo-Blocking. Progress, retries, errors, and Try Now show if a download stalls.

Also shows Device uptime and FoilGateway uptime.

## Capture Log (settings)

Retention, a link into the full log, and download controls.

Lines are kept for the number of days you choose. Choosing fewer days asks first and says how many old lines will be deleted, because they can't be brought back. Whatever the days say, the log keeps at most 500,000 lines so it can't fill the gateway's disk: past that, the oldest lines (DHCP lines first) are removed early and an alert says so.

## Users

Who can sign in to these pages or use the API. Sign out is top-right on every page.

- **Users** lists every user with their role, whether they can sign in on the web, and whether they can use an API key. **Add User** and **Edit** open the same dialog.
- **Admin** users can do everything. **Custom** users get only the permissions ticked for them.
- Monitoring permissions: status and dashboard, devices, alerts and audit, Capture Log, firewall rules and ports (view only), speed test results, updates (see if one is out).
- Action permissions: block or allow a device, the Black list, the White list, mark alerts handled, run a speed test, check for updates.
- A Custom user sees only the pages and buttons their permissions cover. The server refuses anything else anyway.
- **Sign in on the web** needs a password of 10 or more characters. **Use the API with a key** gives the user an API key.
- The gateway always keeps one admin who can sign in. You can't make the last one Custom, turn off their web sign-in, or remove the user you are signed in as.
- **Password** (top right on every page, and **Your Password** here) changes the password of the user you are signed in as. Every user can use it, Custom users too. It asks for your current password and the new one twice, and signs you out everywhere else. When an admin sets a new password for someone in Edit, that user's sign-ins end too.
- **Signed In** lists open sessions. **Sign out** ends one.

### API keys

- Every key has the same access, whatever its user's role. It can read everything except users, notifications and backups, and it can change protection settings: firewall, lists, ports, devices and Best Practices. It can't manage users, keys, passwords, notifications, certificates, backups, updates, restart or setup; sign in on the web for those.
- A key starts with `fgk_`. It is shown once, when it is made, with a **Copy** button. The gateway keeps only a fingerprint of it, so a lost key can't be shown again. Make a new one instead.
- In a user's Edit dialog, **New Key** replaces the old key and **Revoke** stops it. Each asks first; after you confirm, the old key stops working at once.
- **API Keys** lists each user's key by its first characters, when it was last used, and from which address.
- Wrong keys count toward the same lockout as wrong passwords: after 5 wrong tries from one address, that address has to wait.
- Turning off a user's API access stops their key. Turning off web sign-in ends their open sessions.

### Lists and permissions

The Black list and the White list have separate permissions. Adding an address to one list takes it off the other, so that needs both permissions. A user with only one of them is told the address is on the other list, and nothing changes. Taking an entry off a device's deny list from the Troubleshooter also needs both.

### Refused calls

When a user tries something they aren't allowed to do, the call is refused and written to the Capture Log (under Alerts and All). The dashboard gets one alert per user per 10 minutes, such as "3 refused calls from homeassistant", and its count goes up while more come in.

### API Reference

**Open the API Reference** (on Users) lists every call a key can make, the permission it needs, and what it does. It also shows the permission ids and the notification format. Calls not listed are for admins only, except the protection settings a key can change (see API keys). A call that isn't allowed gets 403.

A change made through the API waits to be kept, like a change made on the page. Send `POST /api/confirm` after it. Only the user who made the change, or an admin, can keep it. If nobody keeps it, it is undone when the undo time runs out.

## Notifications

Sends events to other systems, such as a home assistant, as signed JSON messages.

- **Add Destination** takes a name and a web address (http or https). You can have up to 10.
- When you add one, the gateway shows its **signing secret** once, with a **Copy** button. Each message carries a signature made with that secret, so the receiver can check it came from this gateway. **New Secret** makes a new one, and later messages use only the new secret.
- **Send these** picks which events go to that destination: new device, needs a look, blocked connections, audit, settings changed, update available, gateway started, sign-ins.
- **Send Test** sends a test message. **Edit** changes the name, address or events and keeps the secret. **Remove** deletes the destination.
- New device, needs-a-look and blocked messages go once per device every 5 minutes. The first goes at once. The rest in those 5 minutes arrive as one message that starts with the count, such as "4 more like this in 5 minutes".
- **Sign-ins** sends each successful sign-in on the settings page, with who and from where. It is off unless you tick it. Every sign-in is also in the Capture Log.
- An address with plain **http://** that isn't on your home network shows a warning: anyone along the way can read the messages. Use https:// when the receiver supports it.
- An address on the gateway itself (127.x, localhost, ::1) or a link-local one (169.254.x, fe80::) is refused unless you tick **Send to an address on this gateway or link-local**. Destinations saved before this version keep working.
- **Recent Sends** shows the last 50 messages: when, to whom, what, and the result. If an address can't be reached, the gateway tries again for 10 minutes and shows **Retrying**. After that the message shows **Not delivered**. A message that got through on a later try shows **Retried, delivered**.

## View

Which Dashboard cards are on. The server stores choices by card id. Turning a card off stops measuring work only that card needs.

## Setup

- **Run Setup Again** - type YES. Devices keep working until the last step; that step undoes itself if the browser loses the gateway. Users and their keys stay as they are. While setup runs, only admins can open it. Other users see a message to try again later.
- Restart FoilGateway.
- Download Backup, restore (summary, Cancel, Download Backup First).
- Roll Back to the previous release when one is kept.

## Updates

**Updates** - checks GitHub Releases for a newer FoilGateway Network build and installs it when you ask.

- **Current Version** - the build running now.
- **Latest Version** - the newest release on GitHub, with its date and release notes.
- **Last Checked** - when FoilGateway last asked GitHub.

**Buttons:**

- **Check Now** - asks GitHub for the latest release right away. FoilGateway also checks shortly after it starts and every hour. If a check fails, it tries again sooner.
- **Install Update** - downloads the matching binary and web package, checks that the publisher signed them (an update without a valid signature is refused, so a tampered download can't be installed), installs into the version slots, and restarts. Shown only when a newer release is available. A confirm lists the version change and that the gateway restarts.
- **Roll Back To Previous Version** - puts back the version kept from the last update and restarts. Shown when a previous slot exists.

When a newer version is available, a notice shows at the top of every page. Open Updates on the notice goes to this page; it does not install anything.

After Install Update, sign in again within 10 minutes. If nobody signs in by then (for example because the new version can't start), FoilGateway puts the previous version back by itself. Updates never install by themselves.

FoilGateway installs its own updates. If an update ever has a problem, sign in to the gateway over SSH and run this command. It updates FoilGateway and keeps your settings:

```
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```

If you are signed in as root, leave out sudo.

**Opening it:** Settings → Updates.

## Help

Settings → Help. Tabbed categories matching this manual, search, Download Manual.

## About

Settings → About (always last). Product name, version, OS, architecture, board when known, Software License text, Download Manual. [Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1).


# If Something Breaks

Copyright (C) 2026 iBGeek

## If You Can't Reach This Page

1. **Use a safety computer.** The computer you added during setup can open this page (sign in as usual).
2. **Wait about 3 minutes.** A change that cuts you off undoes itself within the rollback timer if this browser cannot reach the gateway.
3. **Log in over SSH, then run** `foilgw rollback` for the last good settings, or `foilgw rollback-version` for the previous release.
4. **Pulling the power is safe.** Unplug the gateway, wait a few seconds, plug it back in. Settings stay; the running state restarts.

## Red Alert: Traffic Through the Gateway Is Blocked

The gateway never lets traffic through unprotected. From the moment it boots, it holds back everything that crosses it until its protection rules are loaded. If the rules can't load, it keeps holding and shows a red alert on every page, with what failed.

- **This page and SSH keep working**, so you can always get in and fix it.
- **The gateway tries again every 30 seconds** on its own. **Try Again** tries at once.
- **If it started after an update**, open Settings · Updates and use **Roll Back To Previous Version**.
- **Let Traffic Through Anyway** (admins only) gives devices the internet back without any protection until the rules load or the gateway restarts. Use it only to get people online while you fix the cause.
- Over SSH, `journalctl -u foilgw` shows the full error.

## Something Stopped Working After a Block

1. Open Devices → Troubleshooter (or follow the alert).
2. Read the likely-cause line. Use Allow for that site, address, or port if the device needs it.
3. Check Firewall → Audit if you are still in Audit. Use Allow · Permanent for what should keep working.
4. If you ticked a country, untick it or whitelist the site.
5. Check Protection Mode. Local Network Only and Block Everything block traffic to and through the gateway.
6. If you just applied FortNox, Strict Outbound or LAN Remote Desktop may be blocking the app. Use Devices → Troubleshooter, or Reset To Normal under Protection Levels.

## Geo or List Download Stuck

On Settings → Time and Location (geo) or Firewall list panels: wait for the retry schedule, read the error, use Try Now. Lists download when you enable a feature that needs them.

## Wrong Port Roles (WAN / LAN)

Unlock WAN only when you mean to move it. Confirm and watch the undo timer. If you lose the page, wait for rollback or use a Safety computer / SSH.

## After a Restore or Roll Back

Download a backup before restore or version rollback when the dialog offers it. Restore shows a summary. Version rollback lists what you lose.

## SSH Commands

- `foilgw rollback` - last good settings
- `foilgw rollback-version` - previous release binary and web
- `foilgw show` - prints the full firewall rules (nftables) FoilGateway would load from the saved settings; long and technical, useful for support
- `foilgw apply` - apply rules / config
- `foilgw version` - print version
- `foilgw verify-release SHA256SUMS SHA256SUMS.sig` - checks that downloaded release files carry the publisher's signature (then check the files with `sha256sum -c SHA256SUMS --ignore-missing`)

Exact flags follow `foilgw` usage on the box.

## Service Sandbox

FoilGateway runs in a sandbox: it can change only its own files, its install folders and the network settings it manages, and it has only the system permissions a gateway needs. The settings are in `/etc/systemd/system/foilgw.service.d/10-foilgw-sandbox.conf`, which FoilGateway keeps up to date. To use your own settings, delete that file's first line and edit it; FoilGateway then leaves it alone. Run `systemctl daemon-reload` and `systemctl restart foilgw` after any change.

## Still Stuck

[Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1)


# Limits

Copyright (C) 2026 iBGeek

## Placement

Everything downstream of the LAN port (switches, Wi-Fi, and all devices behind FoilGateway) is protected by FoilGateway. Anything upstream of the WAN port is not.

## Encrypted DNS on Port 443

When Block Encrypted DNS (Port 853) is On, FoilGateway blocks DNS over TLS on port 853. Devices set to require DNS over TLS (for example Android Private DNS set to a provider name) cannot look up names while it is On. Some apps still use encrypted DNS on port 443. FoilGateway often misses new names from those apps. Names already on your lists still become address blocks. IP, port, geo, and threat hardening still apply.

See Protection → DNS Proxy (Addon).

## Stopped Traffic and Alerts

Blocks remain in the Capture Log and the explicit blocked-attempts view. They do not create attack-volume warnings or alerts about traffic the gateway already stopped. Audit is different: it allows the traffic, so an unhandled warning can still appear.

## Country Blocks

Country matches use the installed address database, for both IPv4 and IPv6, in both directions. An unknown or missing country range cannot be matched. A location describes the public endpoint address, not necessarily the service or person's physical location.

DHCP and, when IPv6 is enabled, neighbour-discovery bootstrap exceptions precede country checks. Audit, Trusted devices, device Allow entries and Whitelist entries keep their existing precedence. Explicit router-side open ports also accept new incoming traffic before country checks; an incoming UDP packet can therefore pass from a selected country on an opened port. Selecting a country is therefore not an unconditional deny on an explicitly opened port. These exceptions are unchanged. Non-exempt tracked sessions are rechecked after a country policy or list generation changes.

Use the forwarded map to see recent accepted activity and the stopped-attempts mode or raw log to see drops. A stale connection-tracking entry alone is not evidence that a country rule failed.

## IPv6

Block IPv6 (Hardening) defaults to Off. Off allows IPv6 through the gateway with the same hardening that applies to IPv4. On blocks all IPv6 forwarding across the gateway, including neighbour discovery and DHCPv6. Neighbour discovery to the gateway itself still works for local management. Threat feeds include DROPv6. Safety hosts can be IPv4 or IPv6 addresses.

## VPN Tunnels

Traffic inside a VPN tunnel cannot be read. Geo and threat lists apply to the tunnel endpoints you can see. Block VPN Ports (default Off) stops VPNs on their standard ports only; VPN apps that use other ports, such as 443, still get through.

## Trusted Devices

Trusted skips Blacklist, threat lists, and countries. Telemetry blocking can still apply. Local Network Only and Block Everything still apply at the network level.


# About

Copyright (C) 2026 iBGeek

## Product

**FoilGateway Network** by **iBGeek**. Version, OS, architecture, and board (when the box reports one) show on Settings → About.

## Software License

```
FoilGateway Network
Copyright (C) 2026 iBGeek

Permission is granted to anyone to use, copy, modify, and share this
software and its source, free of charge, for personal, educational, or
other non-commercial purposes, subject to the conditions below.

You may not sell this software, offer it as a paid product or paid
hosted service, or use it as part of a commercial product or service,
without a separate commercial license from iBGeek.

You must keep this copyright notice and this permission notice in all
copies and substantial portions of the software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT, OR OTHERWISE, ARISING FROM, OUT OF, OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

For commercial licensing, contact iBGeek.
```

## Support

[Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1)

## Download Manual

Use Download Manual on Help or About for a standalone copy of this manual.


# Glossary

Copyright (C) 2026 iBGeek

- **WAN** - the port toward your router or modem.
- **LAN** - the side toward your switch, Wi-Fi, and devices.
- **SSH** - a way to log in to the gateway from a terminal.
- **MAC** - a device's hardware address on the network. Phones may randomize it.
- **CIDR** - a way to write a range of addresses, like 10.0.0.0/8.
- **HTTPS** - the encrypted web address for this settings page.
- **DHCP** - how devices get their network address automatically, usually from your router.
- **DNS** - how devices turn names like example.com into addresses.
- **IPv4 / IPv6** - the older and newer kinds of internet address. Most homes use both.
- **Port** - a numbered door on a device for one kind of connection (for example 443 for secure websites).
- **Forwarded traffic** - traffic passing through the gateway between your devices and the internet, rather than to the gateway itself.
- **Bridge** - FoilGateway passes traffic through; your router still hands out addresses.
- **Audit** - lets traffic through and logs what would have been blocked. Safety rules still apply.
- **Normal** - Protection Mode that applies the Normal protection level; also the name of that level (Threat Lists On, Block All Telemetry Off, Block Encrypted DNS Off); also a device policy that follows network Hardening, lists, geo, and Ports.
- **FortNox** - Protection Level with Block Encrypted DNS On, Block All Telemetry On, Strict Outbound On, and Remote Desktop blocked on the LAN.
- **Custom** - Protection Level when a Hardening setting differs from Normal and FortNox.
- **Local Network Only** - blocks traffic between the LAN and the internet.
- **Block Everything** - blocks all traffic to and through the gateway. Safety computers can open the settings pages and connect over SSH. Both require signing in.
- **Trusted** - device policy that skips Blacklist, threat lists, and countries.
- **Block All** - device policy that cuts that device from traffic to and through the gateway.
- **Safety** - computers that can open the settings pages and connect over SSH. Both require signing in.
- **Telemetry** - usage and diagnostic data devices send to makers or third parties.
- **Threat Lists** - downloaded bad-network and botnet lists (Spamhaus DROP / DROPv6, Feodo, and related feeds).
- **Geo-Blocking** - stop traffic to and from ticked countries.
- **Whitelist** - always allow listed hosts or nets.
- **Blacklist** - always stop listed hosts or nets.
- **Strict Outbound** - allow only new outbound that matches your rules.
- **Block IPv6** - when On, no IPv6 passes the gateway onto the LAN; when Off, IPv6 is allowed with IPv4-matching hardening. Default Off.
- **Block Encrypted DNS** - Hardening setting that stops DNS over TLS on port 853. Off by default and in Normal; On in FortNox. While On, devices set to require DNS over TLS cannot look up names.
- **DoT / DoH** - DNS over TLS (853) / DNS over HTTPS (often 443).
- **Stronger Identity** - remembers hostname and DHCP fingerprint hints when a phone rotates its MAC. Default Off.
- **Needs a Look** - Capture Log filter for rows worth a glance.
- **Undo / Rollback Timer** - if the browser loses the gateway after a risky change, the change undoes itself within the timer.
- **FoilGateway Network** - this product.
- **iBGeek** - copyright holder, Copyright (C) 2026.

