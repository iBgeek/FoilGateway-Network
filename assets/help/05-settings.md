# Settings

Copyright (C) 2026 iBGeek

Open **Settings** from the top bar. Pages in order: **Network & Access**, **Certificates**, **Time and Location**, **Capture Log**, **Storage and Backups**, **Users**, **Notifications**, **View**, **Modules**, **Setup**, **Updates**, **Help**, **About**.

## Network & Access

- **Ports (WAN / LAN)** - Assign which sockets are **WAN** and **LAN** (plus **WAN 2** when the Router module is on). Click **Unlock WAN** and confirm to change the WAN port.
- **Gateway Address** - Choose automatic (**DHCP**) or a fixed IP address, gateway, and DNS. After setting a fixed IP, open the new URL and sign in before the countdown ends to keep it. When the Router module is on, change the gateway's LAN address under **Router → DHCP** instead.
- **Internet Speed Test** - Click **Run speed test** to measure Download speed, Upload speed, and HTTP response latency. Click **Cancel** to stop a running test.
- **Who Can Open This Page** - Pick **Anyone on the Home Network or the Router Side** or **Only Devices Behind the Gateway**, then click **Save**.
- **SSH** - Controls terminal (SSH) access to the gateway. LAN SSH is always available; use the switch to allow or block SSH from the WAN side.
- **Settings Port** - Change the HTTPS port used for these pages (`8443` by default).
- **Management Safety** - Turn Safety on or off and edit the list of always-allowed IPv4 or IPv6 addresses.

## Certificates

Go to **Settings → Certificates** to download the gateway certificate and stop browser security warnings. Follow the Windows, macOS, iPhone/iPad, or Android instructions shown on the page. Install it only on your own devices.

## Time and Location

Go to **Settings → Time and Location** to set 12/24-hour clock format, date format, and the **Location Database** used for Geo-Blocking. Click **Try Now** if a download stalls. Also shows gateway and FoilGateway uptime.

## Capture Log

Go to **Settings → Capture Log** to set how many days of log history to keep (up to 500,000 rows max), jump to the full log, or download log files.

## Storage and Backups

Go to **Settings → Storage and Backups** to store logs and backups on a USB drive or extra internal drive, and to schedule automatic backups.

### Use an Extra Drive

1. Plug in a USB drive or install an extra drive.
2. Select it under **External Storage**.
3. If the drive is not formatted as `ext4`, click **Erase and Format** (erases everything on that drive).
4. Click **Use This Drive**. FoilGateway moves logs and backups onto it.

If the drive is unplugged later, FoilGateway falls back to internal storage and shows a notice until the drive returns or you switch back.

### Scheduled Backups

1. Turn **Scheduled Backups** on.
2. Pick a schedule (**Daily**, **Weekly**, or **Custom**), time of day, and how many **Backups to Keep**.
3. Click **Save**.

### Rotating Auto-Snapshots

FoilGateway automatically keeps rotating configuration snapshots whenever settings change, so you can undo a bad change in one click:

- Open **Settings → Security → Storage & Backups** (or **Settings → Storage and Backups** in Classic v2).
- Under **Automatic Snapshots**, see the timestamp and summary of each saved snapshot.
- Click **Restore** on any snapshot to roll your settings back cleanly with the usual safety countdown.

### Manual Backups and Restore

- Click **Back Up Now** to create a backup immediately.
- Under **Kept Backups**, click **Download** to save a copy to your computer, **Restore** to load a backup (shows a summary before applying), or **Remove** to delete one.

## Users

Go to **Settings → Users** to manage web accounts and API keys.

- **Add User / Edit** - Create **Admin** accounts (full access) or **Custom** accounts (tick only the monitoring and action permissions they need). Web passwords must be at least 10 characters.
- **Your Password** (also **Password** at the top right of every page) - Change your own password and sign out other sessions.
- **Signed In** - View active sessions and click **Sign out** to end any session.
- **API Keys** - Tick **Use the API with a key** in a user's Edit dialog to create an `fgk_` key. Copy it right away (it is shown only once). Use **New Key** to replace it or **Revoke** to disable it.
- **Open the API Reference** - Lists available API endpoints, required permissions, and notification payload format. Changes made via the API must be confirmed with `POST /api/confirm` before the undo timer expires.

## Notifications

Go to **Settings → Notifications** to send signed JSON event webhooks (for example to Home Assistant).

1. Click **Add Destination**, enter a name and `http://` or `https://` URL (up to 10 destinations), and copy the **signing secret** shown once.
2. Tick the events you want to send (**new device**, **needs a look**, **blocked connections**, **audit**, **settings changed**, **update available**, **gateway started**, **sign-ins**).
3. Click **Send Test** to verify delivery.

Use **Edit**, **New Secret**, or **Remove** on any destination. Check **Recent Sends** for the last 50 deliveries (**Delivered**, **Retrying**, **Retried, delivered**, or **Not delivered**). Tick **Send to an address on this gateway or link-local** if your receiver runs on localhost or a link-local address.

## View

Go to **Settings → System → View** (or **Settings → View** in Classic v2) to:

- **Switch Layouts (New v3 vs Classic v2)** - Pick **New v3 Layout** (dark-mode shell, slim top status strip, grouped sub-tabs, and mobile slide-out menu) or **Classic v2 Layout** (original sidebar navigation). Every new v3 feature—including Dual-WAN, Quick Find (Ctrl+K), Quick Help, One-Click Self-Heal, Rotating Auto-Snapshots, Encrypted Backups, and Live Streaming Updates—works in both layouts. Your choice is saved immediately in your browser.
- **Dashboard Cards** - Turn individual Dashboard status cards on or off (saved on the gateway for every browser).

## Modules

Go to **Settings → Modules** to turn optional modules on or off:

- **Router** - Turns FoilGateway into your network router (DHCP, WAN, Multi-WAN, VLANs, Port Forwards, WireGuard VPN, QoS). Starts the guided 5-step setup wizard when turned on.
- **DNS** - Turns on built-in DNS ad/tracker blocking, query logging, upstreams, and local DNS records.

## Setup

Go to **Settings → Setup** to:

- **Run Setup Again** - Type `YES` to re-run the initial setup wizard (keeps users and API keys).
- **Restart FoilGateway** - Restarts the gateway service.
- **Passphrase-Encrypted Backup & Restore** - Save all ports, safety, firewall settings, lists, and device rules in one file. Enter a passphrase of at least 8 characters before clicking **Download Backup** to protect the file with Argon2id + AES-256-GCM encryption (or leave the passphrase blank for a plain backup). When restoring an encrypted backup, FoilGateway asks for the same passphrase before applying your settings. Admin accounts and web passwords are never included in backup files.
- **Roll Back** - Return to the previous software version when available.

## Updates

Go to **Settings → Updates** to check for and install new releases from GitHub.

- **Check Now** - Checks GitHub immediately for a newer release.
- **Secure Signed Updates & Pre-Install Self-Test** - Clicking **Install Update** downloads the release over HTTPS, verifies its cryptographic signature against FoilGateway's publisher key, and runs an automatic pre-install self-test on the new binary before restarting. Sign in within 10 minutes after restarting; if nobody signs in or the new version cannot start, FoilGateway rolls back to your previous version automatically.
- **Roll Back To Previous Version** - Restores the previous version and restarts.

If you ever need to update manually over SSH (keeps all settings):

```
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```

Omit `sudo` if you are signed in as `root`.

## Help

Go to **Settings → Help** to browse topics by tab, search across all chapters, or click **Download Manual** for an offline copy.

## About

Go to **Settings → About** to view the version, OS, architecture, board info, software license, **Download Manual**, and [Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1).
