# Settings

In the default **New v3** layout, **Settings** is grouped into five tabs across the top, and **Updates** has its own top-level item in the left sidebar:

- **Network** — **Network & Access**, **Certificates**, **Time & Location**
- **Security** — **Storage & Backups**, **Capture Log**
- **System** — **View**, **Modules**, **Setup**
- **People** — **Users**, **Notifications**
- **Help & About** — **Help**, **About**, **API Reference**

In **Classic v2**, all Settings pages (including **Updates**) appear in one list under **Settings** in the left sidebar.

## Network & Access

Open **Settings → Network → Network & Access** (Classic v2: **Settings → Network & Access**):

- **Ports** — Assign which physical Ethernet port is **WAN** and which is **LAN**.
- **Gateway address** — Set FoilGateway's own management IP, using DHCP (automatically gives devices IP addresses) or a static address, when running in bridge mode (a transparent connection that filters traffic without changing IP addresses). (Automatically hidden in New v3 when the **Router** module is on, since your LAN IP is managed under **Router → DHCP**.)
- **Speed Test** — Run a quick internet speed check from the gateway.
- **Who Can Open This Page** — Choose whether the web interface answers **Anyone on the Home Network or the Router Side** (or **Anyone on the Internet Side or Behind the Gateway** when WAN faces the internet) or **Only Devices Behind the Gateway (Safer)**. Safety computers always have access.
- **SSH** (secure remote command-line access) — LAN devices and safety computers can always use SSH (with sign-in). Toggle **SSH From The Internet Side** (or **The Home Network (Router Side)**) Off unless you specifically need remote SSH.
- **Settings port** — Change the HTTPS management port (default `8443`). Uses Safe-Apply countdown.
- **Management safety** — List one or more trusted computer IP addresses that are never locked out of the management interface or SSH.

## Certificates

Open **Settings → Network → Certificates** (Classic v2: **Settings → Certificates**) to download FoilGateway's local Certificate Authority (`foilgateway-ca.crt` or `.cer`) so your browsers trust the management page without a warning. Built-in step-by-step instructions for Windows, Mac, iPhone/iPad, and Android are shown on the right. The CA is strictly limited to local names and private addresses — it can never vouch for public websites.

## Time & Location

Open **Settings → Network → Time & Location** (Classic v2: **Settings → Time and Location**) to set your **Time Zone**, **12-Hour / 24-Hour** clock, **Date Format**, and download or update the **GeoIP** database used by the Dashboard Map and **Geo-Blocking**.

## Storage & Backups

Open **Settings → Security → Storage & Backups** (Classic v2: **Settings → Storage and Backups**):

- **External Storage** — Plug in a USB drive or SD card to store logs and backups off built-in storage. FoilGateway never picks a drive automatically. Select the drive and click **Use This Drive** (for an existing `ext4` drive) or **Erase and Use** (then confirm **Erase and Format** in the dialog to format it as `ext4`). Space is reserved automatically for logs so backups can never fill the drive and stop logging. If the drive is unplugged, FoilGateway falls back to built-in storage automatically.
- **Automatic Config Snapshots** — FoilGateway automatically saves up to **10** configuration snapshots before important changes. Click **Restore** next to any snapshot to roll back (FoilGateway saves a snapshot of your current settings first so you can undo a restore).
- **Scheduled Backups** — Toggle **Back Up Automatically** to save settings **Daily**, **Weekly**, or on **Custom** days at your chosen time, and set **Backups to Keep** (`1` to `365`). Scheduled and manual backups both count toward this limit, and lowering it removes the oldest extra backups as soon as you save.
- **Kept Backups** — Click **Back Up Now** to create an on-demand backup on the gateway. On any kept backup, click **Download** to save a copy to your computer, **Restore** to roll back to it, or **Remove** to delete it. (Admin accounts and passwords are never overwritten by a settings restore.)

To download a backup file directly to your computer (plain or passphrase-encrypted), use **Backup and Restore** under **Settings → System → Setup** below.

## Capture Log Settings

Open **Settings → Security → Capture Log** (Classic v2: **Settings → Capture Log**) to set how many days of Capture Log lines to keep and to download **Everything** or a custom date range as a text file.

## View (Interface Layout & Dashboard Cards)

Open **Settings → System → View** (Classic v2: **Settings → View**):

- **Interface Layout** — Switch anytime between **New v3 Layout** and **Classic v2 Layout** (saved immediately per browser).
- **Dashboard Cards** — Turn individual Dashboard stat cards **On** or **Off** (saved on the gateway for every browser; turning a card off also stops measurements only that card needs).

## Modules

Open **Settings → System → Modules** (Classic v2: **Settings → Modules**) to turn **Router** and **DNS** **On** or **Off**.

## Setup, Encrypted Backup & Restore, Restart & Roll Back

Open **Settings → System → Setup** (Classic v2: **Settings → Setup**):

- **Run Setup Again** — Re-run the Setup Wizard for ports, settings port, and safety computers without changing admin accounts.
- **Restart** and **Roll back** — Restart FoilGateway, or roll back to the previous installed version if an update misbehaves.
- **Backup and Restore** — Download a single-file backup of your ports, safety list, firewall settings, lists, and devices (admin accounts and passwords are excluded):
  - Leave the passphrase blank and click **Download Backup** for a plain JSON backup.
  - Enter a passphrase of **8 or more characters** and click **Download Backup** to encrypt the file with **AES-256-GCM** (`foilgateway-settings.enc.json`).
  - To restore, choose a backup file and click **Restore** (you will be prompted for the passphrase if the file is encrypted, and given a button to download your current settings first).

## Users & Notifications

- **Settings → People → Users** (Classic v2: **Settings → Users**) — Add or edit accounts and assign granular permissions (full admin or limited view/alert/list roles).
- **Settings → People → Notifications** (Classic v2: **Settings → Notifications**) — Send real-time signed JSON webhook alerts (new devices, alerts, blocks, settings changes, updates, restarts, or sign-ins) to Home Assistant or your own receiver, with optional HTTPS certificate SHA-256 pinning and a **Send Test** button.

## Updates

Open **Updates** in the left sidebar (Classic v2: **Settings → Updates**):

- Check for new releases, view release notes, and install updates.
- Every update runs a pre-install self-test and starts an automatic **10-minute rollback timer**: sign in within 10 minutes after the gateway restarts to keep the new version, or FoilGateway automatically restores the previous version.
- You can also install or upgrade manually from the Linux shell on the gateway:

```
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```
