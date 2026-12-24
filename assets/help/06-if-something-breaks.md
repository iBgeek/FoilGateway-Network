# If Something Breaks

Copyright (C) 2026 iBGeek

## Quick First Steps: Self-Heal & Auto-Snapshots

Before digging into cables or settings, try these two built-in recovery tools:

- **Run Self-Heal** - Open the **Dashboard** and click **Run Self-Heal** in the System Health card. FoilGateway checks firewall rules, DNS, network links, and services, repairs common issues automatically, and reports what it found.
- **Restore an Automatic Snapshot** - If a recent setting change caused trouble, open **Settings → Storage & Backups** and click **Restore** on a recent entry under **Automatic Snapshots** to return to a working configuration in one click.

## If You Can't Reach This Page

1. **Use a Safety computer.** Open the settings URL from a computer listed under **Management Safety** and sign in.
2. **Wait about 3 minutes.** Risky network changes undo themselves automatically if your browser loses contact before you click **Keep**.
3. **Use SSH.** Sign in over SSH and run `foilgw rollback` to restore your last working settings, or `foilgw rollback-version` to restore the previous software release.
4. **Power cycle.** Unplug the gateway, wait a few seconds, and plug it back in. Saved settings stay intact.

## Red Alert: Traffic Through the Gateway Is Blocked

If firewall rules fail to load, FoilGateway holds traffic and displays a red banner on every page (settings and SSH still work):

1. Click **Try Again** (the gateway also retries automatically every 30 seconds).
2. If this happened right after an update, click **Open Updates** and use **Roll Back To Previous Version**.
3. If you need internet access immediately while troubleshooting, an admin can click **Let Traffic Through Anyway** (turns off filtering until rules load or the gateway restarts).
4. Over SSH, run `journalctl -u foilgw` to read the error.

## An App or Website Stopped Working

1. Open **Devices → Troubleshooter** (or click the Dashboard alert).
2. Check the likely-cause line and click **Allow** beside the blocked site, address, or port.
3. If **DNS** is on, open **DNS → Query Log**, filter to that device, and click **Allow** on any blocked domain — or use **Pause Blocking** on **DNS → Overview** to test.
4. If you are in **Audit**, check **Firewall → Audit** and click **Allow · Permanent** for anything that should keep working.
5. Check **Firewall → Geo-Blocking** (untick a blocked country or add the site to **Whitelist**).
6. Check **Firewall → Protection Mode** (**Local Network Only** and **Block Everything** stop internet traffic).
7. If you just turned on **FortNox**, Strict Outbound or LAN Remote Desktop blocking may be the cause. Allow the app in **Troubleshooter**, or click **Reset To Normal** under **Firewall → Protection Levels**.

## Download Stuck (Geo-Blocking or Blocklists)

- For Geo-Blocking: go to **Settings → Time and Location**, read the error message, and click **Try Now**.
- For DNS Blocklists: go to **DNS → Blocklists**, read the error under the list, and click **Update**. Failed lists keep using their last working copy.

## Wrong WAN or LAN Port

Go to **Settings → Network & Access**, click **Unlock WAN**, fix the port assignment, and confirm before the undo timer runs out. If you lose access, wait 3 minutes for automatic rollback or use a Safety computer / SSH.

## Useful SSH Commands

- `foilgw rollback` - Restore the last working settings.
- `foilgw rollback-version` - Switch back to the previous installed version.
- `foilgw apply` - Re-apply saved settings and firewall rules.
- `foilgw show` - Print the active firewall rules (useful for support).
- `foilgw version` - Show the installed version.
- `foilgw verify-release SHA256SUMS SHA256SUMS.sig` - Verify downloaded release signatures.

## Still Stuck

Ask for help in [Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1).
