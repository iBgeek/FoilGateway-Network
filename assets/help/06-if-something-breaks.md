# If Something Breaks

## First Steps (No Command Line Needed)

1. **Run Self-Heal** — Open **Dashboard** and click **Run Self-Heal** on the System Health card (click **Health Checks** first if you want to see which check is failing). Self-Heal inspects and repairs common gateway issues automatically.
2. **Wait for Safe-Apply to Revert** — If a network, port, or firewall change broke your connection before you clicked **Keep These Settings** (or **Keep Router Setup** during a Router switch-over), wait for the countdown to finish (60 seconds for normal changes, 3 minutes for Router switch-over). FoilGateway puts the previous working settings back automatically.
3. **Restore an Automatic Config Snapshot** — Open **Settings → Security → Storage & Backups** (Classic v2: **Settings → Storage and Backups**). Under **Automatic Config Snapshots**, pick the snapshot taken right before the problem started and click **Restore**.
4. **Use the Troubleshooter for a Blocked Device or App** — Open **Devices → Troubleshooter** (or open a device under **Devices** and click **What's Blocked for It**) to see recent blocks and allow a needed site or port in one click.
5. **Check DNS Blocking** — If a website fails to load while the **DNS** module is on, open **DNS → Overview** and click **Pause Blocking** (**15 Min**) to test whether a DNS blocklist caused it. If it loads while paused, check **DNS → Query Log** and click **Allow** on the blocked domain.
6. **Roll Back a Software Update** — If an update misbehaves, open **Settings → System → Setup** (Classic v2: **Settings → Setup**) and click **Roll back**. If you cannot sign in at all within 10 minutes of an update, FoilGateway rolls back automatically.

## If You Cannot Reach the Web Interface

- Make sure your computer's IP is on your **Management safety** list (or plug your computer directly into the **LAN** port).
- Try `https://foilgateway.local:8443`, your gateway's LAN IP (for example `https://192.168.1.1:8443`), or the fallback addresses `https://192.168.30.1:8443` / `https://169.254.42.1:8443` (using your custom port if you changed `8443`).
- Check the physical Ethernet link lights on both **WAN** and **LAN** ports.
- If **Dual-WAN** is enabled and your primary internet is down, open **Router → Dual-WAN** to verify failover status or click **Use Backup WAN**.

## Emergency Bypass (Restore Internet Immediately)

Because FoilGateway sits on an Ethernet cable, unplugging FoilGateway and connecting your router (or modem) cable directly back to your switch restores raw connectivity immediately while you diagnose the issue.
