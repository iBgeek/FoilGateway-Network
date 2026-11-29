# FoilGateway Network

Firewall gateway for home and office networks.

![Dashboard with live connection map](docs/images/00-dashboard-map.gif)

FoilGateway connects between your router and your network. Your router, DHCP and DNS* keep working as they do now, with no changes to their settings. FoilGateway watches, logs and blocks the traffic that passes through it.

Everything downstream of the LAN port is protected. Anything upstream of the WAN port is not.

[If FoilGateway is useful to you, consider starring the repository on GitHub.](https://github.com/iBgeek/FoilGateway-Network)

## Features

- **Protection Mode** - Normal, Audit, Local Network Only, Block Everything
- **Protection Level** - Normal, FortNox, Custom (Hardening settings under each)
- **Hardening** - Threat Lists, Block All Telemetry, Block Encrypted DNS (port 853), Strict Outbound, Block VPN Ports, Block IPv6, Whitelist Expiry, Stronger Device Identity, Deeper Detection, Remote Desktop controls
- **Geo-Blocking**, **Whitelist**, and **Blacklist**
- **Devices** - per-device policy, Troubleshooter, Connections Now
- **Capture Log** - searchable history of blocks, alerts, audit rows, and settings changes
- **Safety** - always-allowed hosts for settings pages and SSH; both require sign-in
- **Updates** - Settings → Updates checks GitHub Releases and installs only when you ask

## Requirements

- A Linux box with two network ports (WAN and LAN)
- Architecture: x86_64 or riscv64
- systemd

## Install

```sh
curl -fsSL https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/install.sh | sudo sh
```

The installer:

- Detects the architecture and downloads the matching binary, web package, checksums and their signature
- Checks the publisher's signature on `SHA256SUMS` (Ed25519, `SHA256SUMS.sig`), then checks every file against it, and installs nothing if either check fails. Needs OpenSSL 3 (standard on current Debian, Ubuntu and Armbian) or an already-installed FoilGateway to check the signature.
- Installs the service (or upgrades in place if FoilGateway is already there)
- Leaves existing settings untouched on a re-run

Then open `https://<box>:8443` and finish setup in the browser.

Release assets (also attached to each [GitHub Release](https://github.com/iBgeek/FoilGateway-Network/releases)): `foilgw-riscv64`, `foilgw-x86_64`, `foilgw-web.tar.gz`, `install.sh`, `SHA256SUMS`, `SHA256SUMS.sig`, `FoilGateway-Manual.html`.

To check a download by hand: `openssl pkeyutl -verify -pubin -inkey release-signing.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig`, then `sha256sum -c SHA256SUMS --ignore-missing`. The public key is [`keys/release-signing.pub`](keys/release-signing.pub) in this repository.

## Update

**Settings → Updates**

- **Check Now** - asks GitHub for the latest release. FoilGateway also checks by itself shortly after it starts and every hour after that.
- **Install Update** - downloads the matching binary and web package, checks the publisher's signature and `SHA256SUMS`, installs, and restarts. A release without a valid signature is refused. Shown only when a newer release is available. Updates never install by themselves.
- **Roll Back To Previous Version** - restores the version kept from the last update.

After Install Update, sign in again within 10 minutes. If nobody signs in by then (for example because the new version can't start), FoilGateway puts the previous version back by itself.

**If the built in update does not complete, running the install command again also upgrades in place and keeps your settings.**



## Manual

[FoilGateway-Manual.html](https://github.com/iBgeek/FoilGateway-Network/releases/latest/download/FoilGateway-Manual.html) (also on each release)

Help inside the product matches the manual. Use Download Manual on Help or About for a local copy.

## Build From Source

Needs Rust (stable) and a C compiler. From a fresh clone:

```sh
cargo build --release
```

The binary is `target/release/foilgw`. No other step is needed: the service file is taken from `scripts/install.sh` at build time, and the release signing public key from `keys/release-signing.pub` when it is present. `cargo test` runs the unit tests.

## Screenshots

Dummy data for illustration.

| Page | |
| --- | --- |
| Firewall → Status | ![Firewall Status](docs/images/02-firewall-status.png) |
| Protection Mode | ![Protection Mode](docs/images/03-protection-mode.png) |
| Devices | ![Devices](docs/images/04-devices.png) |
| Capture Log | ![Capture Log](docs/images/05-capture-log.png) |
| Settings → Updates | ![Updates](docs/images/06-settings-updates.png) |
| Settings → About | ![About](docs/images/07-settings-about.png) |
| Protection change preview | ![Protection preview](docs/images/08-protection-preview.png) |

## Support

[Contact Support](https://github.com/iBgeek/FoilGateway-Network/discussions/1)

* Block Encrypted DNS stops DNS over TLS on port 853. It is Off by default and in the Normal protection level, and On in FortNox. While it is On, devices set to require DNS over TLS cannot look up names. Change it under Firewall → Hardening.

## Software License

Copyright (C) 2026 iBGeek

Permission is granted to anyone to use, copy, modify, and share this software and its source, free of charge, for personal, educational, or other non-commercial purposes, subject to the conditions in [LICENSE](LICENSE).

You may not sell this software, offer it as a paid product or paid hosted service, or use it as part of a commercial product or service, without a separate commercial license from iBGeek.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND. See [LICENSE](LICENSE) for the full text.
