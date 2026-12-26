# Ports

Copyright (C) 2026 iBGeek

## What Ports Control

**Ports** controls whether connections on a specific TCP or UDP port are allowed into or out of your devices across the gateway.

- **Incoming** - A connection started from the internet / WAN side toward a device behind FoilGateway.
- **Outgoing** - A connection started by a device behind FoilGateway toward the internet / WAN side.
- Unset ports default to **Block Incoming**.
- A device's own port setting overrides the **Global** setting.
- In **Local Network Only** or **Block Everything** mode, all traffic is blocked regardless of port settings.

## Global and Per Device

- **Ports → Global** - Sets one rule for all devices on each port. Shows if any individual devices override that port.
- **Ports → Per Device** - Sets rules for one device at a time. Filter by **All**, **With Own**, or **Same as Global**. Choose **Same as Global** to clear a device override.

## Choices

- **Allow** - Open both ways (incoming and outgoing).
- **Block Incoming** - Blocks connections started from outside; your devices can still connect out.
- **Block Outgoing** - Blocks your devices from starting connections out; incoming stays open.
- **Block Both** - Closed in both directions.

To add a port not shown in the list, click **Add a Port by Hand**, enter the protocol (`TCP` or `UDP`), port number, and choice, then save. Custom ports can be removed at any time.

## Remote Desktop (TCP 3389)

- **Normal** blocks Remote Desktop from outside and allows it behind the LAN port.
- **FortNox** (the strictest protection level) also blocks Remote Desktop from your devices toward the WAN side and between devices on different gateway ports.
- To allow Remote Desktop for one device, open **Ports → Per Device**, select the device, and set **TCP 3389**.

## Risky Ports and Alerts

Known risky ports display a warning note. When a new port appears in traffic, the Dashboard can raise an alert with a direct link to **Ports** or **Troubleshooter**.
