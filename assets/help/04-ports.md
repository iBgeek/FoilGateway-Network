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
