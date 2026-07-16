# Evil Twin Attack + Defense Tool

> **Wireless and Mobile Network Security** - Assignment 1 (Ariel University)  
> **Author:** Raz Cohen &nbsp;|&nbsp; **Group:** 9

---

## Introduction

Two separate tools, each its own self-contained menu:

- `attack_tool.py` - runs the full Evil Twin chain: scan for networks, pick
  a target, find a victim client, stand up a rogue AP that clones the
  target (hostapd + dnsmasq), deauth the victim off the real AP, and
  harvest the Wi-Fi password through a fake captive portal (Flask).
- `defense_tool.py` - learns a baseline of trusted APs on its own, then
  watches for the signs of an Evil Twin (new BSSID for a known SSID, a
  security downgrade, an unusually strong duplicate signal, a deauth
  flood), and can kick clients off a detected rogue AP without touching
  the real network.

All the 802.11 sniffing/injection is original Scapy code, no aircrack-ng
suite, no wifite/fluxion. Monitor mode is switched with plain `iw`/`ip`.

## Hardware requirements & configuration

Needs two wireless adapters:

- One that supports **monitor mode + packet injection** - used for
  scanning, finding victims, deauth, and all defense-tool sniffing. Check
  with `iw list`, look for `monitor` under "Supported interface modes".
- One that supports **AP/master mode** - hosts the rogue AP (hostapd +
  dnsmasq + the Flask portal). Same check, look for `AP` instead.

**This rig:**

- MON card - Atheros AR9271, `wlx00127b215589`. 2.4 GHz only, so scanning
  and deauth are limited to channels 1-13.
- AP card - MediaTek AX3000 (EDUP AX3000), `wlxe84e06aed7c6`.

Both interface names are hardcoded as defaults in `common/config.py`, but
each tool's menu lets you override them at startup for different hardware.

**Network/config defaults** - all in `common/config.py`, edit there to change:

| Setting            | Value                     |
|--------------------|---------------------------|
| Rogue AP IP        | `10.0.0.1`                |
| Rogue AP subnet    | `10.0.0.0/24`             |
| DHCP range         | `10.0.0.10` - `10.0.0.100`|
| Scan channels      | 1-13                      |
| Scan duration      | 60s (default)             |
| Captured creds file| `captured_credentials.txt`|

## Setup

Built and tested on DragonOS Noble (Ubuntu 24.04-based) with Python 3.12,
Scapy 2.5.0 and Flask 3.0.2, all of which were already on that image except
`hostapd`. Should be fine on any recent Debian/Ubuntu box with wireless
adapters that support monitor mode and packet injection.

Run these once, as root, before using either tool.

**1. Install hostapd** and make sure the system service isn't running -
both tools start/stop their own hostapd subprocess, so a background
service would fight them for the AP interface:
```
sudo apt-get update
sudo apt-get install -y hostapd
sudo systemctl stop hostapd
sudo systemctl disable hostapd
```

**2. Tell NetworkManager to leave the adapters alone**, otherwise it tries
to manage them at the same time as the tools (e.g. reconnecting the AP
card to a saved network while hostapd is using it):
```
iw dev
sudo nmcli device set <your-mon-iface> managed no
sudo nmcli device set <your-ap-iface> managed no
```

That's it for a normal run. `dnsmasq.conf` (written by `attack/rogue_ap.py`)
already sets `bind-interfaces` and scopes DNS to the AP interface's own IP
(`10.0.0.1:53`), which is a different address from `systemd-resolved`'s
stub listener (`127.0.0.53:53`), so the two shouldn't fight over port 53.

**If dnsmasq still refuses to start** with `Address already in use`, just
stop systemd-resolved for the duration of the run (it's holding port 53):
```
sudo systemctl stop systemd-resolved
```
Host DNS resolution won't work until it's back - restart it once you're
done testing:
```
sudo systemctl start systemd-resolved
```

## Running

```
sudo python3 attack_tool.py
sudo python3 defense_tool.py
```

Both need root (raw sockets, iw/ip, binding port 80/53). Don't run them at
the same time on the same MON card - either run them at different times, or
put the defense tool on a second machine/adapter.

### Attack tool menu

```
1) Scan networks (60s)
2) Select target
3) Identify victim (clients)
4) Start Evil Twin (AP + DNS + portal)
5) Deauth victim
6) Show captured credentials
7) Cleanup & restore
0) Exit
```

Normal flow is 1 -> 2 -> 3 -> 4 -> 5, then reconnect the victim device to
the now-visible open twin SSID. The captive portal pops up and a submitted
password lands in `captured_credentials.txt`.

- Options 2/3 print the chosen target's SSID and BSSID so you can double check.
- Starting the twin (option 4) kicks off two background threads that print
  live under the menu without blocking it: one prints
  `>>> DEVICE CONNECTED TO EVIL TWIN <<<` the moment a device gets a DHCP
  lease (tagged if it's your selected victim), the other prints
  `>>> CREDENTIALS CAPTURED <<<` the moment someone submits the portal
  form. Option 6 also lets you dump everything captured so far on demand.
- Option 7 (or exiting) restores both adapters to managed mode and kills
  hostapd/dnsmasq.

### Defense tool menu

```
1) Learn baseline (trusted APs)
2) Start monitoring (background, live alerts)
3) Show baseline / detections
4) Prevention: kick clients off rogue AP (non-disruptive)
5) Stop monitoring
0) Exit
```

Normal flow is 1 (near the real AP only) -> 2 (once the attack tool's twin
is on air too) -> alerts print live -> 4 to kick the rogue AP's clients off
without touching the real network.

Option 2 starts monitoring in the background and hands control straight
back to the menu - you can check option 3 or trigger option 4 at any time
without stopping detection first, and option 5 stops it. Prevention briefly
pauses the channel hopper to lock onto the rogue's channel and resumes it
afterward, so monitoring keeps going.

## Test results

Full walkthrough with screenshots of both tools running end-to-end against a
real phone hotspot (scan, twin, deauth, credential capture, and the defense
tool detecting + kicking the rogue AP): see [`TEST_RESULTS.md`](TEST_RESULTS.md).
Screenshots themselves are in [`screenshots/`](screenshots/).

## Known limitations

- 2.4 GHz only - that's a MON card hardware limit, channels 1-13.
- The baseline only lives in memory for the current run, nothing's saved to disk.
- The portal just stores whatever password gets submitted - it doesn't try
  to check it against the real AP.
- Built and tested for a two-adapter lab VM; the IP scheme, ports and file
  paths are hardcoded for that setup.
- Victim identification (option 3) only has a MAC to go on at that point -
  you can't see a device's name while it's still on the real WPA2 network.
  It shows up once the device joins the rogue AP instead, in option 4's
  connection banner, since dnsmasq's lease has the hostname.

## Ethics

Only for use against your own access points and devices, in an authorized
lab environment, as coursework for this assignment.
