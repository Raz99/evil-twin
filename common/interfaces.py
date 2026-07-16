"""
Root-only helpers for flipping a wifi interface between monitor and managed
mode and setting its channel. Only iw/ip - no aircrack-ng tools.
"""

import os
import re
import subprocess


def require_root():
    """Exit early if we're not root - raw sockets and iw/ip both need it."""
    if os.geteuid() != 0:
        print("[!] This must be run as root (sudo). Exiting.")
        raise SystemExit(1)


def _run(cmd):
    """Run a shell command, raise immediately if it fails."""
    subprocess.run(cmd, check=True)


def get_iface_type(iface):
    """
    Ask the kernel what mode iface is actually in right now (iw dev <iface>
    info) instead of trusting whatever we last set it to - the other tool
    might be running against the same card and changed it since.
    """
    try:
        out = subprocess.run(
            ["iw", "dev", iface, "info"], capture_output=True, text=True, check=True
        ).stdout
    except subprocess.CalledProcessError:
        return None
    match = re.search(r"^\s*type\s+(\S+)", out, re.MULTILINE)
    return match.group(1) if match else None


def set_monitor(iface):
    """
    down -> set type monitor -> up. Skips the cycle if we're already in
    monitor mode.

    Found this out while testing both tools at once on the same card: doing
    the down/up cycle when it isn't needed kills any capture socket someone
    else already has open on the interface (it killed the defense tool's
    live sniffer mid-run with "Network is down"). Checking the real kernel
    state each time instead of a cached flag also means this still fixes
    things if the other process flipped the card to managed mode on us.
    """
    if get_iface_type(iface) == "monitor":
        return
    print(f"[*] Setting {iface} to monitor mode...")
    _run(["ip", "link", "set", iface, "down"])
    _run(["iw", "dev", iface, "set", "type", "monitor"])
    _run(["ip", "link", "set", iface, "up"])
    print(f"[+] {iface} is now in monitor mode.")


def set_managed(iface):
    """Return iface to normal managed mode: down -> set type managed -> up."""
    print(f"[*] Setting {iface} back to managed mode...")
    _run(["ip", "link", "set", iface, "down"])
    _run(["iw", "dev", iface, "set", "type", "managed"])
    _run(["ip", "link", "set", iface, "up"])
    print(f"[+] {iface} is back in managed mode.")


def set_channel(iface, channel):
    """iface should already be in monitor mode."""
    _run(["iw", "dev", iface, "set", "channel", str(channel)])
