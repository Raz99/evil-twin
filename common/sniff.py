"""
Beacon parsing and channel hopping, shared by scanner.py and detector.py so
"what does a network look like" is written once.
"""

import threading
import time

from scapy.layers.dot11 import Dot11Beacon, Dot11Elt, Dot11ProbeResp
from scapy.layers.dot11 import RadioTap

from common.interfaces import set_channel


def is_multicast(mac):
    """Multicast bit is the LSB of the first octet - broadcast/multicast, never a real client."""
    if not mac:
        return True
    first_octet = int(mac.split(":")[0], 16)
    return bool(first_octet & 0x01)


def parse_beacon(pkt):
    """
    Pull bssid/ssid/channel/signal/crypto out of a Beacon or ProbeResp.
    Returns None if the packet isn't one of those.
    """
    if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
        return None

    bssid = pkt.addr3
    ssid = None
    channel = None
    crypto = "OPEN"

    cap = pkt.getlayer(Dot11Beacon) or pkt.getlayer(Dot11ProbeResp)
    has_privacy_bit = "privacy" in cap.cap if cap is not None else False

    # walk the tagged-parameter chain once
    elt = pkt.getlayer(Dot11Elt)
    while isinstance(elt, Dot11Elt):
        if elt.ID == 0:  # SSID
            try:
                ssid = elt.info.decode(errors="replace")
            except Exception:
                ssid = ""
        elif elt.ID == 3 and len(elt.info) >= 1:  # DS Parameter Set -> channel
            channel = elt.info[0]
        elif elt.ID == 48:  # RSN -> WPA2
            crypto = "WPA2"
        elif elt.ID == 221 and elt.info[:3] == b"\x00\x50\xf2" and elt.info[3:4] == b"\x01":
            if crypto == "OPEN":  # MS vendor tag, subtype 1 = WPA
                crypto = "WPA"
        elt = elt.payload.getlayer(Dot11Elt)

    if crypto == "OPEN" and has_privacy_bit:
        crypto = "WEP"  # no RSN/vendor tag but privacy bit is set

    signal = None
    if pkt.haslayer(RadioTap):
        signal = getattr(pkt[RadioTap], "dBm_AntSignal", None)

    if not ssid:
        ssid = "<hidden>"

    return {"bssid": bssid, "ssid": ssid, "channel": channel, "signal": signal, "crypto": crypto}


def channel_hop(iface, channels, interval=0.5, stop_event=None):
    """Cycle iface through channels every interval sec until stop_event fires."""
    i = 0
    while stop_event is None or not stop_event.is_set():
        ch = channels[i % len(channels)]
        try:
            set_channel(iface, ch)
        except Exception:
            pass  # one bad channel switch shouldn't kill the whole scan
        i += 1
        time.sleep(interval)


def start_channel_hopper(iface, channels):
    """Kick off channel_hop() in a daemon thread, return its stop_event."""
    stop_event = threading.Event()
    t = threading.Thread(
        target=channel_hop, args=(iface, channels), kwargs={"stop_event": stop_event}, daemon=True
    )
    t.start()
    return stop_event
