"""
Network discovery (scan) and victim identification (find clients on a
target BSSID) - stages 1 and 3 of the attack chain.
"""

import time

from scapy.layers.dot11 import Dot11
from scapy.sendrecv import sniff

from common.sniff import parse_beacon, start_channel_hopper, is_multicast
from common import config


def scan_networks(mon_iface, duration=config.SCAN_DURATION_SEC):
    """
    Channel-hop 1-13 while sniffing beacons for `duration` seconds, dedup by
    BSSID keeping the strongest signal seen. Returns a list of dicts.
    """
    print(f"[*] Scanning for {duration}s across channels {config.SCAN_CHANNELS[0]}-{config.SCAN_CHANNELS[-1]}...")
    networks = {}

    def handle(pkt):
        info = parse_beacon(pkt)
        if info is None or info["bssid"] is None:
            return
        prev = networks.get(info["bssid"])
        if prev is None or (info["signal"] or -100) > (prev["signal"] or -100):
            networks[info["bssid"]] = info

    stop_event = start_channel_hopper(mon_iface, config.SCAN_CHANNELS)
    sniff(iface=mon_iface, prn=handle, timeout=duration, store=False)
    stop_event.set()

    result = list(networks.values())
    print(f"[+] Scan complete: {len(result)} network(s) found.")
    return result


def print_networks(networks):
    """Print a numbered table of scanned networks for the user to pick from."""
    print(f"{'#':<3} {'SSID':<25} {'BSSID':<18} {'CH':<4} {'SIGNAL':<8} {'CRYPTO'}")
    for i, n in enumerate(networks, start=1):
        print(f"{i:<3} {n['ssid']:<25} {n['bssid']:<18} {n['channel'] or '?':<4} "
              f"{str(n['signal']) + ' dBm' if n['signal'] is not None else '?':<8} {n['crypto']}")


def find_clients(mon_iface, bssid, channel, duration=30):
    """
    Lock onto `channel` and watch data frames to/from `bssid`, collecting
    the other address on each as a candidate client MAC. Returns a list of
    dicts sorted by packet count, most active first.
    """
    from common.interfaces import set_channel
    set_channel(mon_iface, channel)
    print(f"[*] Listening for clients of {bssid} on channel {channel} for {duration}s...")

    clients = {}

    def handle(pkt):
        if not pkt.haslayer(Dot11):
            return
        dot11 = pkt[Dot11]
        addrs = {dot11.addr1, dot11.addr2, dot11.addr3}
        if bssid not in addrs:
            return
        if dot11.type != 2:  # data frame -> an actually associated client
            return
        for addr in (dot11.addr1, dot11.addr2):
            if addr and addr != bssid and not is_multicast(addr):
                entry = clients.setdefault(addr, {"packets": 0, "signal": None})
                entry["packets"] += 1
                if pkt.haslayer("RadioTap"):
                    entry["signal"] = getattr(pkt["RadioTap"], "dBm_AntSignal", entry["signal"])

    sniff(iface=mon_iface, prn=handle, timeout=duration, store=False)

    result = [{"mac": mac, **info} for mac, info in clients.items()]
    result.sort(key=lambda c: c["packets"], reverse=True)
    print(f"[+] Found {len(result)} candidate client(s).")
    return result


def print_clients(clients):
    """Print a numbered table of candidate victim clients."""
    print(f"{'#':<3} {'MAC':<18} {'PACKETS':<8} {'SIGNAL'}")
    for i, c in enumerate(clients, start=1):
        sig = f"{c['signal']} dBm" if c["signal"] is not None else "?"
        print(f"{i:<3} {c['mac']:<18} {c['packets']:<8} {sig}")
