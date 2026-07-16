"""
Learns a baseline of trusted APs, then watches the air for signs of an evil
twin: a new BSSID for a known SSID (worse if it's a security downgrade), a
deauth flood, or a duplicate SSID with a much stronger signal. Also has a
non-disruptive prevention option: deauth only the rogue's own clients.
"""

import time
from collections import deque

from scapy.layers.dot11 import Dot11, Dot11Deauth, RadioTap
from scapy.sendrecv import sniff, sendp, AsyncSniffer

from common import config
from common.interfaces import set_channel
from common.sniff import parse_beacon, start_channel_hopper, is_multicast

# weakest -> strongest, used to spot a security downgrade
CRYPTO_STRENGTH = {"OPEN": 0, "WEP": 1, "WPA": 2, "WPA2": 3}


def learn_baseline(mon_iface, duration=config.BASELINE_DURATION_SEC):
    """
    Sniff beacons for `duration` sec and build {ssid: {bssid: {crypto,
    channel, signal}}} of what's actually out there right now.
    """
    print(f"[*] Learning baseline for {duration}s across channels "
          f"{config.SCAN_CHANNELS[0]}-{config.SCAN_CHANNELS[-1]}...")
    baseline = {}

    def handle(pkt):
        info = parse_beacon(pkt)
        if info is None or info["bssid"] is None:
            return
        baseline.setdefault(info["ssid"], {})[info["bssid"]] = {
            "crypto": info["crypto"],
            "channel": info["channel"],
            "signal": info["signal"],
        }

    stop_event = start_channel_hopper(mon_iface, config.SCAN_CHANNELS)
    sniff(iface=mon_iface, prn=handle, timeout=duration, store=False)
    stop_event.set()

    print(f"[+] Baseline learned: {len(baseline)} SSID(s).")
    for ssid, bssids in baseline.items():
        for bssid, info in bssids.items():
            print(f"    {ssid:<25} {bssid} ch={info['channel']} {info['crypto']}")
    return baseline


def _check_twin(info, baseline, alerted_bssids):
    """
    Flags a BSSID we haven't seen before for an SSID that's already in the
    baseline - the core evil-twin signature. Skips "<hidden>": a real twin
    has to broadcast the real SSID to fool anyone, so it would never hide
    it, and two unrelated hidden networks would otherwise get bucketed
    together and falsely flag each other.
    """
    if info["ssid"] == "<hidden>":
        return None
    known = baseline.get(info["ssid"])
    if known is None or info["bssid"] in known:
        return None
    if info["bssid"] in alerted_bssids:
        return None

    best_known = max(known.values(), key=lambda v: CRYPTO_STRENGTH.get(v["crypto"], 0))
    downgrade = CRYPTO_STRENGTH.get(info["crypto"], 0) < CRYPTO_STRENGTH.get(best_known["crypto"], 0)

    reason = f"new BSSID {info['bssid']} for known SSID '{info['ssid']}'"
    if downgrade:
        reason += f" - SECURITY DOWNGRADE ({best_known['crypto']} -> {info['crypto']})"
    return reason


def _check_signal_anomaly(info, baseline, alerted_bssids):
    """
    A duplicate SSID broadcasting much stronger than any trusted BSSID we
    know for that name - usually means someone's AP is physically closer
    to us than the real one, i.e. sitting right next to the victim. Only
    checked for BSSIDs not already in the baseline, since a trusted AP's
    own signal naturally drifts and shouldn't be flagged against itself.
    """
    if info["ssid"] == "<hidden>" or info["bssid"] in alerted_bssids:
        return None
    known = baseline.get(info["ssid"])
    if known is None or info["signal"] is None or info["bssid"] in known:
        return None
    best_known_signal = max((v["signal"] for v in known.values() if v["signal"] is not None), default=None)
    if best_known_signal is None:
        return None
    if info["signal"] - best_known_signal >= config.SIGNAL_ANOMALY_DELTA_DBM:
        return (f"signal anomaly: {info['bssid']} for '{info['ssid']}' is "
                f"{info['signal']} dBm vs trusted {best_known_signal} dBm")
    return None


def start_monitor(mon_iface, baseline, on_alert=None):
    """
    Starts the channel hopper + an AsyncSniffer and returns right away, so
    the menu loop can keep taking input() while alerts print in the
    background instead of blocking inside sniff(). Returns (sniffer,
    hopper_stop_event, alerted_bssids) - alerted_bssids is a live {bssid:
    channel} dict that prevent() reads later to know which channel to lock
    onto for a given rogue BSSID.

    on_alert is called after each alert print, just to reprint the menu
    prompt since the alert text can otherwise scroll over it.
    """
    print("[*] Monitoring for Evil Twin activity in the background...")
    alerted_bssids = {}
    deauth_times = deque()

    def handle(pkt):
        info = parse_beacon(pkt)
        if info is not None and info["bssid"] is not None:
            reason = _check_twin(info, baseline, alerted_bssids)
            if reason:
                print(f"\n[ALERT] {reason}")
                alerted_bssids[info["bssid"]] = info["channel"]
                if on_alert:
                    on_alert()

            sig_reason = _check_signal_anomaly(info, baseline, alerted_bssids)
            if sig_reason:
                print(f"\n[ALERT] {sig_reason}")
                alerted_bssids[info["bssid"]] = info["channel"]
                if on_alert:
                    on_alert()

        if pkt.haslayer(Dot11Deauth):
            now = time.time()
            deauth_times.append(now)
            while deauth_times and now - deauth_times[0] > config.DEAUTH_FLOOD_WINDOW_SEC:
                deauth_times.popleft()
            if len(deauth_times) >= config.DEAUTH_FLOOD_THRESHOLD:
                print(f"\n[ALERT] deauth flood: {len(deauth_times)} deauth frames in "
                      f"{config.DEAUTH_FLOOD_WINDOW_SEC}s")
                deauth_times.clear()
                if on_alert:
                    on_alert()

    hopper_stop = start_channel_hopper(mon_iface, config.SCAN_CHANNELS)
    sniffer = AsyncSniffer(iface=mon_iface, prn=handle, store=False)
    sniffer.start()
    return sniffer, hopper_stop, alerted_bssids


def prevent(mon_iface, rogue_bssid, channel, duration=15, rounds=5):
    """
    Deauth only the clients talking to the rogue BSSID, leaving the real
    network's clients alone. Locks to the rogue's channel first since the
    monitor's channel hopper could have left the radio parked anywhere.
    """
    set_channel(mon_iface, channel)
    print(f"[*] Finding clients of rogue BSSID {rogue_bssid} on channel {channel} for {duration}s...")
    clients = set()

    def handle(pkt):
        if not pkt.haslayer(Dot11):
            return
        dot11 = pkt[Dot11]
        if dot11.type != 2:  # data frames = actual associated traffic
            return
        addrs = {dot11.addr1, dot11.addr2, dot11.addr3}
        if rogue_bssid not in addrs:
            return
        for addr in (dot11.addr1, dot11.addr2):
            if addr and addr != rogue_bssid and not is_multicast(addr):
                clients.add(addr)

    sniff(iface=mon_iface, prn=handle, timeout=duration, store=False)

    if not clients:
        print("[!] No clients found on the rogue AP yet.")
        return

    print(f"[*] Kicking {len(clients)} client(s) off the rogue AP {rogue_bssid}...")
    for victim in clients:
        pkt = (
            RadioTap()
            / Dot11(addr1=victim, addr2=rogue_bssid, addr3=rogue_bssid)
            / Dot11Deauth(reason=7)
        )
        sendp(pkt, iface=mon_iface, count=rounds, inter=0.1, verbose=False)
        print(f"    deauthed {victim}")
    print("[+] Prevention complete. The legitimate network was not touched.")
