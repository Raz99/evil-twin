#!/usr/bin/env python3
"""
TOOL 2: Evil Twin defense tool, separate from the attack tool. Learn a
baseline of trusted APs, then monitor in the background for a new/duplicate
BSSID, a security downgrade, a signal anomaly, or a deauth flood - alerts
print live and the menu stays usable the whole time.

Run as root: sudo python3 defense_tool.py
"""

from common import config
from common.interfaces import require_root, set_monitor, set_managed
from common.sniff import start_channel_hopper
from defense.detector import learn_baseline, start_monitor, prevent

STATE = {
    "mon_iface": config.MON_IFACE,
    "baseline": {},
    "last_rogue_bssids": {},  # bssid -> channel, updated live by the monitor
    "sniffer": None,
    "hopper_stop": None,
}


def ensure_monitor_mode():
    """Re-check monitor mode every time - the attack tool can be sharing this same card."""
    set_monitor(STATE["mon_iface"])


def choose_adapter():
    """Let the user override the default MON_IFACE at startup."""
    print(f"Default MON_IFACE (defense sniffing): {STATE['mon_iface']}")
    choice = input("Press Enter to accept, or type a different interface name: ").strip()
    if choice:
        STATE["mon_iface"] = choice


def _reprint_prompt():
    """Reprints the menu prompt after a live alert scrolls it off screen."""
    print(PROMPT, end="", flush=True)


def action_learn_baseline():
    """Menu option 1: sniff the air and record trusted APs into STATE['baseline']."""
    if STATE["sniffer"] is not None:
        print("[!] Stop monitoring first (option 5) - it needs the channel to itself.")
        return
    ensure_monitor_mode()
    duration = input(f"Baseline duration in seconds [{config.BASELINE_DURATION_SEC}]: ").strip()
    duration = int(duration) if duration.isdigit() else config.BASELINE_DURATION_SEC
    STATE["baseline"] = learn_baseline(STATE["mon_iface"], duration)


def action_monitor():
    """Menu option 2: start the background monitor against the learned baseline."""
    if not STATE["baseline"]:
        print("[!] Learn a baseline first (option 1).")
        return
    if STATE["sniffer"] is not None:
        print("[!] Already monitoring - option 3 shows live detections, option 5 stops it.")
        return
    ensure_monitor_mode()
    STATE["sniffer"], STATE["hopper_stop"], STATE["last_rogue_bssids"] = start_monitor(
        STATE["mon_iface"], STATE["baseline"], on_alert=_reprint_prompt
    )
    print("[+] Monitoring in the background - alerts print live. "
          "Use option 4 to act on one, option 5 to stop.")


def action_stop_monitor():
    """Menu option 5: stop the sniffer and channel hopper started by action_monitor()."""
    if STATE["sniffer"] is None:
        print("[!] Not currently monitoring.")
        return
    STATE["sniffer"].stop()
    STATE["hopper_stop"].set()
    STATE["sniffer"] = None
    STATE["hopper_stop"] = None
    print("[+] Stopped monitoring.")


def action_show_state():
    """Menu option 3: print the current baseline and any rogue BSSIDs seen so far."""
    print("\n--- Baseline ---")
    if not STATE["baseline"]:
        print("(empty - run option 1)")
    for ssid, bssids in STATE["baseline"].items():
        for bssid, info in bssids.items():
            print(f"{ssid:<25} {bssid} ch={info['channel']} {info['crypto']} {info['signal']} dBm")
    print("\n--- Last detected rogue BSSIDs ---")
    if not STATE["last_rogue_bssids"]:
        print("(none)")
    for bssid, channel in STATE["last_rogue_bssids"].items():
        print(f"{bssid} ch={channel}")


def action_prevent():
    """Menu option 4: let the user pick a detected rogue BSSID and kick its clients off."""
    if not STATE["last_rogue_bssids"]:
        if STATE["sniffer"] is None:
            print("[!] No rogue BSSID detected yet - run option 2 (monitor) first.")
        else:
            print("[!] No rogue BSSID detected yet - still monitoring, wait for an alert.")
        return
    print("Detected rogue BSSID(s):", list(STATE["last_rogue_bssids"]))
    bssid = input("BSSID to act on: ").strip()
    if bssid not in STATE["last_rogue_bssids"]:
        print("[!] That BSSID wasn't in the last detection set.")
        return
    ensure_monitor_mode()
    # pause the monitor's channel hopper while we lock to the rogue's
    # channel, then resume it once prevent() is done
    monitoring = STATE["hopper_stop"] is not None
    if monitoring:
        STATE["hopper_stop"].set()
    prevent(STATE["mon_iface"], bssid, STATE["last_rogue_bssids"][bssid])
    if monitoring:
        STATE["hopper_stop"] = start_channel_hopper(STATE["mon_iface"], config.SCAN_CHANNELS)


def action_exit():
    """Stop monitoring (if running) and restore the interface before quitting."""
    if STATE["sniffer"] is not None:
        action_stop_monitor()
    set_managed(STATE["mon_iface"])


MENU = """
=== Evil Twin Defense Tool ===
1) Learn baseline (trusted APs)
2) Start monitoring (background, live alerts)
3) Show baseline / detections
4) Prevention: kick clients off rogue AP (non-disruptive)
5) Stop monitoring
0) Exit
"""

PROMPT = "Choose an option: "

ACTIONS = {
    "1": action_learn_baseline,
    "2": action_monitor,
    "3": action_show_state,
    "4": action_prevent,
    "5": action_stop_monitor,
}


def main():
    """Entry point: check root, then loop the menu until the user exits."""
    require_root()
    choose_adapter()
    while True:
        print(MENU)
        choice = input(PROMPT).strip()
        if choice == "0":
            print("[*] Exiting. Restoring interface...")
            action_exit()
            break
        action = ACTIONS.get(choice)
        if action is None:
            print("[!] Invalid option.")
            continue
        try:
            action()
        except Exception as e:
            print(f"[!] Error: {e}")


if __name__ == "__main__":
    main()
