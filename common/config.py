"""
All the tunable values for both tools live here so there's one place to
change if the interfaces or IP range change.
"""

# --- Wireless interfaces (lab rig) ---
# MON_IFACE: Atheros AR9271, monitor mode. Handles scanning, sniffing and
# deauth for both tools. 2.4 GHz only, so everything is limited to ch 1-13.
MON_IFACE = "wlx00127b215589"

# AP_IFACE: MediaTek AX3000, hosts hostapd + dnsmasq + the portal.
AP_IFACE = "wlxe84e06aed7c6"
# Real MAC of the AP card. rogue_ap.py resets the interface to this before
# every start, in case a previous run left it cloned to a target's BSSID.
AP_IFACE_MAC = "e8:4e:06:ae:d7:c6"

# --- Rogue AP network ---
AP_IP = "10.0.0.1"
AP_SUBNET = "10.0.0.0/24"
AP_SUBNET_MASK = "255.255.255.0"
DHCP_RANGE_START = "10.0.0.10"
DHCP_RANGE_END = "10.0.0.100"

# --- Scanning ---
SCAN_CHANNELS = list(range(1, 14))  # 1-13, 2.4 GHz only
SCAN_DURATION_SEC = 60

# --- Files ---
CREDS_FILE = "captured_credentials.txt"
HOSTAPD_CONF = "/tmp/evil_twin_hostapd.conf"
DNSMASQ_CONF = "/tmp/evil_twin_dnsmasq.conf"
DHCP_LEASE_FILE = "/tmp/evil_twin_dnsmasq.leases"

# --- Defense tuning ---
BASELINE_DURATION_SEC = 60
DEAUTH_FLOOD_THRESHOLD = 10    # this many deauth frames...
DEAUTH_FLOOD_WINDOW_SEC = 5    # ...within this many seconds counts as a flood
SIGNAL_ANOMALY_DELTA_DBM = 15  # dBm stronger than baseline before we call it suspicious
