# Test Results

## Test Environment

Software/hardware setup as described in `README.md` (Hardware, Setup):  
DragonOS Noble 24.04  
kernel `6.17.0-19-generic`  
Python 3.12.3  
Scapy 2.5.0  
Flask 3.0.2  
These running in a VirtualBox VM with the MON (`ath9k_htc`) and AP (`mt7921u`) adapters passed through.

This test run specifically used:

- **Target AP**: Phone Hotspot, SSID `Raz's Hotspot`, WPA2-Personal
- **Victim client**: Xiaomi Pad 6, MIUI 2.0.16.0.UMZMIXM, Android 14 (UKQ1.240624.001)

## Screenshots

### Setup / baseline

**01. Real access point configuration**

<img src="screenshots/01_phone_hotspot.jpg" width="300" alt="Phone hotspot config">

The legitimate target AP: a phone hotspot named `Raz's Hotspot`, secured with WPA2-Personal.

**02. Victim connected to the real network**

<img src="screenshots/02_client_logged_to_hotspot.jpg" width="450" alt="Victim connected to real hotspot">

The victim tablet (Xiaomi Pad 6) associated with the real `Raz's Hotspot` before any attack activity - the baseline state.

**03. Defense tool menu**

![Defense tool menu](screenshots/03_defense_menu.png)

`defense_tool.py`'s standalone menu: learn baseline, start/stop monitoring, show baseline/detections, and the prevention action.

**04. Defense tool learns its baseline**

<img src="screenshots/04_defense_learn_baseline.png" width="650" alt="Defense tool learns baseline">

Option 1 puts the MON card in monitor mode and learns the trusted-AP baseline (5 SSIDs, including the real `Raz's Hotspot` as WPA2) before the rogue AP exists - then option 2 starts background monitoring.

### Attack chain

**05. Attack tool menu**

![Attack tool menu](screenshots/05_attack_menu.png)

`attack_tool.py`'s unified menu covering the full Evil Twin chain.

**06. Network scan**

<img src="screenshots/06_attack_scan.png" width="650" alt="Network scan">

Option 1: a 60-second scan across channels 1-13 finds 6 networks, including the real
`Raz's Hotspot` (channel 1, WPA2, -37 dBm).

**07. Target selected**

<img src="screenshots/07_attack_target.png" width="650" alt="Target selected">

Option 2: `Raz's Hotspot` is chosen as the attack target.

**08. Victim identified**

<img src="screenshots/08_attack_victim.png" width="650" alt="Victim identified">

Option 3: a 30-second listen on the target's channel finds one client MAC (`7a:e8:ec:59:58:9f`), which is selected as the victim.

**09. Rogue AP + captive portal started**

<img src="screenshots/09_attack_twin_up.png" width="650" alt="Rogue AP started">

Option 4: `hostapd` and `dnsmasq` bring up the open twin (same SSID/channel as the real AP, different BSSID) and the Flask captive portal starts on port 80.

**10. Victim sees the duplicate SSID**

<img src="screenshots/10_client_duplicated_ssids.jpg" width="320" alt="Duplicate SSID on victim">

From the victim's side: `Raz's Hotspot` now appears twice in the Wi-Fi list (the real WPA2 network and the new open twin) - visible, victim-side evidence the Evil Twin is on the air.

**11. Targeted deauth**

<img src="screenshots/11_attack_deauth.png" width="650" alt="Deauth sent">

Option 5: a unicast deauth burst is sent, spoofed in both directions between the victim and the real AP's BSSID, forcing only the selected victim off the real network.

**12. Defense tool starts monitoring**

<img src="screenshots/12_defense_start_monitoring.png" width="650" alt="Defense tool monitoring">

Option 2 (reminder to 04.): background monitoring is active - alerts will print live without blocking the menu.

**13. Defense tool detects the twin**

<img src="screenshots/13_defense_alert.png" width="650" alt="Defense tool alert">

The detector flags a new BSSID for the known SSID `Raz's Hotspot` with a security downgrade (WPA2 -> OPEN) - the strongest single indicator - plus a deauth flood in progress.

**14. Victim disconnected**

![Victim Wi-Fi disconnected](screenshots/14_client_deauth.jpg)

Cropped status bar right after the deauth burst: no Wi-Fi icon is present at all, confirming the victim was knocked off the network.

**15. Captive portal login**

<img src="screenshots/15_client_portal_login.jpg" width="260" alt="Captive portal login">

The victim manually reconnects to the now-visible open twin; the fake router login page prompts for the `Raz's Hotspot` password.

**16. Portal shows connected**

<img src="screenshots/16_client_portal_connected.jpg" width="260" alt="Portal connected">

After submitting the password, the portal reports success back to the victim.

**17. Live alert: device connected**

![Device connected alert](screenshots/17_attack_device_connected_msg.png)

The attack tool's background watcher announces the victim's device (`Xiaomi-Pad-6`) getting a DHCP lease from the rogue AP, in real time.

**18. Live alert: credentials captured**

![Credentials captured alert](screenshots/18_attack_credentials_captured_msg.png)

The moment the victim submits the portal form, the attack tool announces the captured password live.

**19. Captured credentials on disk**

![Credentials file](screenshots/19_attack_credentials_file.png)

`captured_credentials.txt` holds the harvested password, timestamped.

**20. On-demand credentials view**

![Show credentials](screenshots/20_attack_show_credentials.png)

Option 6 dumps everything captured so far from the attack tool's menu.

### Defense response

**21. Prevention: kicking the rogue AP's clients**

<img src="screenshots/21_defense_prevention.png" width="650" alt="Prevention action">

Option 4: the defense tool finds clients associated with the detected rogue BSSID and deauths only them - the legitimate network is left untouched.

**22. Victim loses connectivity to the twin**

<img src="screenshots/22_client_prevention.jpg" width="260" alt="Victim connection refused">

Right after prevention runs, the victim's browser fails to load a page (`ERR_CONNECTION_REFUSED`) - it has been kicked off the rogue AP.

**23. Victim's Wi-Fi list after prevention**

<img src="screenshots/23_client_disconnected_due_prevention.jpg" width="260" alt="Victim Wi-Fi list after prevention">

The victim's Wi-Fi list following the prevention action, confirming it is no longer associated with the rogue AP.

### Cleanup

**24. Attack tool cleanup**

![Attack tool cleanup](screenshots/24_attack_cleanup.png)

Option 7 stops `hostapd`/`dnsmasq` and restores both adapters to managed mode.

**25. Attack tool exit**

![Attack tool exit](screenshots/25_attack_exit.png)

Exiting (option 0) runs the same cleanup automatically.

**26. Defense tool stops monitoring**

![Defense tool stop monitoring](screenshots/26_defense_stop_monitoring.png)

Option 5 stops the background monitoring thread.

**27. Defense tool exit**

![Defense tool exit](screenshots/27_defense_exit.png)

Exiting (option 0) restores the MON interface to managed mode.
