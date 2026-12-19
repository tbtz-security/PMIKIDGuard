Threat Model for PMKIDGuard

1. Assets
	•	WPA2 wireless network credentials
	•	Network availability and integrity
	•	User privacy

⸻

2. Attacker Profile

The attacker is assumed to have basic wireless attack capabilities using low-cost hardware such as an ESP32 device. The attacker can scan wireless networks and request PMKIDs but does not require user interaction.

⸻

3. Attack Scenario
	1.	Attacker scans for nearby WPA2 networks
	2.	Attacker sends PMKID-related requests
	3.	Access point responds with PMKID
	4.	Attacker stores PMKID for offline analysis

⸻

4. Defender Capabilities

PMKIDGuard operates passively and does not interfere with wireless communications. It is capable of monitoring traffic, analyzing patterns, and generating alerts.

⸻

5. Assumptions
	•	Testing is conducted in a controlled lab environment
	•	The network owner has authorized monitoring
	•	Only PMKID-related attacks are considered