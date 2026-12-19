System Architecture of PMKIDGuard

1. Introduction

PMKIDGuard is a Wireless Intrusion Detection System (WIDS) designed to detect suspicious EAPOL and PMKID-based activities in WPA2 wireless networks. The system operates passively by monitoring wireless traffic in the air without injecting packets or disrupting normal network operations. Its primary goal is to identify potential PMKID harvesting attempts, which are commonly used in Wi-Fi reconnaissance and offline password attacks.

⸻

2. System Components

2.1 Attacker Node (ESP32 Marauder)
The ESP32 Marauder device is used in this project only as a test traffic generator within a controlled laboratory environment. It simulates PMKID-related probe behavior in order to evaluate the effectiveness of the detection system. The ESP32 does not interact directly with the PMKIDGuard codebase.

⸻

2.2 Monitoring Node (Kali Linux Laptop)
The monitoring node is a laptop running Kali Linux with a wireless network interface card capable of monitor mode. This node captures raw IEEE 802.11 wireless frames from the air and forwards them to the detection engine for analysis.

⸻

2.3 Detection Engine (PMKIDGuard)
The detection engine is implemented in Python and consists of multiple modules:
	•	Packet capture module
	•	EAPOL and PMKID parsing module
	•	Detection and analysis module
	•	Alerting and logging module

The engine tracks the frequency and pattern of PMKID-related EAPOL frames and applies threshold-based rules to determine suspicious behavior.

⸻

2.4 Alert and Logging System
When abnormal behavior is detected, PMKIDGuard generates alerts in real time. Alerts are displayed on the terminal and logged to a file for later analysis and reporting.

⸻

3. Architectural Workflow
	1.	ESP32 generates PMKID-related traffic
	2.	Wireless traffic is transmitted through the air
	3.	Kali Linux captures packets in monitor mode
	4.	PMKIDGuard analyzes EAPOL frames
	5.	Alerts are generated when thresholds are exceeded

⸻

4. Conclusion

The architecture of PMKIDGuard enables effective detection of PMKID-based wireless attacks using a passive and ethical approach, making it suitable for academic and defensive cybersecurity applications.