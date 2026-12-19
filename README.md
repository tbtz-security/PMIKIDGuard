# PMKIDGuard  
A Wireless Intrusion Detection System for EAPOL and PMKID Attacks

## Project Overview
PMKIDGuard is a defensive Wireless Intrusion Detection System (WIDS) designed to detect suspicious EAPOL and PMKID-based activities in WPA2 wireless networks. The system passively monitors wireless traffic and raises alerts when abnormal PMKID behavior is detected.

This project was developed as a final-year undergraduate Computer Science project and focuses on detection rather than exploitation.

---

## Motivation
PMKID-based attacks are stealthy and difficult to detect because they do not require deauthentication or user interaction. Many existing wireless security tools focus on more obvious attacks, leaving a gap in real-time PMKID detection. PMKIDGuard aims to address this gap.

---

## Features
- Passive wireless traffic monitoring
- EAPOL frame detection
- PMKID pattern identification
- Threshold-based anomaly detection
- Real-time alerts and logging
- Ethical and non-intrusive design

---

## System Requirements
- Kali Linux
- Python 3
- Wireless adapter with monitor mode support
- ESP32 Marauder (used only as a test traffic generator)

---