1. Overview of WPA2 Security

WPA2 (Wi-Fi Protected Access 2) is a widely used wireless security protocol designed to protect Wi-Fi networks from unauthorized access. It relies on cryptographic mechanisms and a four-way handshake process to establish secure communication between a client and an access point.

⸻

2. Extensible Authentication Protocol over LAN (EAPOL)

EAPOL is a network authentication protocol used in WPA and WPA2 networks. It facilitates the exchange of authentication and key management messages between a wireless client and an access point. EAPOL frames are critical during the four-way handshake, where encryption keys are negotiated.

⸻

3. Pairwise Master Key Identifier (PMKID)

PMKID is an identifier derived from the Pairwise Master Key (PMK). It allows an access point to identify a previously established key without performing a full handshake. While this improves efficiency, it also introduces a potential security risk.

⸻

4. PMKID-Based Attacks

PMKID attacks exploit the ability to request a PMKID without forcing a full authentication handshake. Attackers can collect PMKIDs passively and attempt offline password cracking without alerting users or disconnecting devices.

⸻

5. Relevance to This Project

This project focuses on detecting abnormal PMKID transmissions as early indicators of reconnaissance or attack attempts in wireless networks.