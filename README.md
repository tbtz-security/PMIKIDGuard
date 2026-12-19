<div align="center">

# PMKIDGuard

**A passive Wireless Intrusion Detection System (WIDS) for detecting EAPOL and PMKID-based attacks on IEEE 802.11 WPA2 networks**

![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?logo=kalilinux&logoColor=white)
![Scapy](https://img.shields.io/badge/Packet%20analysis-Scapy-informational)
![Flask](https://img.shields.io/badge/Dashboard-Flask-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/Storage-SQLite-003B57?logo=sqlite&logoColor=white)
![Type](https://img.shields.io/badge/Type-Defensive%20%2F%20Blue%20Team-2ea44f)
![Status](https://img.shields.io/badge/Status-Academic%20prototype-orange)
![License](https://img.shields.io/badge/License-MIT-blue)

</div>

> **Final-year B.Sc. Computer Science project** (LASUSTECH, 2026).
> *"A Passive Wireless Intrusion Detection System Using Kali Linux for Detecting EAPOL and PMKID Attacks in IEEE 802.11 WPA2 Networks."*

PMKIDGuard listens to 802.11 traffic from a monitor-mode adapter, flags EAPOL flooding and PMKID-bearing handshake frames, stores every alert in SQLite, and shows them in a local web dashboard. It never transmits a frame, so it is invisible to the network it watches. It is a **detection** tool. It contains no attack, cracking or injection code.

---

## Table of contents

1. [Overview](#1-overview)
2. [Features and implementation status](#2-features-and-implementation-status)
3. [Hardware and test bed](#3-hardware-and-test-bed)
4. [Architecture](#4-architecture)
5. [Detection methodology](#5-detection-methodology)
6. [Repository structure](#6-repository-structure)
7. [Installation](#7-installation)
8. [Usage](#8-usage)
9. [Dashboard](#9-dashboard)
10. [Alerts and database](#10-alerts-and-database)
11. [Testing and validation](#11-testing-and-validation)
12. [Security and ethical considerations](#12-security-and-ethical-considerations)
13. [Known limitations](#13-known-limitations)
14. [Future work](#14-future-work)
15. [Documentation](#15-documentation)
16. [Author](#16-author)
17. [License](#17-license)

---

## 1. Overview

### Problem
WPA2-PSK is still the most widely deployed Wi-Fi protection. Its pre-shared key can be attacked **offline** once an attacker has captured either a 4-way handshake or a **PMKID**. The PMKID can be requested from an access point without any client present, and without a deauthentication. Both techniques leave a very small footprint, and most defensive tooling concentrates on more obvious attacks such as deauthentication floods and rogue APs.

### Motivation
The harvesting phase of these attacks must happen over the air, so it is observable. PMKIDGuard explores how far a small, deterministic, protocol-aware sensor built from commodity hardware and open-source tools can get at spotting that phase, without machine learning or transmitting anything.

### Objectives
- Capture 802.11 traffic passively through a monitor-mode adapter.
- Identify EAPOL frames and PMKID indicators in WPA2 handshakes.
- Raise alerts when behaviour exceeds a configurable-in-code threshold or matches a PMKID signature.
- Persist alerts for later review and present them in a simple web dashboard.
- Support offline analysis of existing `.pcap` captures.

---

## 2. Features and implementation status

Status reflects what is in **this repository's source code**.

| Capability | Status | Where |
|---|---|---|
| Passive live capture in monitor mode (Scapy `sniff`) | Implemented | `src/main.py` |
| Offline analysis of `.pcap` / `.pcapng` files | Implemented | `src/main.py --offline` |
| EAPOL flood detection (sliding time window, per source MAC) | Implemented | `src/eapol_parser.py` |
| PMKID indicator detection (byte-signature in EAPOL key data) | Implemented (see [limitations](#13-known-limitations)) | `src/eapol_parser.py` |
| Per-source alert cool-down (duplicate suppression) | Implemented | `src/main.py` |
| Alert persistence in SQLite | Implemented | `src/alert.py`, `src/setup_db.py` |
| Web dashboard: totals, status, attack chart, paginated log, PCAP upload, CPU/RAM | Implemented | `src/app.py`, `src/templates/dashboard.html` |
| Browser notifications for new alerts (opt-in toggle) | Implemented | `dashboard.html` |
| Replay-counter validation, handshake-sequence and timing analysis | Not implemented (described in the project report; **not in this codebase**) | – |
| Channel hopping | Not implemented (described in the project report; **not in this codebase**) | – |
| Deauthentication detection, CSV export, raw-payload viewer | Not implemented | – |
| Configuration file (thresholds are constants in code today) | Not implemented | – |
| Automated test suite | Not implemented | – |

---

## 3. Hardware and test bed

| Component | Role |
|---|---|
| **TP-Link TL-WN722N v1** (Atheros chipset) | Monitor-mode capture adapter |
| **Kali Linux** host (screenshots show a VirtualBox VM) | Runs the sensor and dashboard |
| **Airtel 4G Smartbox Hertz 6** | WPA2 target access point |
| Smartphone | Legitimate client generating normal handshakes |
| **ESP32 Marauder** | Test-traffic generator for the author's own lab network only |

> **Warning: adapter version matters.** Only the **v1** hardware revision of the TL-WN722N (Atheros) supports monitor mode out of the box on Kali. v2/v3 use a different chipset and need extra driver work.

<table>
<tr>
<td align="center"><img src="docs/images/hardware-tplink-tl-wn722n-v1.jpg" width="230"><br><sub><b>TP-Link TL-WN722N v1</b><br>monitor-mode adapter</sub></td>
<td align="center"><img src="docs/images/hardware-esp32-marauder.jpg" width="230"><br><sub><b>ESP32 Marauder</b><br>lab test-traffic generator</sub></td>
<td align="center"><img src="docs/images/hardware-airtel-smartbox-target-ap.jpg" width="230"><br><sub><b>Airtel 4G Smartbox Hertz 6</b><br>target access point</sub></td>
</tr>
</table>

*Photos: author's laboratory setup, 2026.*

---

## 4. Architecture

The diagram shows the code that is actually wired together today.

```mermaid
flowchart LR
    subgraph RF["Wireless medium"]
        AP["WPA2 AP"] <--> CL["Clients"]
    end

    RF -->|802.11 frames| NIC["TL-WN722N v1<br/>monitor mode"]

    subgraph SENSOR["Sensor: src/main.py"]
        SNIFF["Scapy sniff()<br/>live or --offline"] --> HP["handle_packet()<br/>Dot11 only, 5 s cooldown"]
        HP --> PM["is_pmkid_attack()"]
        HP --> FL["is_eapol_flood()<br/>3 s window, more than 15 frames"]
        PM --> AL["alert.py"]
        FL --> AL
        HP -.->|stdout| TERM["Terminal output"]
    end

    NIC --> SNIFF
    AL -->|INSERT| DB[("SQLite<br/>wids_forensics.db<br/>ALERTS")]

    subgraph WEB["Dashboard: src/app.py (Flask)"]
        API["/api/metrics<br/>/api/logs"]
        UP["/api/upload_pcap"]
    end

    DB -->|SELECT| API
    API -->|JSON, polled every 2 s| UI["dashboard.html<br/>Bootstrap + Chart.js"]
    UI -->|upload .pcap| UP
    UP -->|subprocess: main.py --offline| SNIFF
```

**Design notes**
- The sensor and the dashboard are **separate processes** that share only the SQLite file, so each can be run or restarted independently.
- The dashboard is a *viewer of stored alerts*. It does not talk to the sniffer directly.
- Offline PCAP analysis re-uses the exact same detection code as live capture.

---

## 5. Detection methodology

```mermaid
flowchart TD
    A["Frame received"] --> B{"Has 802.11 layer?"}
    B -- no --> Z["Ignore"]
    B -- yes --> C{"Source in 5 s cool-down?"}
    C -- yes --> Z
    C -- no --> D{"EAPOL frame AND contains<br/>PMKID key-data signature?"}
    D -- yes --> P["Alert: PMKID_Extraction (Critical)"]
    D -- no --> E{"EAPOL frame?"}
    E -- no --> Z
    E -- yes --> F["Add timestamp to the source's 3 s window"]
    F --> G{"More than 15 EAPOL frames<br/>in the window?"}
    G -- yes --> Q["Alert: EAPOL_Flood (Critical)<br/>and reset window"]
    G -- no --> Z
```

### EAPOL flood detection
During a normal WPA2 handshake only a handful of EAPOL frames are exchanged. A transmitter that sends many in a few seconds is abnormal and is typical of handshake-harvesting or denial-of-service tooling.

| Parameter | Value | Location |
|---|---|---|
| `TIME_WINDOW` | 3.0 s | `src/eapol_parser.py` |
| `EAPOL_THRESHOLD` | 15 frames (alert when exceeded) | `src/eapol_parser.py` |
| `COOLDOWN_SECONDS` | 5.0 s per source MAC | `src/main.py` |

A frame counts as EAPOL if Scapy decodes an `EAPOL` layer, or if the raw bytes contain the EAPOL EtherType (`0x888e`). Timestamps come from the packet (`pkt.time`), so offline analysis follows the capture's own timeline. After an alert the source's window is cleared.

### PMKID detection
In a PMKID attack the attacker starts an association and the AP answers with an EAPOL Message 1 that carries a **PMKID** in its key data. PMKIDGuard looks inside EAPOL frames for the PMKID key-data entry byte pattern `dd 14 00 0f ac 04` (vendor-specific element, length 0x14, OUI `00-0F-AC`, type 4), which is followed by the 16-byte PMKID.

This is a **signature match on one frame**. It shows that a PMKID was transmitted. It does not by itself prove it was requested maliciously. See [limitations](#13-known-limitations).

### Severity and de-duplication
All current alert types are stored with severity `Critical`. After an alert, further alerts from the same source MAC are suppressed for 5 seconds.

---

## 6. Repository structure

```text
PMIKIDGuard/
├── README.md
├── LICENSE
├── usage.md                    # short command reference
├── requirements.txt
├── .gitignore                  # excludes *.db, *.pcap, *.pcapng, *.cap, venvs, caches
├── docs/
│   ├── architecture.md
│   ├── threat_model.md
│   ├── ethical_considerations.md
│   ├── eapol_pmkid_background.md
│   └── images/                 # photos and screenshots used in this README
├── Final year Report/          # chapter summaries
└── src/
    ├── main.py                 # entry point: live sniffing and --offline PCAP mode
    ├── eapol_parser.py         # detection logic (EAPOL flood, PMKID signature)
    ├── alert.py                # writes alerts to SQLite
    ├── setup_db.py             # creates wids_forensics.db (ALERTS table)
    ├── app.py                  # Flask dashboard and JSON API
    ├── templates/dashboard.html
    ├── capture.py              # ┐ earlier/experimental modules,
    ├── database.py             # │ not used by the current pipeline
    └── intrusion_detector.py   # ┘
```

---

## 7. Installation

**Requirements:** Kali Linux · Python 3 · a monitor-mode capable adapter (TL-WN722N **v1** tested) · root privileges for live capture.

```bash
# 1. Clone
git clone https://github.com/tbtz-security/PMIKIDGuard.git
cd PMIKIDGuard

# 2. System tools (airmon-ng comes from aircrack-ng)
sudo apt update && sudo apt install -y aircrack-ng python3-venv

# 3. Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 4. Create the alert database. Run it from src/
cd src
python setup_db.py
```

> `setup_db.py` **deletes and recreates** `wids_forensics.db` every time it runs. Only run it for a fresh database.
> Always run it **from inside `src/`**: the sensor looks for the database next to its own scripts.

---

## 8. Usage

### 8.1 Put the adapter in monitor mode

```bash
iwconfig                       # identify the adapter, usually wlan0
sudo airmon-ng check kill      # stops NetworkManager / wpa_supplicant
sudo airmon-ng start wlan0
iwconfig                       # confirm "Mode:Monitor". The name may stay wlan0 or become wlan0mon
```

> `airmon-ng check kill` **disconnects the host from its own network**. Plan for this. See [limitations](#13-known-limitations).

### 8.2 Live monitoring

```bash
cd src
sudo ../.venv/bin/python main.py wlan0       # use your monitor interface name
```

Output when an alert fires (format from the code; addresses are placeholders):

```text
[*] Starting Pure PMKIDGUARD IDS on wlan0...
[!] Critical: PMKID_Extraction detected from aa:bb:cc:00:00:01
[!] Critical: EAPOL_Flood detected from de:ad:be:00:00:03
```

### 8.3 Analyse an existing capture (no root, no hardware)

```bash
cd src
python main.py --offline /path/to/capture.pcap
```

Alerts from offline analysis are written to the same database, **stamped with the time of analysis** rather than the packet time.

### 8.4 Start the dashboard

In a second terminal:

```bash
source .venv/bin/activate
cd src
python app.py
```

Open **http://127.0.0.1:5000**. The dashboard only reads the database, so it does not need root.

> **Warning:** `app.py` currently starts Flask with `host='0.0.0.0'` and `debug=True`. **Run it only on a trusted, isolated lab network**, and never expose it. See [security](#12-security-and-ethical-considerations).

---

## 9. Dashboard

<p align="center">
  <img src="docs/images/dashboard-overview.png" alt="PMKIDGuard dashboard" width="820"><br>
  <sub><b>Figure 1.</b> PMKIDGuard dashboard in Kali Linux (VirtualBox) after an ESP32 lab test: alert total, status card, PCAP analyser, attack-type chart and live log table.</sub>
</p>

| Element | Behaviour |
|---|---|
| **Total Intrusions** | Count of rows in `ALERTS` |
| **System Status** | `CRITICAL: ACTIVE ATTACK` if an alert was stored in the last minute, otherwise `SECURE: MONITORING`. It reflects alert recency only and does not show whether the sniffer is running |
| **Attack Vectors** | Doughnut chart of alert counts per attack type |
| **Live Forensic Logs** | Newest first, 12 per page, auto-refresh every 2 s on page 1 |
| **PCAP Offline Analyzer** | Upload `.pcap`, `.pcapng` or `.cap` and run it through the same detection code |
| **Toggle Theme / Alerts** | Dark/light theme and opt-in browser notifications |

JSON endpoints: `GET /api/metrics`, `GET /api/logs?page=N`, `POST /api/upload_pcap`.

The dashboard loads Bootstrap and Chart.js from a CDN, so it needs an internet connection to render.

### Desktop notifications (earlier development build)

<p align="center">
  <img src="docs/images/desktop-notifications-early-build.png" alt="Desktop notifications" width="420"><br>
  <sub><b>Figure 2.</b> Desktop pop-ups from an earlier development build. The committed <code>alert.py</code> does not yet include desktop notifications.</sub>
</p>

---

## 10. Alerts and database

Alerts are stored in `src/wids_forensics.db`, table `ALERTS`:

| Column | Type | Description |
|---|---|---|
| `Alert_ID` | INTEGER, PK, autoincrement | Unique alert ID |
| `Timestamp` | DATETIME, default `CURRENT_TIMESTAMP` | Time the alert was stored (**UTC**) |
| `Attack_Type` | TEXT | `PMKID_Extraction` or `EAPOL_Flood` |
| `Source_MAC` | TEXT | Transmitter address (`addr2`) of the triggering frame |
| `Destination_MAC` | TEXT | Receiver address (`addr1`) of the triggering frame |
| `Severity_Level` | TEXT | Currently always `Critical` |

```bash
sqlite3 src/wids_forensics.db "SELECT * FROM ALERTS ORDER BY Alert_ID DESC LIMIT 5;"
```

Inserts use parameterised queries. **The database contains MAC addresses of nearby devices. Never commit it or share it publicly.** `.gitignore` already excludes `*.db`.

---

## 11. Testing and validation

### Lab results reported in the project report
Tests were run on the author's own isolated network with the ESP32 Marauder as traffic source and a smartphone as the legitimate client (report §4.5).

| Test | Reported outcome |
|---|---|
| Monitor-mode set-up, baseline EAPOL capture | Pass |
| Simulated PMKID packet flagged | Pass |
| Alert written to SQLite and shown in dashboard | Pass |
| ESP32 EAPOL flood | Detected |
| ESP32 PMKID request | Detected |

| Reported metric | Value |
|---|---|
| True positives / true negatives | 48 / 120 |
| False positives / false negatives | 2 / 3 |
| Accuracy `(TP+TN)/(TP+TN+FP+FN)` | **97.1 %** |
| Detection latency | under 1.5 s |
| CPU use during attack simulation | ~15–25 % |

> These figures come from a **single, controlled home-lab environment with one access point model**. The repository does not include the captures or a test harness, so they cannot be reproduced from the repo alone, and they should not be read as general-purpose performance.

### How to try it yourself
1. **Offline**: run `python main.py --offline your_capture.pcap` on a capture of your own network, then inspect the `ALERTS` table or the dashboard.
2. **Live**: on a network you own, follow [§8](#8-usage) and generate test traffic only against your own equipment.

---

## 12. Security and ethical considerations

- **Authorised use only.** Capture wireless traffic only on networks you own or have written permission to monitor. Laws on interception vary by country. See [`docs/ethical_considerations.md`](docs/ethical_considerations.md).
- **Passive by design.** The sensor never transmits. The ESP32 was used only against the author's own lab network.
- **No offensive code.** The repository does not capture keys, crack PMKIDs or inject frames.
- **Do not publish captures or databases.** They contain device MAC addresses (`*.pcap`, `*.pcapng`, `*.cap` and `*.db` are git-ignored).
- **Dashboard exposure.** The development server runs with the Werkzeug debugger enabled and listens on all interfaces. Use it on an isolated lab network only. The PCAP upload endpoint has no authentication, size limit or file-type validation.
- **Privileges.** Live capture needs root. The dashboard does not.

Threat model: [`docs/threat_model.md`](docs/threat_model.md).

---

## 13. Known limitations

Documented openly so the results are read in context.

| Area | Limitation |
|---|---|
| **PMKID rule** | It flags any EAPOL frame whose key data contains a PMKID. Some access points include a PMKID in ordinary handshakes, which can cause false positives. The alert's *source* is the frame's transmitter, which for a PMKID reply is the AP, not the requesting device |
| **EAPOL detection** | The raw `0x888e` byte fallback can match unrelated payload bytes, so very busy encrypted traffic from one transmitter could be miscounted as EAPOL |
| **Thresholds** | Fixed constants in code. No config file, no per-network baselining |
| **Single channel** | No channel hopping. The adapter sees only the channel it is tuned to |
| **Scope** | WPA2 only. No WPA3 (SAE) analysis, no deauthentication detection |
| **Severity** | A single level (`Critical`) for all alerts |
| **Offline timestamps** | PCAP alerts carry analysis time, not packet time |
| **Host networking** | `airmon-ng check kill` drops the host's connectivity, and the dashboard fetches Bootstrap/Chart.js from a CDN |
| **Hardware** | TL-WN722N v1 only. Packet drops are possible during saturated floods |
| **Evaluation** | One lab, one AP model, one attack tool |
| **Unused modules** | `capture.py`, `database.py`, `intrusion_detector.py` are not wired into the current pipeline |

---

## 14. Future work

Not implemented. These are directions rather than features.

- Track the Message 1 → Message 2 exchange to separate normal handshakes from PMKID requests that are never completed, and attribute alerts to the requesting device.
- Replay-counter validation and handshake-sequence checks.
- Channel hopping across the 2.4 GHz band, and 5 GHz hardware support.
- Deauthentication-flood detection and MFP (802.11w) awareness.
- Configuration file, graded severities, and log retention controls.
- Serve dashboard assets locally; bind to localhost by default; authenticate the upload endpoint.
- Automated tests using synthetic and public reference captures.
- WPA3/SAE handshake monitoring; optional lightweight anomaly models.
- Packaging for a Raspberry Pi sensor.

---

## 15. Documentation

| Document | Content |
|---|---|
| [`usage.md`](usage.md) | Quick command reference |
| [`docs/architecture.md`](docs/architecture.md) | System components and workflow |
| [`docs/threat_model.md`](docs/threat_model.md) | Assets, attacker profile, scenario, assumptions |
| [`docs/eapol_pmkid_background.md`](docs/eapol_pmkid_background.md) | WPA2, EAPOL and PMKID background |
| [`docs/ethical_considerations.md`](docs/ethical_considerations.md) | Ethical and legal use |
| [`Final year Report/`](Final%20year%20Report) | Report chapter summaries |

---

## 16. Author

**Olatomiwa David Tijani**
B.Sc. Computer Science, Lagos State University of Science and Technology (LASUSTECH)
Cybersecurity / SOC analyst track · Google Cybersecurity Professional Certificate

[GitHub: tbtz-security](https://github.com/tbtz-security) · [LinkedIn](https://www.linkedin.com/in/olatomiwa-tijani-849b0a242)

---

## 17. License

Released under the MIT License. See [`LICENSE`](LICENSE).

> Educational and defensive use only. The author accepts no responsibility for misuse.
