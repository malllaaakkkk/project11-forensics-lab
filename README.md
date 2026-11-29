# Project 11 — Digital Forensics and Incident Investigation After a Simulated Attack

**Course:** CET332**Semester:** Fall 2026
**Member 1:** Lab Environment & Incident Simulation

---

## Project Overview

This repository contains the complete lab environment setup, attack simulation, and digital evidence collection for Project 11. The project simulates real attacks against a Metasploitable2 target inside an isolated VMware Host-Only network, then collects forensics evidence for analysis.

- **Network:** `192.168.153.0/24` (VMware Host-Only, fully isolated)
- **Attacker:** Kali Linux (`192.168.153.129`)
- **Target:** Metasploitable2 (`192.168.153.136`)

---

## Repository Strcture
├── 00_DOCUMENTATION/ # Incident description, VM inventory, project timeline
├── 01_RECONNAISSANCE/ # Full reconnaissance framework (Modules 1-8)
│ ├── 01_Network_Capture/ # Baseline PCAPs (see Google Drive for large files)
│ ├── 02_Network_Discovery/ # Discovered hosts
│ ├── 03_Port_Service_Analysis/
│ ├── 04_Application_Enumeration/
│ ├── 05_Security_Assessment/
│ ├── 06_Traffic_Analysis/
│ ├── 07_Integrity/ # SHA-256 manifests
│ └── scripts/ # module1-8.py
├── 02_UBUNTU1_ATTACK/ # Ubuntu1 SSH attack results + PCAP
├── 03_METASPLOITABLE2_ATTACK/ # 40-attack run + COLLECTED_EVIDENCE
└── 04_DELIVERABLES/ # Final reports (HTML, TXT, JSON)

text

---

## Large Files (Google Drive)

Due to GitHub size limits, large evidence files are hosted on Google Drive. All files are publicly accessible via the link below:

**Google Drive Folder:** [https://drive.google.com/open?id=1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_](https://drive.google.com/open?id=1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_)
| File | Size | Location |
|---|---|---|
| baseline_recon_20261128_080835.pcap | 77 MB | Google Drive |
| baseline_recon_20261128_081538.pcap | 77 MB | Google Drive |
| ubuntu1_attack_20261128_124445.pcap | 18 MB | Google Drive |
| Traffic_Analysis_Summary.json | 37 MB | Google Drive 
| tshark_connections.csv | 36 MB | Google Drive |

---

## Attack Summary (Metasploitable2)

| Group | Attempts | Sessions Opened | Notes |
|---|---|---|---|
| Direct Exploits | 12 | 10 | vsftpd and ProFTPD fail |
| Brute Force | 12 | 1 (telnet) | MySQL root blank found credentials |
| Post-Exploit | 10 | 0 (real) | Sessions lost between msfconsole runs |
| Privesc/Changes | 6 | 0 (real) | Same session issue |

- **Total duration:** 32.6 minutes
- **PCAP:** 26,000 packets, 5.9 MB
- **Script:** `member1_metasploitable2_40attacks.py`

---

## Evidence Integrity

All evidence files have SHA-256 hashes for chain of custody:

- **Reconnaissance:** `01_RECONNAISSANCE/07_Integrity/SHA256_Manifest.txt`
- **Metasploitable2:** `03_METASPLOITABLE2_ATTACK/.../07_INTEGRITY/sha256_manifest.txt`

---

## Team

- **Member 1:** Lab Environment & Incident Simulation (this repository)
- **Member 2:** Digital Forensics Analysis (separate deliverable)

---

## Ethical Statement

All attacks were performed in an **isolated lab environment** (VMware Host-Only, no internet access) against **Metasploitable2 only**. No external systems were targeted. This work is part of an authorized university course project (CET332).
الخطوة 4: احفظي الملف
دوسي Ctrl + O (حرف O مش صفر).

دوسي Enter عشان تأكدي اسم الملف.

دوسي Ctrl + X عشان تخرجي من المحرر.
├── 00_DOCUMENTATION/ # Incident description, VM inventory, project timeline
├── 01_RECONNAISSANCE/ # Full reconnaissance framework (Modules 1-8)
│ ├── 01_Network_Capture/ # Baseline PCAPs (see Google Drive for large files)
│ ├── 02_Network_Discovery/ # Discovered hosts
│ ├── 03_Port_Service_Analysis/
│ ├── 04_Application_Enumeration/
│ ├── 05_Security_Assessment/
│ ├── 06_Traffic_Analysis/
│ ├── 07_Integrity/ # SHA-256 manifests
│ └── scripts/ # module1-8.py
├── 02_UBUNTU1_ATTACK/ # Ubuntu1 SSH attack results + PCAP
├── 03_METASPLOITABLE2_ATTACK/ # 40-attack run + COLLECTED_EVIDENCE
└── 04_DELIVERABLES/ # Final reports (HTML, TXT, JSON)

text

---

## Large Files (Google Drive)

Due to GitHub size limits, large evidence files are hosted on Google Drive. All files are publicly accessible via the link below:

**Google Drive Folder:** [https://drive.google.com/open?id=1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_](https://drive.google.com/open?id=1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_)

| File | Size | Location |
|---|---|---|
| baseline_recon_20261128_080835.pcap | 77 MB | Google Drive |
| baseline_recon_20261128_081538.pcap | 77 MB | Google Drive |
| ubuntu1_attack_20261128_124445.pcap | 18 MB | Google Drive |
| Traffic_Analysis_Summary.json | 37 MB | Google Drive |
| tshark_connections.csv | 36 MB | Google Drive |

---

## Attack Summary (Metasploitable2)

| Group | Attempts | Sessions Opened | Notes |
|---|---|---|---|
| Direct Exploits | 12 | 10 | vsftpd and ProFTPD failed |
| Brute Force | 12 | 1 (telnet) | MySQL root blank found credentials |
| Post-Exploit | 10 | 0 (real) | Sessions lost between msfconsole runs |
| Privesc/Changes | 6 | 0 (real) | Same session issue |

- **Total duration:** 32.6 minutes
- **PCAP:** 26,000 packets, 5.9 MB
- **Script:** `member1_metasploitable2_40attacks.py`

---

## Evidence Integrity

All evidence files have SHA-256 hashes for chain of custody:

- **Reconnaissance:** `01_RECONNAISSANCE/07_Integrity/SHA256_Manifest.txt`
- **Metasploitable2:** `03_METASPLOITABLE2_ATTACK/.../07_INTEGRITY/sha256_manifest.txt`

---

## Team

- **Member 1:** Lab Environment & Incident Simulation (this repository)
- **Member 2:** Digital Forensics Analysis (separate deliverable)

---

