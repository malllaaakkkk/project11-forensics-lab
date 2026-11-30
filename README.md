<div align="center">

# 🔴 PROJECT 11 — DIGITAL FORENSICS & INCIDENT INVESTIGATION 🟢
### *After a Simulated Attack*

![Status](https://img.shields.io/badge/STATUS-COMPLETE-39FF14?style=for-the-badge&labelColor=0D0D0D)
![Course](https://img.shields.io/badge/CET332-Fall%202026-FF0000?style=for-the-badge&labelColor=0D0D0D)
![Role](https://img.shields.io/badge/ROLE-MEMBER%201-39FF14?style=for-the-badge&labelColor=0D0D0D)
![Environment](https://img.shields.io/badge/ENVIRONMENT-ISOLATED%20LAB-FF0000?style=for-the-badge&labelColor=0D0D0D)

**Lab Environment Setup • Reconnaissance Framework • Simulated Attack Chains**

[Overview](#-overview) • [Topology](#-lab-topology) • [Structure](#-repository-structure) • [Recon](#-phase-1--reconnaissance) • [Ubuntu1](#-phase-2--ubuntu1-attack-chain) • [Metasploitable2](#-phase-3--metasploitable2-attack-chain) • [Large Files](#️-large-files--google-drive) • [Team](#-team)

</div>

---

## 🟢 Overview

This repository documents the complete **lab setup**, **reconnaissance phase**,
and **simulated attack chains** executed against two intentionally vulnerable
targets — **Metasploitable2** 🔴 and **Ubuntu1** 🔴 — inside an isolated VMware
network. Every log, PCAP, timestamp, and report here forms the **Ground Truth**
used by the rest of the team for host analysis, network analysis, and timeline
correlation.

> ⚠️ **All activity took place inside an isolated, offline VMware Host-Only
> network with zero internet access.** No external or production systems were
> ever involved. See [Ethical Statement](#️-ethical-statement).

---

## 🔴 Lab Topology

<div align="center">

| 🖥️ System | 🌐 IP Address | 🎯 Role |
|:---:|:---:|:---:|
| **Kali Linux** | `192.168.153.129` | 🔴 Attacker machine |
| **Metasploitable2** | `192.168.153.136` | 🎯 Primary target *(intentionally vulnerable)* |
| **Ubuntu1** | `192.168.153.137` | 🎯 Secondary target *(SSH attack chain)* |
| **Ubuntu2** | `192.168.153.135` | 🟢 Baseline / normal traffic generator |

</div>

**Network:** VMware Host-Only • Subnet `192.168.153.0/24` • 🚫 No internet access

📄 Full details: [`00_DOCUMENTATION/VM_Inventory.md`](00_DOCUMENTATION/VM_Inventory.md)
📄 Incident scenario: [`00_DOCUMENTATION/incident-description.md`](00_DOCUMENTATION/incident-description.md)
📄 Timeline: [`00_DOCUMENTATION/PROJECT_TIMELINE.md`](00_DOCUMENTATION/PROJECT_TIMELINE.md)
📄 Full technical log: [`00_DOCUMENTATION/PROJECT_WORK_LOG.md`](00_DOCUMENTATION/PROJECT_WORK_LOG.md)

---

## 📁 Repository Structure

> 🐙 `[GitHub]` = stored in this repository &nbsp;&nbsp;|&nbsp;&nbsp; ☁️ `[Google Drive]` = [**large file → open Drive folder**](https://drive.google.com/drive/folders/1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_?usp=sharing)

```
project11-forensics-lab/
│
├── .gitignore
├── README.md                                       🐙 [GitHub]
│
├── 00_DOCUMENTATION/                                🐙 [GitHub]
│   ├── incident-description.md
│   ├── VM_Inventory.md
│   ├── PROJECT_TIMELINE.md
│   └── PROJECT_WORK_LOG.md
│
├── 01_RECONNAISSANCE/                                🐙 [GitHub]
│   ├── 01_Network_Capture/                           🐙 [GitHub] (only metadata.json)
│   │   ├── baseline_recon_..._080835.pcap            ☁️ [Google Drive]
│   │   ├── baseline_recon_..._081538.pcap            ☁️ [Google Drive]
│   │   └── capture_metadata.json                     🐙 [GitHub]
│   │
│   ├── 02_Network_Discovery/                         🐙 [GitHub]
│   │   └── Discovered_Hosts.csv
│   │
│   ├── 03_Port_Service_Analysis/                     🐙 [GitHub]
│   │   ├── TCP_Ports.csv
│   │   ├── OS_Detection.json
│   │   └── nmap_*.xml
│   │
│   ├── 04_Application_Enumeration/                   🐙 [GitHub]
│   │   ├── Web_Analysis.json
│   │   ├── DNS_Results.json
│   │   └── TLS_Analysis.json
│   │
│   ├── 05_Security_Assessment/                       🐙 [GitHub]
│   │   ├── Findings.json
│   │   └── Risk_Assessment.csv
│   │
│   ├── 06_Traffic_Analysis/                          🐙 [GitHub] (only small files)
│   │   ├── protocol_statistics.txt                   🐙 [GitHub]
│   │   ├── ssh_metadata.csv                          🐙 [GitHub]
│   │   ├── http_metadata.csv                         🐙 [GitHub]
│   │   ├── dns_traffic.csv                           🐙 [GitHub]
│   │   ├── Traffic_Analysis_Summary.json             ☁️ [Google Drive]
│   │   └── tshark_connections.csv                    ☁️ [Google Drive]
│   │
│   ├── 07_Integrity/                                 🐙 [GitHub]
│   │   └── SHA256_Manifest.txt
│   │
│   └── scripts/                                      🐙 [GitHub]
│       ├── module1_environment.py
│       ├── module2_capture.py
│       └── ... (up to module8_reporting.py)
│
├── 02_UBUNTU1_ATTACK/                                 🐙 [GitHub]
│   ├── attack_ubuntu1.py
│   └── ubuntu1_attack_results/
│       ├── ground_truth_log.csv                      🐙 [GitHub]
│       └── ubuntu1_attack_..._124445.pcap            ☁️ [Google Drive]
│
├── 03_METASPLOITABLE2_ATTACK/                         🐙 [GitHub]
│   ├── member1_metasploitable2_40attacks.py
│   └── metasploitable2_40attacks/
│       └── run_20261129_152757/
│           ├── COLLECTED_EVIDENCE/                   🐙 [GitHub]
│           │   ├── 01_PCAP_NETWORK_TRAFFIC/          🐙 [GitHub] (5.9 MB)
│           │   ├── 02_CONSOLE_OUTPUTS/               🐙 [GitHub]
│           │   ├── 03_MSF_LOGS/                      🐙 [GitHub]
│           │   ├── 04_RC_SCRIPTS/                    🐙 [GitHub]
│           │   ├── 05_GROUND_TRUTH/                  🐙 [GitHub]
│           │   ├── 06_REPORTS/                       🐙 [GitHub]
│           │   ├── 07_INTEGRITY/                     🐙 [GitHub]
│           │   ├── 08_WORDLISTS/                     🐙 [GitHub]
│           │   └── COLLECTED_EVIDENCE_MANIFEST.txt   🐙 [GitHub]
│           └── (original raw folders)
│
└── 04_DELIVERABLES/                                   🐙 [GitHub]
    ├── Full_Technical_Report.html
    ├── Executive_Summary.txt
    └── Environment_Report.json
```

---

## 🟢 Phase 1 — Reconnaissance

An **8-module Python framework** was built and executed from Kali against all
three targets *before* any attack activity, establishing a full security
baseline.

<div align="center">

| # | Module | Purpose |
|:---:|---|---|
| 1️⃣ | Environment Validation | Scope, tools, interface verification |
| 2️⃣ | Network Capture | Automatic `tcpdump` session |
| 3️⃣ | Network Discovery | `arp-scan`, `netdiscover`, `nmap` cross-check |
| 4️⃣ | Port & Service Enum | Full TCP/UDP scan, OS fingerprinting |
| 5️⃣ | App Intelligence | Web / DNS / TLS enumeration |
| 6️⃣ | Traffic Analysis | `tshark` — connections, DNS, HTTP, SSH |
| 7️⃣ | Security Assessment | Risk correlation & scoring |
| 8️⃣ | Integrity & Reporting | SHA-256 + HTML/exec reports |

</div>

### 🚦 Risk Results

![Metasploitable2](https://img.shields.io/badge/METASPLOITABLE2-CRITICAL-FF0000?style=flat-square) 32 findings — FTP, Telnet, legacy rsh, exposed databases
![Ubuntu1](https://img.shields.io/badge/UBUNTU1-LOW-39FF14?style=flat-square) 2 findings
![Ubuntu2](https://img.shields.io/badge/UBUNTU2-INFO-888888?style=flat-square) No open ports

📊 Full report: [`04_DELIVERABLES/Full_Technical_Report.html`](04_DELIVERABLES/Full_Technical_Report.html)
📄 Executive summary: [`04_DELIVERABLES/Executive_Summary.txt`](04_DELIVERABLES/Executive_Summary.txt)

> ℹ️ SSH on Ubuntu1 was installed and enabled **after** this scan to support
> the planned attack scenario — documented transparently in the report.

---

## 🔴 Phase 2 — Ubuntu1 Attack Chain

**Script:** [`02_UBUNTU1_ATTACK/attack_ubuntu1.py`](02_UBUNTU1_ATTACK/attack_ubuntu1.py)
Automated SSH-based attack chain with live Ground Truth logging + continuous packet capture.

<div align="center">

| Stage | Result |
|---|:---:|
| Port / web reconnaissance | ✅ Success |
| SSH brute-force (Hydra) | ✅ `john:1` found in ~3 seconds |
| SSH login verification | ✅ Success |
| Privilege escalation *(PwnKit, SUID/capability enum, LinPEAS)* | ⚠️ **Attempted — not achieved** |
| Persistence / data access / anti-forensics *(requires root)* | ❌ Access denied |

</div>

> 🎯 **Forensic Finding:** The attacker achieved **initial access only**. System
> was fully patched against PwnKit (CVE-2021-4034), `john` had no sudo rule,
> no exploitable SUID binary or capability existed. Privilege escalation was
> blocked by correct patching and sudoers configuration.

📄 Full timeline: [`02_UBUNTU1_ATTACK/ubuntu1_attack_results/ground_truth_log.csv`](02_UBUNTU1_ATTACK/ubuntu1_attack_results/ground_truth_log.csv)

---

## 🔴 Phase 3 — Metasploitable2 Attack Chain

**Script:** [`03_METASPLOITABLE2_ATTACK/member1_metasploitable2_40attacks.py`](03_METASPLOITABLE2_ATTACK/member1_metasploitable2_40attacks.py)
40 automated Metasploit-based attack attempts across 4 categories.

<div align="center">

| Group | Attempts | Sessions | Notes |
|---|:---:|:---:|---|
| 🔴 Direct Exploits (E01–E12) | 12 | **10** | vsftpd (E01) & ProFTPD (E09) failed |
| 🔴 Brute Force (B01–B12) | 12 | **1** interactive (Telnet) | MySQL root blank password → valid creds |
| 🟡 Post-Exploitation (P01–P10) | 10 | 0 verified | Sessions closed between runs |
| 🟡 Privesc / Changes (R01–R06) | 6 | 0 verified | Same session-timing limitation |

</div>

**⏱️ Duration:** 32.6 minutes &nbsp;|&nbsp; **📦 PCAP:** 26,000 packets, 5.9 MB

> ⚠️ **Known Limitation (documented transparently):** P01–R06 were logged as
> `success=True` by the script based on output length (>200 chars), not
> verified session state. These are **attempted and logged**, not confirmed
> findings — flagged explicitly to preserve evidentiary accuracy.

📦 Full evidence package: [`03_METASPLOITABLE2_ATTACK/.../COLLECTED_EVIDENCE/`](03_METASPLOITABLE2_ATTACK/metasploitable2_40attacks/run_20261129_152757/COLLECTED_EVIDENCE/)
containing PCAPs, per-attack console outputs, MSF logs, RC scripts, Ground
Truth CSV, summary reports, SHA-256 manifest, and wordlists.

---

## ☁️ Large Files — Google Drive

GitHub's 100 MB limit meant the following evidence files are hosted externally:

<div align="center">

### 📂 [**Open Google Drive Folder**](https://drive.google.com/drive/folders/1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_?usp=sharing)

| File | Size | Phase |
|---|:---:|---|
| `baseline_recon_20261128_080835.pcap` | 77 MB | Reconnaissance |
| `baseline_recon_20261128_081538.pcap` | 77 MB | Reconnaissance |
| `Traffic_Analysis_Summary.json` | 37 MB | Reconnaissance |
| `tshark_connections.csv` | 36 MB | Reconnaissance |
| `ubuntu1_attack_20261128_124445.pcap` | 18 MB | Ubuntu1 Attack |

</div>

---

## 🔐 Evidence Integrity

All collected evidence was hashed with **SHA-256** for chain-of-custody:

- 🔎 Reconnaissance: [`01_RECONNAISSANCE/07_Integrity/SHA256_Manifest.txt`](01_RECONNAISSANCE/07_Integrity/SHA256_Manifest.txt)
- 🔎 Metasploitable2: [`.../COLLECTED_EVIDENCE/07_INTEGRITY/sha256_manifest.txt`](03_METASPLOITABLE2_ATTACK/metasploitable2_40attacks/run_20261129_152757/COLLECTED_EVIDENCE/07_INTEGRITY/sha256_manifest.txt)

## 📸 VM Snapshots

<div align="center">

| Snapshot | Timing | VMs |
|---|---|:---:|
| 🟢 `Clean-Baseline` | Before any scanning/attack | All four |
| 🟢 `Post-Recon-Baseline` | After the 8-module recon script | All four |
| 🔴 `Post-Incident` | After full attack chain simulation | All four |

</div>

---

## 👥 Team

<div align="center">

| Member | Responsibility |
|---|---|
| 🔴 **Member 1** | Lab Environment & Incident Simulation *(this repository)* |
| 🟢 Member 2 | Host-Based Digital Forensics |
| 🟢 Member 3 | Network Forensics & Traffic Analysis |
| 🟢 Member 4 | Evidence Integrity, Timeline & Incident Investigation |

</div>

---

## ⚖️ Ethical Statement

All attacks in this project were performed inside an **isolated lab environment**
(VMware Host-Only network, zero internet access) against intentionally
vulnerable systems (Metasploitable2) and a purpose-built target (Ubuntu1)
configured by the team for this exercise only. **No external or production
systems were targeted.** This work is part of an authorized university course
project (CET332, Fall 2026) and must not be reproduced outside a similarly
isolated and authorized environment.

<div align="center">

![Made with](https://img.shields.io/badge/MADE%20WITH-Kali%20Linux-FF0000?style=for-the-badge&logo=kalilinux&logoColor=39FF14&labelColor=0D0D0D)

</div>
