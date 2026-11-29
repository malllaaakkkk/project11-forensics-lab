# Project 11 — Digital Forensics and Incident Investigation After a Simulated Attack
## Member 1 Deliverable: Lab Environment & Incident Simulation

**Course:** CET332 — Penetration Testing and Ethical Hacking Projects (Fall 2026)
**Role:** Member 1 — responsible for lab setup, reconnaissance, and attack simulation

---

## 1. Overview

This repository documents the full lab environment setup, reconnaissance phase,
and simulated attack chain executed against two intentionally vulnerable targets
(Metasploitable2 and Ubuntu1) inside an isolated VMware network. All evidence
collected here (logs, PCAPs, timestamps, and reports) serves as the Ground Truth
for the rest of the team's forensic investigation (host analysis, network
analysis, and timeline correlation).

## 2. Lab Topology

| System | IP Address | Role |
|---|---|---|
| Kali Linux | 192.168.153.129 | Attacker machine |
| Metasploitable2 | 192.168.153.136 | Primary target (intentionally vulnerable) |
| Ubuntu1 | 192.168.153.137 | Secondary target (SSH-based attack chain) |
| Ubuntu2 | 192.168.153.135 | Baseline / normal traffic generator |

**Network:** VMware Host-Only, isolated subnet `192.168.153.0/24`, no internet access.

Full details: [`00_DOCUMENTATION/VM_Inventory.md`](00_DOCUMENTATION/VM_Inventory.md)
Incident scenario: [`00_DOCUMENTATION/incident-description.md`](00_DOCUMENTATION/incident-description.md)

## 3. Repository Structure

```
projectv1/
├── 00_DOCUMENTATION/          # Incident description, VM inventory, project timeline
├── 01_RECONNAISSANCE/         # Full reconnaissance framework (Modules 1-8)
│   ├── 01_Network_Capture/    # Baseline PCAPs (large files on Google Drive)
│   ├── 02_Network_Discovery/  # Discovered hosts
│   ├── 03_Port_Service_Analysis/
│   ├── 04_Application_Enumeration/
│   ├── 05_Security_Assessment/
│   ├── 06_Traffic_Analysis/
│   ├── 07_Integrity/          # SHA-256 manifests
│   └── scripts/                # module1.py – module8.py
├── 02_UBUNTU1_ATTACK/          # Ubuntu1 SSH attack chain + results + PCAP
├── 03_METASPLOITABLE2_ATTACK/  # 40-attack automated run + COLLECTED_EVIDENCE
├── 04_DELIVERABLES/            # Final reports (HTML, TXT, JSON)
└── custom_wordlist.txt         # Wordlist used for SSH brute-force (Ubuntu1)
```

## 4. Phase 1 — Reconnaissance (`01_RECONNAISSANCE/`)

An 8-module Python reconnaissance framework was built and executed from Kali
against all three targets prior to any attack activity, establishing a security
baseline.

| Module | Purpose |
|---|---|
| 1 | Environment & scope validation |
| 2 | Automatic network capture (tcpdump) |
| 3 | Network discovery (arp-scan, netdiscover, nmap) |
| 4 | Port, service & OS enumeration (nmap full scan) |
| 5 | Web / DNS / TLS enumeration |
| 6 | Network traffic analysis (tshark) |
| 7 | Security assessment & risk correlation |
| 8 | Evidence integrity (SHA-256) & reporting |

**Key results:**
- 33 open ports discovered across targets
- Metasploitable2 risk level: **CRITICAL** (32 findings — FTP, Telnet, legacy rsh services, exposed databases)
- Ubuntu1 risk level: **LOW** (2 findings)
- Full report: [`04_DELIVERABLES/Full_Technical_Report.html`](04_DELIVERABLES/Full_Technical_Report.html)
- Executive summary: [`04_DELIVERABLES/Executive_Summary.txt`](04_DELIVERABLES/Executive_Summary.txt)

**Note:** SSH on Ubuntu1 was installed and enabled after the initial recon scan
to support the planned attack scenario — documented transparently in the report.

## 5. Phase 2 — Ubuntu1 Attack Chain (`02_UBUNTU1_ATTACK/`)

Script: `attack_ubuntu1.py` — automated SSH-based attack chain with live
Ground Truth logging and continuous packet capture.

| Stage | Result |
|---|---|
| Port/web reconnaissance | ✅ Success |
| SSH brute-force (Hydra) | ✅ Success — `john:1` found in ~3 seconds |
| SSH login verification | ✅ Success |
| Privilege escalation (PwnKit CVE-2021-4034, SUID/capability enumeration, LinPEAS) | ⚠️ **Attempted — not achieved.** System was patched (Ubuntu 24.04); no exploitable sudo rule, SUID binary, or capability was found. |
| Persistence / data access / anti-forensics steps requiring root | ⚠️ Failed (access denied) — direct consequence of the failed privilege escalation above |

This outcome is treated as a valid forensic finding: the attacker achieved
**initial access only**, and was blocked from further impact by correct
sudoers configuration and up-to-date patching. Full timeline:
[`02_UBUNTU1_ATTACK/ubuntu1_attack_results/ground_truth_log.csv`](02_UBUNTU1_ATTACK/ubuntu1_attack_results/ground_truth_log.csv)

## 6. Phase 3 — Metasploitable2 Attack Chain (`03_METASPLOITABLE2_ATTACK/`)

Script: `member1_metasploitable2_40attacks.py` — automated Metasploit-based
attack orchestrator covering 40 attack attempts across 4 categories.

| Group | Attempts | Sessions Opened | Notes |
|---|---|---|---|
| Direct Exploits (E01–E12) | 12 | 10 | vsftpd (E01) and ProFTPD (E09) failed |
| Brute Force (B01–B12) | 12 | 1 confirmed interactive (Telnet) | MySQL root blank password found valid credentials |
| Post-Exploitation (P01–P10) | 10 | 0 verified | Sessions had already closed between sequential `msfconsole` runs |
| Privesc / System Changes (R01–R06) | 6 | 0 verified | Same session-timing limitation as above |

**Total duration:** 32.6 minutes | **PCAP:** 26,000 packets, 5.9 MB

**Known limitation (documented transparently):** the automation script logged
P01–R06 as `success=True` based on output length (>200 characters) rather than
verified session state. These steps were *attempted and logged*, but their
actual effect on the target could not be independently confirmed and should be
treated as unverified rather than confirmed findings.

Full evidence package: [`03_METASPLOITABLE2_ATTACK/metasploitable2_40attacks/run_20261129_152757/COLLECTED_EVIDENCE/`](03_METASPLOITABLE2_ATTACK/metasploitable2_40attacks/run_20261129_152757/COLLECTED_EVIDENCE/)
containing PCAPs, per-attack console outputs, MSF logs, RC scripts, Ground
Truth CSV, summary reports, SHA-256 manifest, and wordlists used.

## 7. Large Files (Google Drive)

Due to GitHub's 100 MB file size limit, the following evidence files are hosted
on Google Drive instead:

**Google Drive Folder:** https://drive.google.com/open?id=1-mebdsxlwJZOxCLukcF4I98qjeBrX_5_

| File | Size | Location |
|---|---|---|
| baseline_recon_20261128_080835.pcap | 77 MB | Google Drive |
| baseline_recon_20261128_081538.pcap | 77 MB | Google Drive |
| ubuntu1_attack_20261128_124445.pcap | 18 MB | Google Drive |
| Traffic_Analysis_Summary.json | 37 MB | Google Drive |
| tshark_connections.csv | 36 MB | Google Drive |

## 8. Evidence Integrity

All collected evidence was hashed with SHA-256 for chain-of-custody purposes:

- Reconnaissance: [`01_RECONNAISSANCE/07_Integrity/SHA256_Manifest.txt`](01_RECONNAISSANCE/07_Integrity/SHA256_Manifest.txt)
- Metasploitable2: [`03_METASPLOITABLE2_ATTACK/.../07_INTEGRITY/sha256_manifest.txt`](03_METASPLOITABLE2_ATTACK/metasploitable2_40attacks/run_20261129_152757/COLLECTED_EVIDENCE/07_INTEGRITY/sha256_manifest.txt)

## 9. VM Snapshots

| Snapshot | Timing | VMs |
|---|---|---|
| Clean-Baseline | Before any scanning/attack activity | All four |
| Post-Recon-Baseline | After the 8-module reconnaissance script completed | All four |
| Post-Incident | After the full attack chain simulation | All four |

## 10. Technical Execution Log

A full technical breakdown of every command, script modification, directory
restructuring step, Git/GitHub setup, and Google Drive upload process is
documented in [`00_DOCUMENTATION/TECHNICAL_WORK_LOG.md`](00_DOCUMENTATION/TECHNICAL_WORK_LOG.md).

## 11. Team

- **Member 1** — Lab Environment & Incident Simulation *(this repository)*
- **Member 2** — Host-Based Digital Forensics *(separate deliverable)*
- **Member 3** — Network Forensics & Traffic Analysis *(separate deliverable)*
- **Member 4** — Evidence Integrity, Timeline & Incident Investigation *(separate deliverable)*

## 12. Ethical Statement

All attacks in this project were performed inside an isolated lab environment
(VMware Host-Only network, no internet access) against intentionally vulnerable
systems (Metasploitable2) and a purpose-built target (Ubuntu1) configured by
the team for this exercise only. No external or production systems were
targeted. This work is part of an authorized university course project
(CET332, Fall 2026) and is not to be reproduced outside a similarly isolated
and authorized environment.
