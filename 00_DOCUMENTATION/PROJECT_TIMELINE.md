# Project Timeline — Member 1

## Phase 1: Lab Environment Setup
- **Date:** 2026-11-27 / 2026-11-28
- **Tasks:** VMware Host-Only network, 4 VMs (Kali, Metasploitable2, Ubuntu1, Ubuntu2)
- **Snapshots:** Clean-Baseline

## Phase 2: Reconnaissance Framework
- **Date:** 2026-11-28
- **Duration:** ~2 hours
- **Scripts:** module1-8.py
- **Output:** 23 files (PCAPs, nmap XMLs, JSON, CSV, reports)
- **Key findings:**
  - Metasploitable2: 31 open ports, CRITICAL risk
  - Ubuntu1: 2 open ports, LOW risk
  - Ubuntu2: 0 open ports, INFO

## Phase 3: Ubuntu1 Attack
- **Date:** 2026-11-28
- **Script:** attack_ubuntu1.py
- **Output:** ground_truth_log.csv + ubuntu1_attack_*.pcap (18 MB)
- **Snapshots:** Post-Recon-Baseline

## Phase 4: Metasploitable2 40-Attack
- **Date:** 2026-11-29
- **Start:** 15:27:57
- **End:** 16:03:56
- **Duration:** 32.6 minutes
- **Script:** member1_metasploitable2_40attacks.py
- **Attempts:** 40
  - 12 exploits (10 sessions)
  - 12 brute force (2 success)
  - 10 post-exploit (0 real — sessions lost)
  - 6 privesc/changes (0 real — sessions lost)
- **PCAP:** 26,000 packets, 5.9 MB
- **Snapshots:** Post-40-Attacks

## Phase 5: Documentation & GitHub
- **Date:** 2026-11-29
- **Tasks:** Organize repo, create README, .gitignore, timeline
- **Status:** In progress
