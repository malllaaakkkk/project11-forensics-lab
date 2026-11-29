# Incident Description — Simulated Cyber Attack

## Overview
This document describes a simulated cyber-attack scenario executed within an
isolated lab environment for the purposes of digital forensics and incident
response training (CET332 Project 11).

## Scenario Summary
An internal network consisting of three hosts (Metasploitable2, Ubuntu1,
Ubuntu2) was targeted by a simulated attacker operating from a Kali Linux
machine. The attack chain follows standard Cyber Kill Chain phases:
Reconnaissance, Initial Access/Exploitation, Privilege Escalation,
Persistence & Lateral Movement, and Actions on Objectives (Exfiltration
and Anti-Forensics).

## Affected Systems
| System | IP Address | Role |
|---|---|---|
| Kali Linux | 192.168.153.129 | Attacker machine |
| Metasploitable2 | 192.168.153.136 | Primary target (intentionally vulnerable) |
| Ubuntu1 | 192.168.153.137 | Secondary target (SSH-based attack chain) |
| Ubuntu2 | 192.168.153.135 | Baseline/normal traffic generator |

## Attack Type
The simulated activity combines multiple well-known exploitation techniques
including service-based exploitation (FTP backdoor, Samba RCE, legacy
services), SSH brute-force attacks, privilege escalation via misconfigurations,
persistence mechanisms (cron jobs, backdoor accounts), lateral movement,
data exfiltration, and anti-forensic log tampering.

## Normal vs. Suspicious Activity
- **Normal activity**: baseline reconnaissance scan (documented separately),
  legitimate SSH logins, standard web browsing traffic.
- **Suspicious activity**: port scanning, brute-force attempts, exploitation
  of known vulnerabilities, unauthorized account creation, unauthorized file
  modification, data exfiltration, and log tampering.

## Ground Truth Logging
All attack steps are logged with precise timestamps in a dedicated Ground
Truth log (`ground-truth-log.csv`), recording: time, source, target,
activity description, classification (normal/suspicious), and expected
evidence artifacts. This log serves as the authoritative timeline for
correlation during the forensic investigation phase.

## Pre-Attack Baseline
A full reconnaissance and environment baseline was captured prior to the
attack simulation (see `01-lab-simulation/recon-results/`), including host
discovery, port/service enumeration, and an initial `Post-Recon-Baseline`
VM snapshot for all four lab machines.
