#!/usr/bin/env python3
"""
Module 7: Security Assessment & Correlation
Professional Reconnaissance Framework
"""

import csv
import json
import os

PORTS_CSV = "03_Port_Service_Analysis/TCP_Ports.csv"
WEB_ANALYSIS_JSON = "04_Application_Enumeration/Web_Analysis.json"
OUTPUT_DIR = "05_Security_Assessment"

# Known high-risk services/configurations — a simple, explainable rule set
# (not a full vulnerability scanner; this documents the logic clearly)
HIGH_RISK_SERVICES = {
    "ftp": "FTP service exposed — often allows anonymous login or weak credentials",
    "telnet": "Telnet is an unencrypted remote access protocol — credentials are sent in plaintext",
    "rlogin": "rlogin relies on host-based trust and is considered legacy/insecure",
    "exec": "rexec/rsh-style service — legacy remote execution, often insecure",
    "shell": "rsh-style service — legacy remote execution, often insecure",
    "vsftpd": "Known to have a backdoor vulnerability in version 2.3.4",
}

MEDIUM_RISK_SERVICES = {
    "smb": "SMB file sharing — common target for lateral movement and known exploits",
    "netbios-ssn": "NetBIOS session service — often paired with SMB-related risks",
    "mysql": "Database service exposed — should not be reachable from untrusted networks",
    "postgresql": "Database service exposed — should not be reachable from untrusted networks",
    "java-rmi": "Java RMI registry — known remote code execution vector in misconfigured setups",
    "irc": "IRC service — historically associated with backdoored builds (e.g. UnrealIRCd)",
}


# ============================================================
# 1. Load port data collected in Module 4
# ============================================================
def load_ports_data(csv_path=PORTS_CSV):
    ports = []
    if not os.path.exists(csv_path):
        return ports

    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ports.append(row)
    return ports


# ============================================================
# 2. Load web findings from Module 5 (to pull in missing-header / outdated-software hints)
# ============================================================
def load_web_data(json_path=WEB_ANALYSIS_JSON):
    if not os.path.exists(json_path):
        return {}
    with open(json_path) as f:
        return json.load(f)


# ============================================================
# 3. Evaluate risk per open port using the simple rule set above
# ============================================================
def evaluate_port_risk(port_entry):
    service = port_entry.get("Service", "").lower()
    product = port_entry.get("Product", "").lower()
    state = port_entry.get("State", "")

    if state != "open":
        return None  # only open ports represent exposure

    # Check product name first (more specific), then service name
    for key, reason in HIGH_RISK_SERVICES.items():
        if key in service or key in product:
            return {"level": "HIGH", "reason": reason}

    for key, reason in MEDIUM_RISK_SERVICES.items():
        if key in service or key in product:
            return {"level": "MEDIUM", "reason": reason}

    return {"level": "LOW", "reason": "Open port with no known high-risk service signature identified"}


# ============================================================
# 4. Build findings list grouped by target
# ============================================================
def build_findings(ports_data, web_data):
    findings_by_target = {}

    for port_entry in ports_data:
        target = port_entry.get("Target")
        if target not in findings_by_target:
            findings_by_target[target] = {
                "open_ports_count": 0,
                "findings": []
            }

        risk = evaluate_port_risk(port_entry)
        if risk is None:
            continue  # closed/filtered ports are not counted as exposure

        findings_by_target[target]["open_ports_count"] += 1
        findings_by_target[target]["findings"].append({
            "port": port_entry.get("Port"),
            "protocol": port_entry.get("Protocol"),
            "service": port_entry.get("Service"),
            "product": port_entry.get("Product"),
            "version": port_entry.get("Version"),
            "risk_level": risk["level"],
            "reason": risk["reason"],
            "evidence_source": "Nmap service/version scan (Module 4)"
        })

    # Add a web-layer finding per target that has web analysis data (missing security headers etc.)
    for target, data in web_data.items():
        if target not in findings_by_target:
            findings_by_target[target] = {"open_ports_count": 0, "findings": []}

        if isinstance(data, dict) and data.get("status") != "SKIPPED":
            nikto_data = data.get("nikto", {})
            if nikto_data.get("status") == "OK" and "X-Frame-Options" in nikto_data.get("output", ""):
                findings_by_target[target]["findings"].append({
                    "port": data.get("port"),
                    "protocol": "tcp",
                    "service": "http",
                    "product": "N/A",
                    "version": "N/A",
                    "risk_level": "LOW",
                    "reason": "Missing security headers (X-Frame-Options / X-Content-Type-Options) detected by Nikto",
                    "evidence_source": "Nikto web scan (Module 5)"
                })

    return findings_by_target


# ============================================================
# 5. Calculate an overall risk level per target based on its findings
# ============================================================
def calculate_overall_risk(findings_list):
    levels = [f["risk_level"] for f in findings_list]

    if "HIGH" in levels:
        # More than one HIGH finding escalates to CRITICAL
        if levels.count("HIGH") > 1:
            return "CRITICAL"
        return "HIGH"
    elif "MEDIUM" in levels:
        return "MEDIUM"
    elif "LOW" in levels:
        return "LOW"
    else:
        return "INFO"  # no open ports / no findings at all


# ============================================================
# 6. Save results
# ============================================================
def save_findings_json(findings_by_target, output_dir=OUTPUT_DIR):
    path = os.path.join(output_dir, "Findings.json")
    with open(path, "w") as f:
        json.dump(findings_by_target, f, indent=4)
    return path


def save_risk_assessment_csv(risk_summary, output_dir=OUTPUT_DIR):
    path = os.path.join(output_dir, "Risk_Assessment.csv")
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Target", "Open Ports Count", "Total Findings", "Overall Risk Level"])
        for target, data in risk_summary.items():
            writer.writerow([target, data["open_ports_count"], len(data["findings"]), data["overall_risk"]])
    return path


# ============================================================
# MAIN
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 7: SECURITY ASSESSMENT & CORRELATION")
    print("=" * 60)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print("\n[*] Loading data from previous modules...")
    ports_data = load_ports_data()
    web_data = load_web_data()
    print(f"    Loaded {len(ports_data)} port entries")
    print(f"    Loaded web analysis for {len(web_data)} target(s)")

    print("\n[*] Correlating findings and assessing risk...")
    findings_by_target = build_findings(ports_data, web_data)

    for target, data in findings_by_target.items():
        data["overall_risk"] = calculate_overall_risk(data["findings"])
        print(f"\n    Target: {target}")
        print(f"      Open ports: {data['open_ports_count']}")
        print(f"      Total findings: {len(data['findings'])}")
        print(f"      Overall Risk Level: {data['overall_risk']}")
        high_findings = [f for f in data["findings"] if f["risk_level"] in ("HIGH", "MEDIUM")]
        for f in high_findings:
            print(f"        - [{f['risk_level']}] Port {f['port']}/{f['protocol']} ({f['service']}): {f['reason']}")

    json_path = save_findings_json(findings_by_target)
    csv_path = save_risk_assessment_csv(findings_by_target)

    print(f"\n[+] Findings saved to: {json_path}")
    print(f"[+] Risk assessment summary saved to: {csv_path}")
    print("=" * 60)

    return findings_by_target


if __name__ == "__main__":
    main()
