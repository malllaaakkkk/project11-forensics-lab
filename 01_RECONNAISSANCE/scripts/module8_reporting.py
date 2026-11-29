#!/usr/bin/env python3
"""
Module 8: Evidence Integrity & Reporting
Professional Reconnaissance Framework
"""

import hashlib
import json
import os
import csv
from datetime import datetime

OUTPUT_DIR = "07_Integrity"
REPORT_DIR = "."  # final reports saved at project root

# All directories produced by previous modules
DIRECTORIES_TO_HASH = [
    "01_Network_Capture",
    "02_Network_Discovery",
    "03_Port_Service_Analysis",
    "04_Application_Enumeration",
    "05_Security_Assessment",
    "06_Traffic_Analysis",
]


# ============================================================
# 1. Calculate SHA-256 for a single file
# ============================================================
def calculate_sha256(file_path):
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception as e:
        return f"ERROR: {str(e)}"


# ============================================================
# 2. Walk through all output directories and hash every file
# ============================================================
def build_integrity_manifest(directories=DIRECTORIES_TO_HASH):
    manifest = []

    for directory in directories:
        if not os.path.exists(directory):
            continue
        for root, _, files in os.walk(directory):
            for filename in files:
                full_path = os.path.join(root, filename)
                file_hash = calculate_sha256(full_path)
                file_size = os.path.getsize(full_path)
                manifest.append({
                    "file_path": full_path,
                    "sha256": file_hash,
                    "size_bytes": file_size,
                    "hashed_at": datetime.now().isoformat()
                })

    return manifest


# ============================================================
# 3. Save the manifest as plain text (standard evidence format)
# ============================================================
def save_manifest_txt(manifest, output_dir=OUTPUT_DIR):
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "SHA256_Manifest.txt")

    with open(path, "w") as f:
        f.write("SHA-256 Evidence Integrity Manifest\n")
        f.write(f"Generated: {datetime.now().isoformat()}\n")
        f.write("=" * 80 + "\n\n")
        for entry in manifest:
            f.write(f"{entry['sha256']}  {entry['file_path']}  ({entry['size_bytes']} bytes)\n")

    return path


# ============================================================
# 4. Load data from all previous modules (for the report)
# ============================================================
def load_json(path):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {}


def load_csv(path):
    rows = []
    if os.path.exists(path):
        with open(path, newline="") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
    return rows


def gather_all_data():
    return {
        "environment": load_json("Environment_Report.json"),
        "hosts": load_csv("02_Network_Discovery/Discovered_Hosts.csv"),
        "ports": load_csv("03_Port_Service_Analysis/TCP_Ports.csv"),
        "os_detection": load_json("03_Port_Service_Analysis/OS_Detection.json"),
        "web": load_json("04_Application_Enumeration/Web_Analysis.json"),
        "dns": load_json("04_Application_Enumeration/DNS_Results.json"),
        "tls": load_json("04_Application_Enumeration/TLS_Analysis.json"),
        "traffic": load_json("06_Traffic_Analysis/Traffic_Analysis_Summary.json"),
        "findings": load_json("05_Security_Assessment/Findings.json"),
        "risk": load_csv("05_Security_Assessment/Risk_Assessment.csv"),
    }


# ============================================================
# 5. Generate the full technical HTML report
# ============================================================
def generate_html_report(data, manifest):
    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Reconnaissance Technical Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; color: #222; }}
h1 {{ color: #1a1a2e; border-bottom: 3px solid #e94560; padding-bottom: 10px; }}
h2 {{ color: #16213e; margin-top: 40px; border-left: 5px solid #0f3460; padding-left: 10px; }}
table {{ border-collapse: collapse; width: 100%; margin: 15px 0; background: white; }}
th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; font-size: 13px; }}
th {{ background: #0f3460; color: white; }}
tr:nth-child(even) {{ background: #f0f0f0; }}
.critical {{ color: white; background: #c0392b; padding: 2px 8px; border-radius: 4px; }}
.high {{ color: white; background: #e67e22; padding: 2px 8px; border-radius: 4px; }}
.medium {{ color: white; background: #f1c40f; padding: 2px 8px; border-radius: 4px; }}
.low {{ color: white; background: #27ae60; padding: 2px 8px; border-radius: 4px; }}
.info {{ color: white; background: #7f8c8d; padding: 2px 8px; border-radius: 4px; }}
.note {{ background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin: 10px 0; }}
</style>
</head>
<body>

<h1>Professional Reconnaissance Framework — Technical Report</h1>
<p><strong>Generated:</strong> {datetime.now().isoformat()}</p>

<h2>01. Project Overview</h2>
<p>This report documents an authorized reconnaissance exercise performed against three lab targets
(Metasploitable2, Ubuntu1, Ubuntu2) inside an isolated VMware Host-Only network, as part of the
CET332 Digital Forensics and Incident Investigation project (Fall 2026).</p>

<h2>02. Scope</h2>
<p>Allowed scope: {data['environment'].get('scope_validation', {}).get('allowed_scope', 'N/A')}</p>
<table>
<tr><th>Target</th><th>IP</th><th>In Scope</th></tr>
"""
    for t in data['environment'].get('scope_validation', {}).get('targets', []):
        html += f"<tr><td>{t['name']}</td><td>{t['ip']}</td><td>{'Yes' if t['in_scope'] else 'No'}</td></tr>\n"

    html += """</table>

<h2>03. Host Discovery</h2>
<table>
<tr><th>IP Address</th><th>MAC Address</th><th>Vendor</th><th>Detected By</th></tr>
"""
    for h in data['hosts']:
        html += f"<tr><td>{h.get('IP Address')}</td><td>{h.get('MAC Address')}</td><td>{h.get('Vendor')}</td><td>{h.get('Detected By (Tools)')}</td></tr>\n"

    html += """</table>

<h2>04. Port Scanning &amp; Service Enumeration</h2>
<table>
<tr><th>Target</th><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Product</th><th>Version</th></tr>
"""
    open_ports = [p for p in data['ports'] if p.get('State') == 'open']
    for p in open_ports:
        html += f"<tr><td>{p.get('Target')}</td><td>{p.get('Port')}</td><td>{p.get('Protocol')}</td><td>{p.get('State')}</td><td>{p.get('Service')}</td><td>{p.get('Product')}</td><td>{p.get('Version')}</td></tr>\n"

    html += f"""</table>
<div class="note">Note: SSH (port 22) on Ubuntu1 was enabled after this scan was performed to support
the planned attack scenario. This is documented here for transparency rather than re-running the full scan.</div>

<h2>05. OS Fingerprinting</h2>
<table>
<tr><th>Target</th><th>Best OS Match</th><th>Accuracy</th></tr>
"""
    for target, os_info in data['os_detection'].items():
        matches = os_info.get('os_matches', [])
        if matches:
            html += f"<tr><td>{target}</td><td>{matches[0]['name']}</td><td>{matches[0]['accuracy']}%</td></tr>\n"
        else:
            html += f"<tr><td>{target}</td><td colspan='2'>No match found</td></tr>\n"

    html += """</table>

<h2>06. Network Traffic Analysis</h2>
<table>
<tr><th>Metric</th><th>Value</th></tr>
"""
    traffic = data['traffic']
    html += f"<tr><td>DNS Entries Captured</td><td>{traffic.get('dns', {}).get('entries_found', 'N/A')}</td></tr>\n"
    html += f"<tr><td>HTTP Requests Captured</td><td>{traffic.get('http', {}).get('entries_found', 'N/A')}</td></tr>\n"
    html += f"<tr><td>SSH Sessions Captured</td><td>{traffic.get('ssh', {}).get('entries_found', 'N/A')}</td></tr>\n"

    html += """</table>

<h2>07. Security Findings &amp; Risk Assessment</h2>
<table>
<tr><th>Target</th><th>Open Ports</th><th>Total Findings</th><th>Overall Risk</th></tr>
"""
    for r in data['risk']:
        risk_class = r.get('Overall Risk Level', 'INFO').lower()
        html += f"<tr><td>{r.get('Target')}</td><td>{r.get('Open Ports Count')}</td><td>{r.get('Total Findings')}</td><td><span class='{risk_class}'>{r.get('Overall Risk Level')}</span></td></tr>\n"

    html += """</table>

<h2>08. Detailed Findings</h2>
"""
    for target, info in data['findings'].items():
        html += f"<h3>{target} — Overall Risk: {info.get('overall_risk', 'N/A')}</h3><table>"
        html += "<tr><th>Port</th><th>Service</th><th>Risk Level</th><th>Reason</th><th>Evidence Source</th></tr>"
        for finding in info.get('findings', []):
            risk_class = finding.get('risk_level', 'LOW').lower()
            html += f"<tr><td>{finding.get('port')}</td><td>{finding.get('service')}</td><td><span class='{risk_class}'>{finding.get('risk_level')}</span></td><td>{finding.get('reason')}</td><td>{finding.get('evidence_source')}</td></tr>"
        html += "</table>"

    html += """
<h2>09. Evidence Integrity</h2>
<p>All output files were hashed using SHA-256 after collection. Full manifest available in
<code>07_Integrity/SHA256_Manifest.txt</code>.</p>
<table>
<tr><th>File</th><th>Size (bytes)</th><th>SHA-256</th></tr>
"""
    for entry in manifest:
        html += f"<tr><td>{entry['file_path']}</td><td>{entry['size_bytes']}</td><td style='font-size:10px'>{entry['sha256']}</td></tr>\n"

    html += """</table>

<h2>10. Limitations</h2>
<ul>
<li>No HTTPS/TLS services were found open on any target; TLS assessment results are limited by design.</li>
<li>No dedicated DNS server exists in the lab; DNS enumeration results are minimal.</li>
<li>SSH on Ubuntu1 was enabled after the initial port scan; see note in Section 04.</li>
<li>Risk levels are based on a documented, explainable rule set — not an exhaustive vulnerability database.</li>
</ul>

</body>
</html>
"""
    return html


# ============================================================
# 6. Generate a short executive summary (plain text, easy to convert to PDF)
# ============================================================
def generate_executive_summary(data):
    total_targets = len(data['risk'])
    total_open_ports = sum(int(r.get('Open Ports Count', 0)) for r in data['risk'])
    total_findings = sum(int(r.get('Total Findings', 0)) for r in data['risk'])
    critical_targets = [r['Target'] for r in data['risk'] if r.get('Overall Risk Level') == 'CRITICAL']

    summary = f"""RECONNAISSANCE EXECUTIVE SUMMARY
Generated: {datetime.now().isoformat()}
{"=" * 60}

Target Devices Scanned: {total_targets}
Total Open Ports Found: {total_open_ports}
Total Security Findings: {total_findings}
Critical-Risk Targets: {', '.join(critical_targets) if critical_targets else 'None'}

RISK BREAKDOWN BY TARGET:
"""
    for r in data['risk']:
        summary += f"  - {r['Target']}: {r['Overall Risk Level']} ({r['Open Ports Count']} open ports, {r['Total Findings']} findings)\n"

    summary += f"""
KEY RECOMMENDATIONS:
  - Disable or restrict legacy services (FTP, Telnet, rexec/rsh) on Metasploitable2.
  - Enforce authentication and network segmentation for exposed database services.
  - Apply missing HTTP security headers across all web services.
  - Monitor SSH access on Ubuntu1 closely given its role in the planned attack scenario.

EVIDENCE INTEGRITY:
  All collected evidence has been hashed with SHA-256. See SHA256_Manifest.txt for full details.
"""
    return summary


# ============================================================
# MAIN
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 8: EVIDENCE INTEGRITY & REPORTING")
    print("=" * 60)

    print("\n[*] Building SHA-256 integrity manifest...")
    manifest = build_integrity_manifest()
    manifest_path = save_manifest_txt(manifest)
    print(f"    Hashed {len(manifest)} files")
    print(f"    Manifest saved to: {manifest_path}")

    print("\n[*] Gathering data from all modules...")
    data = gather_all_data()

    print("\n[*] Generating full technical report...")
    html_report = generate_html_report(data, manifest)
    report_path = os.path.join(REPORT_DIR, "Full_Technical_Report.html")
    with open(report_path, "w") as f:
        f.write(html_report)
    print(f"    Report saved to: {report_path}")

    print("\n[*] Generating executive summary...")
    exec_summary = generate_executive_summary(data)
    summary_path = os.path.join(REPORT_DIR, "Executive_Summary.txt")
    with open(summary_path, "w") as f:
        f.write(exec_summary)
    print(f"    Summary saved to: {summary_path}")

    print("\n" + "=" * 60)
    print("   RECONNAISSANCE PHASE COMPLETE")
    print("=" * 60)
    print(exec_summary)

    return {"manifest": manifest, "report": report_path, "summary": summary_path}


if __name__ == "__main__":
    main()
