#!/usr/bin/env python3
"""
Module 1: Environment & Scope Validation
Professional Reconnaissance Framework
"""

import subprocess
import socket
import json
import psutil
import ipaddress
import sys
from datetime import datetime

# ============================================================
# CONFIGURATION — هنا بنحدد النطاق المسموح بيه (Scope)
# ============================================================
ALLOWED_SCOPE = "192.168.153.0/24"

TARGETS = [
    {"ip": "192.168.153.136", "name": "Metasploitable2"},
    {"ip": "192.168.153.137", "name": "Ubuntu1"},
    {"ip": "192.168.153.135", "name": "Ubuntu2"},
]

REQUIRED_TOOLS = [
    "nmap", "masscan", "arp-scan", "netdiscover", "nikto",
    "gobuster", "whatweb", "dnsrecon", "dnsenum", "sslscan",
    "testssl.sh", "tcpdump", "tshark", "lynis", "curl", "httpx"
]

OUTPUT_FILE = "Environment_Report.json"


# ============================================================
# 1. التأكد إننا شغالين على Kali
# ============================================================
def check_os():
    try:
        with open("/etc/os-release") as f:
            content = f.read().lower()
            if "kali" in content:
                return {"status": "OK", "details": "Running on Kali Linux"}
            else:
                return {"status": "WARNING", "details": "Not running on Kali Linux"}
    except FileNotFoundError:
        return {"status": "ERROR", "details": "/etc/os-release not found — cannot verify OS"}


# ============================================================
# 2. اكتشاف الـ Network Interface تلقائيًا + IP بتاعه
# ============================================================
def detect_interface_and_ip():
    interfaces_info = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()

        for iface, addr_list in addrs.items():
            if iface == "lo":
                continue  # نتجاهل الـ loopback
            if iface in stats and not stats[iface].isup:
                continue  # نتجاهل أي interface مطفي

            for addr in addr_list:
                if addr.family == socket.AF_INET:
                    interfaces_info.append({
                        "interface": iface,
                        "ip": addr.address,
                        "netmask": addr.netmask
                    })

        if not interfaces_info:
            return {"status": "ERROR", "details": "No active network interface found"}

        return {"status": "OK", "interfaces": interfaces_info}

    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 3. التأكد من وجود كل الأدوات المطلوبة
# ============================================================
def check_tools():
    results = {}
    for tool in REQUIRED_TOOLS:
        found = subprocess.run(
            ["which", tool],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        if found.returncode == 0:
            results[tool] = {"status": "FOUND", "path": found.stdout.strip()}
        else:
            results[tool] = {"status": "MISSING", "path": None}
    return results


# ============================================================
# 4. التأكد إن الـ Targets داخل النطاق المسموح (Scope)
# ============================================================
def validate_scope():
    network = ipaddress.ip_network(ALLOWED_SCOPE, strict=False)
    results = []

    for target in TARGETS:
        ip_obj = ipaddress.ip_address(target["ip"])
        in_scope = ip_obj in network
        results.append({
            "name": target["name"],
            "ip": target["ip"],
            "in_scope": in_scope
        })

    all_in_scope = all(r["in_scope"] for r in results)
    return {
        "allowed_scope": ALLOWED_SCOPE,
        "targets": results,
        "all_targets_valid": all_in_scope
    }


# ============================================================
# MAIN — تجميع كل النتائج وحفظها
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 1: ENVIRONMENT & SCOPE VALIDATION")
    print("=" * 60)

    report = {
        "timestamp": datetime.now().isoformat(),
        "os_check": check_os(),
        "network_interfaces": detect_interface_and_ip(),
        "tools_check": check_tools(),
        "scope_validation": validate_scope()
    }

    # --- طباعة ملخص سريع على الشاشة ---
    print(f"\n[*] OS Check: {report['os_check']['status']} - {report['os_check']['details']}")

    print(f"\n[*] Network Interfaces Detected:")
    if report["network_interfaces"]["status"] == "OK":
        for iface in report["network_interfaces"]["interfaces"]:
            print(f"    - {iface['interface']}: {iface['ip']}")
    else:
        print(f"    ERROR: {report['network_interfaces']['details']}")

    print(f"\n[*] Tools Check:")
    missing_tools = [t for t, r in report["tools_check"].items() if r["status"] == "MISSING"]
    if missing_tools:
        print(f"    MISSING TOOLS: {missing_tools}")
    else:
        print(f"    All {len(REQUIRED_TOOLS)} tools found.")

    print(f"\n[*] Scope Validation:")
    for t in report["scope_validation"]["targets"]:
        status = "✓ IN SCOPE" if t["in_scope"] else "✗ OUT OF SCOPE"
        print(f"    - {t['name']} ({t['ip']}): {status}")

    if not report["scope_validation"]["all_targets_valid"]:
        print("\n[!] ERROR: One or more targets are OUT OF SCOPE. Aborting for safety.")
        sys.exit(1)

    # --- حفظ التقرير كـ JSON ---
    with open(OUTPUT_FILE, "w") as f:
        json.dump(report, f, indent=4)

    print(f"\n[+] Environment report saved to: {OUTPUT_FILE}")
    print("=" * 60)

    return report


if __name__ == "__main__":
    main()
