#!/usr/bin/env python3
"""
Module 3: Network Discovery
Professional Reconnaissance Framework
"""

import subprocess
import csv
import re
import os
from datetime import datetime

OUTPUT_DIR = "02_Network_Discovery"
NETWORK_RANGE = "192.168.153.0/24"
INTERFACE = "eth0"


# ============================================================
# 1. ARP Scan
# ============================================================
def run_arp_scan(interface=INTERFACE, network=NETWORK_RANGE):
    hosts = {}
    try:
        result = subprocess.run(
            ["sudo", "arp-scan", f"--interface={interface}", network],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60
        )

        # كل سطر نتيجة بيبقى شكله: IP    MAC    Vendor
        for line in result.stdout.splitlines():
            match = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+(.*)", line)
            if match:
                ip, mac, vendor = match.groups()
                hosts[ip] = {"ip": ip, "mac": mac, "vendor": vendor.strip(), "source": "arp-scan"}

        return {"status": "OK", "hosts": hosts, "raw_output": result.stdout}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "arp-scan timed out", "hosts": {}}
    except Exception as e:
        return {"status": "ERROR", "details": str(e), "hosts": {}}


# ============================================================
# 2. Netdiscover (Passive mode عشان أسرع ومحدد بوقت)
# ============================================================
def run_netdiscover(interface=INTERFACE, network=NETWORK_RANGE):
    hosts = {}
    try:
        # -P: print and exit (بدل الوضع التفاعلي) | -N: no style output
        result = subprocess.run(
            ["sudo", "netdiscover", "-i", interface, "-r", network, "-P", "-N"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60
        )

        for line in result.stdout.splitlines():
            match = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+\d+\s+\d+\s+(.*)", line)
            if match:
                ip, mac, vendor = match.groups()
                hosts[ip] = {"ip": ip, "mac": mac, "vendor": vendor.strip(), "source": "netdiscover"}

        return {"status": "OK", "hosts": hosts, "raw_output": result.stdout}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "netdiscover timed out", "hosts": {}}
    except Exception as e:
        return {"status": "ERROR", "details": str(e), "hosts": {}}


# ============================================================
# 3. Nmap Ping Scan (Host Discovery)
# ============================================================
def run_nmap_discovery(network=NETWORK_RANGE):
    hosts = {}
    try:
        result = subprocess.run(
            ["nmap", "-sn", network],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60
        )

        current_ip = None
        for line in result.stdout.splitlines():
            ip_match = re.search(r"Nmap scan report for (?:.*\()?(\d+\.\d+\.\d+\.\d+)\)?", line)
            mac_match = re.search(r"MAC Address: ([0-9A-F:]{17}) \((.*)\)", line)

            if ip_match:
                current_ip = ip_match.group(1)
                hosts[current_ip] = {"ip": current_ip, "mac": "N/A", "vendor": "N/A", "source": "nmap"}

            if mac_match and current_ip:
                hosts[current_ip]["mac"] = mac_match.group(1)
                hosts[current_ip]["vendor"] = mac_match.group(2)

        return {"status": "OK", "hosts": hosts, "raw_output": result.stdout}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "nmap discovery timed out", "hosts": {}}
    except Exception as e:
        return {"status": "ERROR", "details": str(e), "hosts": {}}


# ============================================================
# 4. دمج ومقارنة نتائج الأدوات التلاتة
# ============================================================
def merge_discovery_results(arp_result, netdiscover_result, nmap_result):
    merged = {}

    for source_result in [arp_result, netdiscover_result, nmap_result]:
        for ip, data in source_result.get("hosts", {}).items():
            if ip not in merged:
                merged[ip] = {
                    "ip": ip,
                    "mac": data["mac"],
                    "vendor": data["vendor"],
                    "detected_by": [data["source"]]
                }
            else:
                merged[ip]["detected_by"].append(data["source"])
                # لو mac كان N/A وجاتلنا قيمة حقيقية من أداة تانية، نحدثها
                if merged[ip]["mac"] == "N/A" and data["mac"] != "N/A":
                    merged[ip]["mac"] = data["mac"]
                    merged[ip]["vendor"] = data["vendor"]

    return merged


# ============================================================
# 5. حفظ النتائج في CSV
# ============================================================
def save_to_csv(merged_hosts, output_dir=OUTPUT_DIR):
    os.makedirs(output_dir, exist_ok=True)
    csv_path = os.path.join(output_dir, "Discovered_Hosts.csv")

    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP Address", "MAC Address", "Vendor", "Detected By (Tools)", "Discovery Status"])

        for ip, data in sorted(merged_hosts.items()):
            detected_tools = ", ".join(set(data["detected_by"]))
            writer.writerow([data["ip"], data["mac"], data["vendor"], detected_tools, "CONFIRMED"])

    return csv_path


# ============================================================
# MAIN
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 3: NETWORK DISCOVERY")
    print("=" * 60)

    print("\n[*] Running ARP Scan...")
    arp_result = run_arp_scan()
    print(f"    Status: {arp_result['status']} - Found {len(arp_result['hosts'])} hosts")

    print("\n[*] Running Netdiscover...")
    netdiscover_result = run_netdiscover()
    print(f"    Status: {netdiscover_result['status']} - Found {len(netdiscover_result['hosts'])} hosts")

    print("\n[*] Running Nmap Host Discovery...")
    nmap_result = run_nmap_discovery()
    print(f"    Status: {nmap_result['status']} - Found {len(nmap_result['hosts'])} hosts")

    print("\n[*] Merging and comparing results...")
    merged = merge_discovery_results(arp_result, netdiscover_result, nmap_result)

    csv_path = save_to_csv(merged)

    print(f"\n[+] Total unique hosts discovered: {len(merged)}")
    for ip, data in sorted(merged.items()):
        tools = ", ".join(set(data["detected_by"]))
        print(f"    - {ip} | {data['mac']} | {data['vendor']} | Detected by: {tools}")

    print(f"\n[+] Results saved to: {csv_path}")
    print("=" * 60)

    return merged


if __name__ == "__main__":
    main()
