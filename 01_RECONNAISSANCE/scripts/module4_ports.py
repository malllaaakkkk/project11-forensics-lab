#!/usr/bin/env python3
"""
Module 4: Port, Service & OS Enumeration
Professional Reconnaissance Framework
"""

import subprocess
import csv
import json
import socket
import os
import xml.etree.ElementTree as ET
from datetime import datetime

OUTPUT_DIR = "03_Port_Service_Analysis"

TARGETS = [
    {"ip": "192.168.153.136", "name": "Metasploitable2"},
    {"ip": "192.168.153.137", "name": "Ubuntu1"},
    {"ip": "192.168.153.135", "name": "Ubuntu2"},
]


# ============================================================
# 1. Full Nmap scan: all ports + service/version detection + OS detection
#    (combined in one command since nmap handles all three efficiently together)
# ============================================================
def run_nmap_full_scan(target_ip, output_dir=OUTPUT_DIR):
    os.makedirs(output_dir, exist_ok=True)
    xml_output = os.path.join(output_dir, f"nmap_{target_ip}.xml")

    try:
        # -sV: version detection | -O: OS detection | -p-: all ports | -T4: reasonable speed
        result = subprocess.run(
            ["sudo", "nmap", "-sV", "-O", "-p-", "-T4", "--osscan-guess",
             "-oX", xml_output, target_ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=600  # 10-minute cap per host (full port scan takes time)
        )

        if not os.path.exists(xml_output):
            return {"status": "ERROR", "details": "Nmap did not produce output file", "ip": target_ip}

        return {"status": "OK", "xml_file": xml_output, "ip": target_ip}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "Nmap scan timed out", "ip": target_ip}
    except Exception as e:
        return {"status": "ERROR", "details": str(e), "ip": target_ip}


# ============================================================
# 2. Limited UDP scan (top 20 ports only, since full UDP scanning is very slow)
# ============================================================
def run_nmap_udp_scan(target_ip, output_dir=OUTPUT_DIR):
    xml_output = os.path.join(output_dir, f"nmap_udp_{target_ip}.xml")

    try:
        result = subprocess.run(
            ["sudo", "nmap", "-sU", "--top-ports", "20", "-T4",
             "-oX", xml_output, target_ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180
        )
        return {"status": "OK", "xml_file": xml_output, "ip": target_ip}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "UDP scan timed out", "ip": target_ip}
    except Exception as e:
        return {"status": "ERROR", "details": str(e), "ip": target_ip}


# ============================================================
# 3. Parse Nmap's XML output and extract useful information
# ============================================================
def parse_nmap_xml(xml_file, target_name, protocol="tcp"):
    ports_data = []
    os_data = {"os_matches": [], "accuracy": "N/A"}

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()

        for host in root.findall("host"):
            # --- Extract port data ---
            ports_elem = host.find("ports")
            if ports_elem is not None:
                for port in ports_elem.findall("port"):
                    port_id = port.get("portid")
                    proto = port.get("protocol")
                    state_elem = port.find("state")
                    state = state_elem.get("state") if state_elem is not None else "unknown"

                    service_elem = port.find("service")
                    service_name = service_elem.get("name") if service_elem is not None else "unknown"
                    product = service_elem.get("product", "") if service_elem is not None else ""
                    version = service_elem.get("version", "") if service_elem is not None else ""

                    ports_data.append({
                        "target": target_name,
                        "port": port_id,
                        "protocol": proto,
                        "state": state,
                        "service": service_name,
                        "product": product,
                        "version": version
                    })

            # --- Extract OS detection data ---
            os_elem = host.find("os")
            if os_elem is not None:
                for osmatch in os_elem.findall("osmatch"):
                    os_data["os_matches"].append({
                        "name": osmatch.get("name"),
                        "accuracy": osmatch.get("accuracy")
                    })

        return {"ports": ports_data, "os_info": os_data}

    except ET.ParseError as e:
        return {"ports": [], "os_info": {"error": f"XML parse error: {str(e)}"}}
    except FileNotFoundError:
        return {"ports": [], "os_info": {"error": "XML file not found"}}


# ============================================================
# 4. Manual banner grabbing (direct socket connection, extra confirmation)
# ============================================================
def grab_banner(target_ip, port, timeout=2):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((target_ip, int(port)))
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner if banner else "No banner received"
    except Exception:
        return "N/A"


# ============================================================
# 5. Save results to CSV / JSON
# ============================================================
def save_ports_csv(all_ports_data, output_dir=OUTPUT_DIR):
    csv_path = os.path.join(output_dir, "TCP_Ports.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Target", "Port", "Protocol", "State", "Service", "Product", "Version", "Banner"])
        for row in all_ports_data:
            writer.writerow([
                row["target"], row["port"], row["protocol"], row["state"],
                row["service"], row["product"], row["version"], row.get("banner", "N/A")
            ])
    return csv_path


def save_os_detection_json(all_os_data, output_dir=OUTPUT_DIR):
    json_path = os.path.join(output_dir, "OS_Detection.json")
    with open(json_path, "w") as f:
        json.dump(all_os_data, f, indent=4)
    return json_path


# ============================================================
# MAIN — run all steps in order for each target
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 4: PORT, SERVICE & OS ENUMERATION")
    print("=" * 60)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    all_ports_data = []
    all_os_data = {}

    for target in TARGETS:
        ip = target["ip"]
        name = target["name"]

        print(f"\n[*] Scanning {name} ({ip}) — this may take a few minutes...")

        # --- Full TCP scan ---
        tcp_result = run_nmap_full_scan(ip)
        if tcp_result["status"] == "OK":
            parsed = parse_nmap_xml(tcp_result["xml_file"], name, "tcp")
            print(f"    [TCP] Found {len(parsed['ports'])} ports")

            # Extra banner grab for each open port
            for port_entry in parsed["ports"]:
                if port_entry["state"] == "open":
                    banner = grab_banner(ip, port_entry["port"])
                    port_entry["banner"] = banner
                else:
                    port_entry["banner"] = "N/A"

            all_ports_data.extend(parsed["ports"])
            all_os_data[name] = parsed["os_info"]

            open_ports = [p["port"] for p in parsed["ports"] if p["state"] == "open"]
            print(f"    [TCP] Open ports: {open_ports}")

            if parsed["os_info"]["os_matches"]:
                best_match = parsed["os_info"]["os_matches"][0]
                print(f"    [OS] Best guess: {best_match['name']} ({best_match['accuracy']}% accuracy)")
            else:
                print(f"    [OS] No OS match found")
        else:
            print(f"    [!] TCP Scan ERROR: {tcp_result['details']}")

        # --- Limited UDP scan ---
        print(f"[*] Running limited UDP scan on {name}...")
        udp_result = run_nmap_udp_scan(ip)
        if udp_result["status"] == "OK":
            udp_parsed = parse_nmap_xml(udp_result["xml_file"], name, "udp")
            for port_entry in udp_parsed["ports"]:
                port_entry["banner"] = "N/A"  # UDP banner grabbing is more complex, we rely on nmap's result only
            all_ports_data.extend(udp_parsed["ports"])
            open_udp = [p["port"] for p in udp_parsed["ports"] if p["state"] in ["open", "open|filtered"]]
            print(f"    [UDP] Open/Filtered ports: {open_udp}")
        else:
            print(f"    [!] UDP Scan ERROR: {udp_result['details']}")

    # --- Save all results ---
    csv_path = save_ports_csv(all_ports_data)
    json_path = save_os_detection_json(all_os_data)

    print(f"\n[+] Ports data saved to: {csv_path}")
    print(f"[+] OS detection data saved to: {json_path}")
    print("=" * 60)

    return {"ports": all_ports_data, "os_info": all_os_data}


if __name__ == "__main__":
    main()
