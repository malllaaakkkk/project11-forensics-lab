#!/usr/bin/env python3
"""
Module 6: Network Traffic Analysis
Professional Reconnaissance Framework
"""

import subprocess
import json
import os
import signal

CAPTURE_DIR = "01_Network_Capture"
OUTPUT_DIR = "06_Traffic_Analysis"


# ============================================================
# 1. Stop the running tcpdump capture safely (using the saved PID)
# ============================================================
def stop_capture(capture_dir=CAPTURE_DIR):
    metadata_file = os.path.join(capture_dir, "capture_metadata.json")

    if not os.path.exists(metadata_file):
        return {"status": "ERROR", "details": "capture_metadata.json not found"}

    with open(metadata_file) as f:
        metadata = json.load(f)

    pid = metadata.get("pid")

    try:
        os.kill(pid, signal.SIGTERM)
        return {"status": "OK", "pcap_file": metadata["pcap_file"], "stopped_pid": pid}
    except ProcessLookupError:
        # The process may have already stopped earlier — not a problem, continue
        return {"status": "ALREADY_STOPPED", "pcap_file": metadata["pcap_file"]}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 2. Extract TCP conversations summary using TShark
# ============================================================
def extract_connections(pcap_file, output_dir=OUTPUT_DIR):
    csv_path = os.path.join(output_dir, "tshark_connections.csv")

    try:
        # -z conv,tcp: prints a summary of every TCP conversation (IP:Port <-> IP:Port)
        result = subprocess.run(
            ["tshark", "-r", pcap_file, "-q", "-z", "conv,tcp"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120
        )

        with open(csv_path, "w") as f:
            f.write(result.stdout)

        return {"status": "OK", "file": csv_path, "raw": result.stdout}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "tshark conversation extraction timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 3. Extract DNS traffic
# ============================================================
def extract_dns_traffic(pcap_file, output_dir=OUTPUT_DIR):
    csv_path = os.path.join(output_dir, "dns_traffic.csv")

    try:
        result = subprocess.run(
            ["tshark", "-r", pcap_file, "-Y", "dns", "-T", "fields",
             "-e", "frame.time", "-e", "ip.src", "-e", "ip.dst", "-e", "dns.qry.name"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )

        with open(csv_path, "w") as f:
            f.write("time,src_ip,dst_ip,query\n")
            f.write(result.stdout)

        line_count = len(result.stdout.splitlines())
        return {"status": "OK", "file": csv_path, "entries_found": line_count}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "DNS extraction timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 4. Extract HTTP metadata
# ============================================================
def extract_http_metadata(pcap_file, output_dir=OUTPUT_DIR):
    csv_path = os.path.join(output_dir, "http_metadata.csv")

    try:
        result = subprocess.run(
            ["tshark", "-r", pcap_file, "-Y", "http.request", "-T", "fields",
             "-e", "frame.time", "-e", "ip.src", "-e", "ip.dst",
             "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )

        with open(csv_path, "w") as f:
            f.write("time,src_ip,dst_ip,method,host,uri\n")
            f.write(result.stdout)

        line_count = len(result.stdout.splitlines())
        return {"status": "OK", "file": csv_path, "entries_found": line_count}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "HTTP extraction timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 5. Extract SSH connection metadata (metadata only — SSH payload is encrypted)
# ============================================================
def extract_ssh_metadata(pcap_file, output_dir=OUTPUT_DIR):
    csv_path = os.path.join(output_dir, "ssh_metadata.csv")

    try:
        result = subprocess.run(
            ["tshark", "-r", pcap_file, "-Y", "ssh", "-T", "fields",
             "-e", "frame.time", "-e", "ip.src", "-e", "ip.dst",
             "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "ssh.protocol"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )

        with open(csv_path, "w") as f:
            f.write("time,src_ip,dst_ip,src_port,dst_port,ssh_protocol_version\n")
            f.write(result.stdout)

        line_count = len(result.stdout.splitlines())
        return {"status": "OK", "file": csv_path, "entries_found": line_count}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "SSH extraction timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 6. Protocol hierarchy statistics (overall traffic composition)
# ============================================================
def extract_protocol_stats(pcap_file, output_dir=OUTPUT_DIR):
    txt_path = os.path.join(output_dir, "protocol_statistics.txt")

    try:
        result = subprocess.run(
            ["tshark", "-r", pcap_file, "-q", "-z", "io,phs"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )

        with open(txt_path, "w") as f:
            f.write(result.stdout)

        return {"status": "OK", "file": txt_path}

    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "Protocol stats extraction timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# MAIN — run all steps in order
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 6: NETWORK TRAFFIC ANALYSIS")
    print("=" * 60)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # --- Step 1: Stop the capture ---
    print("\n[*] Stopping active network capture...")
    stop_result = stop_capture()
    print(f"    Status: {stop_result['status']}")

    if "pcap_file" not in stop_result:
        print("[!] No PCAP file reference found. Aborting Module 6.")
        return {"status": "ERROR", "details": "No PCAP file available for analysis"}

    pcap_file = stop_result["pcap_file"]

    if not os.path.exists(pcap_file):
        print(f"[!] PCAP file not found at: {pcap_file}")
        return {"status": "ERROR", "details": "PCAP file missing"}

    print(f"    PCAP file to analyze: {pcap_file}")
    print(f"    File size: {os.path.getsize(pcap_file)} bytes")

    # --- Step 2: Run all TShark extractions ---
    results = {}

    print("\n[*] Extracting TCP conversations...")
    results["connections"] = extract_connections(pcap_file)
    print(f"    Status: {results['connections']['status']}")

    print("\n[*] Extracting DNS traffic...")
    results["dns"] = extract_dns_traffic(pcap_file)
    print(f"    Status: {results['dns']['status']} - Entries: {results['dns'].get('entries_found', 'N/A')}")

    print("\n[*] Extracting HTTP metadata...")
    results["http"] = extract_http_metadata(pcap_file)
    print(f"    Status: {results['http']['status']} - Entries: {results['http'].get('entries_found', 'N/A')}")

    print("\n[*] Extracting SSH metadata...")
    results["ssh"] = extract_ssh_metadata(pcap_file)
    print(f"    Status: {results['ssh']['status']} - Entries: {results['ssh'].get('entries_found', 'N/A')}")

    print("\n[*] Extracting protocol hierarchy statistics...")
    results["protocol_stats"] = extract_protocol_stats(pcap_file)
    print(f"    Status: {results['protocol_stats']['status']}")

    # --- Save summary ---
    summary_path = os.path.join(OUTPUT_DIR, "Traffic_Analysis_Summary.json")
    with open(summary_path, "w") as f:
        json.dump(results, f, indent=4)

    print(f"\n[+] Full traffic analysis summary saved to: {summary_path}")
    print("=" * 60)

    return results


if __name__ == "__main__":
    main()
