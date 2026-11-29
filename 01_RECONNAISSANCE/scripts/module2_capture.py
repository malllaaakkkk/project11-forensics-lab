#!/usr/bin/env python3
"""
Module 2: Automatic Network Capture
Professional Reconnaissance Framework
"""

import subprocess
import json
import time
import os
from datetime import datetime

CAPTURE_DIR = "01_Network_Capture"
INTERFACE = "eth0"


def start_capture(interface=INTERFACE, output_dir=CAPTURE_DIR):
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    pcap_filename = os.path.join(output_dir, f"baseline_recon_{timestamp}.pcap")

    capture_start_time = datetime.now().isoformat()

    try:
        process = subprocess.Popen(
            ["tcpdump", "-i", interface, "-w", pcap_filename, "-U"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        time.sleep(1)

        if process.poll() is not None:
            return {
                "status": "ERROR",
                "details": "tcpdump exited immediately. Check permissions or interface name."
            }

        capture_metadata = {
            "status": "RUNNING",
            "pid": process.pid,
            "interface": interface,
            "pcap_file": pcap_filename,
            "capture_start_time": capture_start_time
        }

        metadata_file = os.path.join(output_dir, "capture_metadata.json")
        with open(metadata_file, "w") as f:
            json.dump(capture_metadata, f, indent=4)

        return capture_metadata

    except FileNotFoundError:
        return {"status": "ERROR", "details": "tcpdump not found on system"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def main():
    print("=" * 60)
    print("   MODULE 2: AUTOMATIC NETWORK CAPTURE")
    print("=" * 60)

    result = start_capture()

    if result["status"] == "RUNNING":
        print(f"\n[+] Capture started successfully!")
        print(f"    PID: {result['pid']}")
        print(f"    Interface: {result['interface']}")
        print(f"    Output file: {result['pcap_file']}")
        print(f"    Start time: {result['capture_start_time']}")
        print(f"\n[*] Capture will continue running in the background.")
        print(f"[*] To stop it manually: sudo kill {result['pid']}")
    else:
        print(f"\n[!] ERROR: {result['details']}")

    print("=" * 60)
    return result


if __name__ == "__main__":
    main()
