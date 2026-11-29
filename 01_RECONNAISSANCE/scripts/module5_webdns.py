#!/usr/bin/env python3
"""
Module 5: Application & Protocol Intelligence
Professional Reconnaissance Framework
"""

import subprocess
import json
import os
from datetime import datetime

OUTPUT_DIR = "04_Application_Enumeration"

TARGETS = [
    {"ip": "192.168.153.136", "name": "Metasploitable2", "web_port": 80},
    {"ip": "192.168.153.137", "name": "Ubuntu1", "web_port": 80},
    {"ip": "192.168.153.135", "name": "Ubuntu2", "web_port": None},  # no open web port
]


# ============================================================
# 1. Web Enumeration: whatweb, nikto, gobuster, httpx
# ============================================================
def run_whatweb(target_ip, port):
    try:
        result = subprocess.run(
            ["whatweb", f"http://{target_ip}:{port}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "whatweb timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def run_nikto(target_ip, port):
    try:
        result = subprocess.run(
            ["nikto", "-h", f"http://{target_ip}:{port}", "-maxtime", "120s"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=150
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "nikto timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def run_gobuster(target_ip, port):
    wordlist = "/usr/share/wordlists/dirb/common.txt"
    try:
        result = subprocess.run(
            ["gobuster", "dir", "-u", f"http://{target_ip}:{port}",
             "-w", wordlist, "-q", "-t", "20"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120
        )
        # نستخرج بس الأسطر اللي فيها نتيجة فعلية (status code)
        found_paths = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        return {"status": "OK", "paths_found": found_paths}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "gobuster timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def run_httpx(target_ip, port):
    try:
        result = subprocess.run(
            ["httpx", "-u", f"http://{target_ip}:{port}",
             "-title", "-tech-detect", "-status-code", "-silent"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "httpx timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def run_curl_headers(target_ip, port):
    try:
        result = subprocess.run(
            ["curl", "-I", "-s", "-m", "10", f"http://{target_ip}:{port}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15
        )
        return {"status": "OK", "headers": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "curl timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 2. DNS Enumeration
# ============================================================
def run_dnsrecon(network="192.168.153.0/24"):
    try:
        result = subprocess.run(
            ["dnsrecon", "-r", network],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "dnsrecon timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def run_dnsenum(domain="localhost"):
    try:
        result = subprocess.run(
            ["dnsenum", "--noreverse", domain],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "dnsenum timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# 3. TLS Assessment (لو فيه بورت 443 مفتوح؛ هنفحصه لو موجود بس)
# ============================================================
def run_sslscan(target_ip, port=443):
    try:
        result = subprocess.run(
            ["sslscan", f"{target_ip}:{port}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "sslscan timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


def run_testssl(target_ip, port=443):
    try:
        result = subprocess.run(
            ["testssl.sh", "--quiet", f"{target_ip}:{port}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
        )
        return {"status": "OK", "output": result.stdout.strip()}
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "details": "testssl.sh timed out"}
    except Exception as e:
        return {"status": "ERROR", "details": str(e)}


# ============================================================
# MAIN
# ============================================================
def main():
    print("=" * 60)
    print("   MODULE 5: APPLICATION & PROTOCOL INTELLIGENCE")
    print("=" * 60)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    web_analysis = {}
    tls_analysis = {}

    # --- Web Enumeration على كل target عنده web port مفتوح ---
    for target in TARGETS:
        name = target["name"]
        ip = target["ip"]
        port = target["web_port"]

        if port is None:
            print(f"\n[*] Skipping web enumeration for {name} (no open web port)")
            web_analysis[name] = {"status": "SKIPPED", "reason": "No open web port detected in Module 4"}
            continue

        print(f"\n[*] Running web enumeration on {name} ({ip}:{port})...")

        whatweb_result = run_whatweb(ip, port)
        print(f"    [whatweb] {whatweb_result['status']}")

        headers_result = run_curl_headers(ip, port)
        print(f"    [curl headers] {headers_result['status']}")

        httpx_result = run_httpx(ip, port)
        print(f"    [httpx] {httpx_result['status']}")

        print(f"    [gobuster] Running directory brute-force (may take ~1-2 min)...")
        gobuster_result = run_gobuster(ip, port)
        print(f"    [gobuster] {gobuster_result['status']} - found {len(gobuster_result.get('paths_found', []))} paths")

        print(f"    [nikto] Running vulnerability scan (may take ~1-2 min)...")
        nikto_result = run_nikto(ip, port)
        print(f"    [nikto] {nikto_result['status']}")

        web_analysis[name] = {
            "ip": ip,
            "port": port,
            "whatweb": whatweb_result,
            "headers": headers_result,
            "httpx": httpx_result,
            "gobuster": gobuster_result,
            "nikto": nikto_result
        }

        # --- TLS check: نحاول بس لو حابين نتأكد مفيش HTTPS أصلاً ---
        print(f"    [TLS] Checking for HTTPS on port 443...")
        sslscan_result = run_sslscan(ip)
        tls_analysis[name] = {
            "sslscan": sslscan_result,
            "note": "No HTTPS service was found open in Module 4 port scan for most targets; this check confirms absence or captures config if present."
        }

    # --- DNS Enumeration (مرة واحدة على مستوى الشبكة، مش لكل target) ---
    print(f"\n[*] Running DNS enumeration...")
    dnsrecon_result = run_dnsrecon()
    dnsenum_result = run_dnsenum()
    dns_results = {
        "dnsrecon": dnsrecon_result,
        "dnsenum": dnsenum_result,
        "note": "No dedicated DNS server exists in this lab; results are expected to be minimal."
    }
    print(f"    [dnsrecon] {dnsrecon_result['status']}")
    print(f"    [dnsenum] {dnsenum_result['status']}")

    # --- حفظ النتائج ---
    with open(os.path.join(OUTPUT_DIR, "Web_Analysis.json"), "w") as f:
        json.dump(web_analysis, f, indent=4)

    with open(os.path.join(OUTPUT_DIR, "DNS_Results.json"), "w") as f:
        json.dump(dns_results, f, indent=4)

    with open(os.path.join(OUTPUT_DIR, "TLS_Analysis.json"), "w") as f:
        json.dump(tls_analysis, f, indent=4)

    print(f"\n[+] Web analysis saved to: {OUTPUT_DIR}/Web_Analysis.json")
    print(f"[+] DNS results saved to: {OUTPUT_DIR}/DNS_Results.json")
    print(f"[+] TLS analysis saved to: {OUTPUT_DIR}/TLS_Analysis.json")
    print("=" * 60)

    return {"web": web_analysis, "dns": dns_results, "tls": tls_analysis}


if __name__ == "__main__":
    main()
