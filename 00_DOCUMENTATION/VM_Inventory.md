# VM Inventory — Lab Environment

## Network Configuration
- **Network Type:** VMware Host-Only (isolated, no internet access)
- **Subnet:** 192.168.153.0/24
- **Virtual Switch:** VMnet2 (Host-Only, DHCP disabled, static IP addressing)

## Virtual Machines

| Attribute | Kali Linux | Metasploitable2 | Ubuntu1 (cloud-server-1) | Ubuntu2 (cloud-server-2) |
|---|---|---|---|---|
| **Role** | Attacker machine | Primary target (vulnerable) | Secondary target (SSH chain) | Baseline/normal traffic |
| **IP Address** | 192.168.153.129 | 192.168.153.136 | 192.168.153.137 | 192.168.153.135 |
| **Network Interface** | eth0 | eth0 | ens33 | ens33 |
| **Operating System** | Kali Linux (rolling) | Ubuntu 8.04 (customized, intentionally vulnerable) | Ubuntu (Noble/24.04) | Ubuntu (Noble/24.04) |
| **Key Services** | Nmap, Metasploit, Hydra, TShark, and other security tools | FTP (vsftpd 2.3.4), SSH, Telnet, Samba, MySQL, PostgreSQL, IRC, web services | nginx 1.24.0, OpenSSH 9.6p1 (enabled post-recon), iperf3 | Docker runtime, minimal exposed services |
| **Discovery Status** | Confirmed (self) | Confirmed (arp-scan, netdiscover, nmap) | Confirmed (arp-scan, netdiscover, nmap) | Confirmed (arp-scan, netdiscover, nmap) |
| **Overall Risk Level (Recon)** | N/A (attacker) | CRITICAL | LOW | INFO |
| **Notes** | Used to run the reconnaissance framework and all simulated attacks | Deliberately vulnerable image used as the primary exploitation target | SSH service was installed and enabled after the initial recon scan to support the planned attack scenario | Used primarily to generate baseline/normal traffic; also contains Docker bridge interfaces not part of the lab network |

## Snapshots Taken

| Snapshot Name | Timing | VMs Included |
|---|---|---|
| Clean-Baseline | Before any scanning or attack activity | All four VMs |
| Post-Recon-Baseline | After the full reconnaissance script (8 modules) completed successfully | All four VMs |
| Post-Incident | After the full attack chain simulation (planned) | All four VMs |

## Resource Notes
Due to host machine RAM limitations, not all four VMs were kept running 
simultaneously throughout the project. VMs were started/stopped as needed 
for each phase (reconnaissance vs. attack simulation), with snapshots taken 
whenever all four machines were confirmed running together.
