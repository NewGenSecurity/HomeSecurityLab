# Home Security Lab

A self-hosted security operations (SOC) lab on a single small-form-factor PC running Proxmox VE. It has a segmented network behind an OPNsense firewall, a Wazuh SIEM collecting Sysmon telemetry, Windows and Linux targets, and an isolated attack network. I use it for hands-on practice against the CompTIA CySA+ (CS0-004) objectives: vulnerability management, detection, incident response and reporting.

> Full IP addresses and credentials are left out of this repo on purpose. Hostnames that appear in screenshots are generic lab names.

## Architecture

```mermaid
flowchart TB
    HOME["Home network<br/>(never reachable from the lab)"]
    FW["OPNsense firewall<br/>segmentation, ordered rules, logged blocks"]
    HOME -. "blocked: lab and attack traffic" .- FW
    FW --> LAN
    FW --> ATK
    subgraph LAN["Lab LAN"]
        WAZUH["Wazuh SIEM"]
        WS["Windows Server 2022<br/>Sysmon + Wazuh agent"]
        W11["Windows 11 Enterprise<br/>Sysmon + Wazuh agent"]
        CT["Linux test container<br/>Wazuh agent"]
    end
    subgraph ATK["Isolated attack network"]
        KALI["Kali Linux<br/>attacker"]
        MSF["Metasploitable 2<br/>vulnerable target"]
    end
    ATK -- "allowed to lab targets only, logged" --> LAN
```

The attack network is blocked from the home network, the firewall's admin interface, the SIEM and the internet. It can reach lab LAN targets only, and every connection is logged.

## Skills demonstrated

| Area | What I did |
| --- | --- |
| Virtualization | Proxmox VE host, Linux bridges, VM and container builds, snapshot and rollback workflows |
| Network security | OPNsense firewall, three segmented networks, ordered allow/block rules with logging, NAT for management access |
| Network isolation | Blocked lab and attack networks from the home network, then verified it with connection tests |
| SIEM and monitoring | Deployed Wazuh, enrolled Linux and Windows agents, collected Sysmon telemetry, confirmed alerts fire |
| Endpoint hardening | Built Windows Server 2022 and Windows 11 (UEFI, TPM), scoped a host firewall rule to one subnet |
| Vulnerability management | nmap service and vulnerability scans, CVSS-based prioritization, remediation, verification rescan, same-day hypervisor patching |
| Offensive validation | Kali Linux against a deliberately vulnerable target, confirming a true positive before fixing it |
| Incident response | Detected an RDP brute force in Wazuh, triaged and confirmed credential compromise via NTLM logon analysis, contained the account, recovered, and wrote a timelined incident report |
| Detection engineering | Assessed Wazuh coverage against MITRE ATT&CK techniques, found a data-source gap, and authored a custom rule (if_sid chaining, severity tuning, ATT&CK mapping) |
| Documentation | Network map, ordered rule set, attack-mode safety routine, exercise write-ups |

## Exercises

| # | Exercise | CySA+ domain | Date |
| --- | --- | --- | --- |
| 01 | [Vulnerability management cycle on a Linux target](01-vulnerability-management/README.md) | Vulnerability Management | Nov 2026 |
| 02 | [Emergency patching of the Proxmox hypervisor](02-proxmox-patching/README.md) | Vulnerability Management | Dec 2026 |
| 03 | [Incident response: RDP brute force on Windows Server](03-incident-response/README.md) | Incident Response and Management | Dec 2026 |
| 04 | [Detection coverage assessment and a custom Wazuh rule](04-detection-engineering/README.md) | Security Operations / Detection | Dec 2026 |

## Safety routine

Every exercise follows the same routine, documented in [docs/safety-routine.md](docs/safety-routine.md):

1. Snapshot every target.
2. Take the lab offline at the firewall.
3. Attack only machines in this lab.
4. Roll targets back to their snapshots, then bring the lab back online.

## Build log

| Date (2026) | Milestone |
| --- | --- |
| Dec 23 | Completed exercise 04: assessed Wazuh detection coverage against three MITRE ATT&CK techniques and authored a custom rule to close a scheduled-task persistence gap |
| Dec 23 | Completed exercise 03: incident response drill against an RDP brute force — recon, detection, triage, containment, recovery and an incident report |
| Dec 22 | Patched the Proxmox host for critical console flaws (CVE-2026-157866, CVE-2026-157312) and confirmed the firewall's lab-to-home rule blocks the lab from the host |
| Nov 21 | Completed exercise 01: vulnerability scan, prioritization, remediation and rescan |
| Nov 21 | First end-to-end attack test: confirmed the attack network can't reach home or the internet; Wazuh flagged a failed SMB logon from the attacker |
| Nov 21 | Built the isolated attack network with five ordered firewall rules, a Kali attacker and a Metasploitable 2 target |
| Nov 19 | Verified home-network isolation: connections from the lab to home devices time out |
| Nov | Installed Sysmon on both Windows machines and enrolled them as Wazuh agents |
| Nov | Built Windows Server 2022 and Windows 11 Enterprise VMs with VirtIO drivers |
| Nov | Deployed Wazuh SIEM, enrolled a first Linux agent and confirmed a "new user added" alert |
| Nov | Built the OPNsense firewall with WAN, lab LAN and attack interfaces, and a tested baseline rule set |

## What's next

- Correct the time zone and NTP sync on both Windows VMs, whose clocks run three hours ahead, then take new clean snapshots
- Windows hardening with Wazuh's CIS configuration assessment (SCA): baseline score, remediate failed controls, rescan for a before/after score
- A network IDS (Suricata or Zeek) on OPNsense to detect reconnaissance that the host-based SIEM can't see
- A formal vulnerability report for the Linux target
- A correlation rule that fires only when an account is created and added to Administrators within a short window
