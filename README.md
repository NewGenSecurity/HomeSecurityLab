# Home Security Lab

A self-hosted security operations (SOC) lab on a single small-form-factor PC running Proxmox VE. It has a segmented network behind an OPNsense firewall, a Wazuh SIEM collecting Sysmon telemetry, Windows and Linux targets, and an isolated attack network. I use it for hands-on practice against the CompTIA CySA+ (CS0-004) objectives: vulnerability management, detection, incident response and reporting.

> Specific IP addresses, hostnames and credentials are left out of this repo on purpose.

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
| Vulnerability management | nmap service and vulnerability scans, CVSS-based prioritization, remediation, verification rescan |
| Offensive validation | Kali Linux against a deliberately vulnerable target, confirming a true positive before fixing it |
| Documentation | Network map, ordered rule set, attack-mode safety routine, exercise write-ups |

## Exercises

| # | Exercise | CySA+ domain | Date |
| --- | --- | --- | --- |
| 01 | [Vulnerability management cycle on a Linux target](01-vulnerability-management/README.md) | Vulnerability Management | Nov 2026 |

## Projects

| Project | What it is | Languages |
| --- | --- | --- |
| [LabSIEM](siem/README.md) | A SIEM built from scratch: a log agent, a parsing pipeline and a detection engine with rules mapped to MITRE ATT&CK, validated against Wazuh | Python, Go |

## Safety routine

Every exercise follows the same routine, documented in [docs/safety-routine.md](docs/safety-routine.md):

1. Snapshot every target.
2. Take the lab offline at the firewall.
3. Attack only machines in this lab.
4. Roll targets back to their snapshots, then bring the lab back online.

## Build log

| Date (2026) | Milestone |
| --- | --- |
| Dec 18 | Started LabSIEM: Go log agent and Python detection engine, first three ATT&CK-mapped rules |
| Nov 21 | Completed exercise 01: vulnerability scan, prioritization, remediation and rescan |
| Nov 21 | First end-to-end attack test: confirmed the attack network can't reach home or the internet; Wazuh flagged a failed SMB logon from the attacker |
| Nov 21 | Built the isolated attack network with five ordered firewall rules, a Kali attacker and a Metasploitable 2 target |
| Nov 19 | Verified home-network isolation: connections from the lab to home devices time out |
| Nov | Installed Sysmon on both Windows machines and enrolled them as Wazuh agents |
| Nov | Built Windows Server 2022 and Windows 11 Enterprise VMs with VirtIO drivers |
| Nov | Deployed Wazuh SIEM, enrolled a first Linux agent and confirmed a "new user added" alert |
| Nov | Built the OPNsense firewall with WAN, lab LAN and attack interfaces, and a tested baseline rule set |

## What's next

- Wazuh vulnerability detection and CIS configuration checks on the Windows agents, compared with network scanning
- A formal vulnerability report for the Linux target
- An incident response drill on Windows Server: detect, triage, contain, preserve evidence, recover
- Custom Wazuh detection rules, with Sysmon events mapped to MITRE ATT&CK
