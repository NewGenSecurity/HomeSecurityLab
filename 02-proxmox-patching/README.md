# 02: Emergency patching of the Proxmox hypervisor

**CySA+ domain:** Vulnerability Management
**Tools:** Proxmox VE shell (`apt`, `pveversion`), PowerShell `Test-NetConnection`, OPNsense live firewall log
**Target:** The lab's own Proxmox VE host
**Date:** December 2026

## Goal

Respond to a critical hypervisor advisory the day it was published: assess my exposure, patch, verify the fixed versions, and confirm the lab still can't reach the host's management interface.

## 1. Advisory

On December 22, 2026, Proxmox published [PSA-2026-00144-1](https://www.it-connect.tech/proxmox-ve-a-simple-console-access-can-lead-to-full-hypervisor-takeover-cve-2026-157312/), covering flaws in the VM console components of Proxmox VE up to and including 9.3:

| CVE | Component | CVSS | Impact |
| --- | --- | --- | --- |
| CVE-2026-157866 | vncterm (LibVNCServer) | 9.8 | A user with console rights gets root on the host through the web API |
| CVE-2026-157312 | spiceterm | 9.9 | A user with console rights gets root on the host through an overflow |

A day earlier, Proxmox had also published [PSA-2026-00136-1](https://brandefense.io/knowledge-hub/vulnerabilities/cve-2026-158251/) for CVE-2026-158251 (CVSS 9.1), which lets an SDN administrator run commands as root through the network settings API (`libpve-network-api-perl`).

## 2. Assess

I scored my real exposure before acting, rather than going on the CVSS number alone.

| Factor | My lab |
| --- | --- |
| Who can exploit it | Only someone with a Proxmox login that has console rights (`VM.Console`) |
| Network path to the host | The lab and attack networks are blocked from the Proxmox host, and its web interface isn't exposed to the internet |
| Known exploitation | None reported as of December 22, and no public exploit code |
| Fix available | Yes, for Proxmox VE 9 |

**Exposure: low.** Even so, a root-on-the-hypervisor bug puts every VM on the host at risk, and a fix was available, so I patched the same evening.

## 3. Remediate

1. Shut down all VMs.
2. From the Proxmox node's shell:

   ```bash
   pveversion            # confirm a supported major version (9.x)
   apt update && apt full-upgrade
   ```

3. Closed every open console window, since a console session opened before the upgrade keeps running the old, vulnerable binary.
4. Rebooted the host, then confirmed the VMs, including the OPNsense firewall and the Wazuh SIEM, came back up.

## 4. Verify the fixed versions

```bash
pveversion -v | grep -E "vncterm|spiceterm|libpve-network-api"
```

| Package | Before | After | Fixed in |
| --- | --- | --- | --- |
| vncterm | 1.9.2 | 1.9.3 | 1.9.3 |
| spiceterm | 3.4.2 | 3.4.3 | 3.4.3 |
| libpve-network-api-perl | not recorded | 1.6.16 | 1.6.16 |

All three are at or above the fixed versions.

## 5. Verify isolation

Patching closes the bug. Isolation limits who could reach it if another one appears, so I re-checked that the lab can't reach the Proxmox web interface. From the Windows 11 VM on the lab LAN:

```powershell
Test-NetConnection <proxmox-host> -Port 8006   # TcpTestSucceeded: False
```

- **Port 8006 and ping both failed.** That looked right, but it didn't prove much on its own.
- **A control test to the internet also failed**, because I had taken the lab offline at the firewall. With everything blocked, a failure didn't show *which* rule stopped the traffic.
- **The OPNsense live log settled it.** The ICMP and TCP attempts appeared as blocks under my **block Lab to Home** rule, so the home-network block itself was doing the work.

![OPNsense live log showing repeated blocks under the "block Lab to Home" rule](firewall-live-log.png)

## Lessons learned

- **Assess exposure, then patch anyway.** Low exposure set the urgency, not whether to fix. A hypervisor root bug is a single point of failure for the whole lab.
- **Verify package versions, not just that the upgrade ran.** Checking each package against its fixed version is the proof the patch landed.
- **A failed connection test isn't evidence until you know why it failed.** The firewall log, not the test result, showed that the intended rule was blocking the traffic.
