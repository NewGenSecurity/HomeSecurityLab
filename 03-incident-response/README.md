# 03: Incident response — RDP brute force on Windows Server

**CySA+ domain:** Incident Response and Management
**Tools:** Kali (nmap, hydra), Windows Server 2022, Wazuh SIEM, Proxmox snapshots, OPNsense
**Target:** A disposable local account on the lab's Windows Server 2022, on the lab LAN
**Date:** December 2026

## Goal

Run a full incident response cycle against a password-guessing attack I generate myself: enumerate the target, detect the brute force in Wazuh, triage it, contain the account, recover, and write an incident report with a timeline. The point is the IR process and the report, not the attack.

## Preparation

Followed the [safety routine](../docs/safety-routine.md): confirmed snapshots, took the lab offline at the firewall, and created a throwaway account (`drilluser`) on the Windows Server for this drill only.

## 1. Reconnaissance

From the Kali attacker, enumerated the target's exposed services:

```bash
nmap -sS -Pn --open -T4 <target>
```

Only two TCP ports answered; the other 998 were filtered — the host firewall is doing its job, leaving a small attack surface.

| Port | Service | Note |
| --- | --- | --- |
| 3389/tcp | ms-wbt-server (RDP) | The service I then brute-forced |
| 445/tcp | microsoft-ds (SMB) | A second exposed service — see recommendations |

![nmap scan showing RDP and SMB open, 998 ports filtered](nmap-recon.png)

**The scan was not detected.** Wazuh showed no alert for it, which is expected: Wazuh is a host-based SIEM (HIDS) that reads logs on the endpoint, and a half-open SYN scan completes no connection and writes no Windows Security log entry. Reconnaissance at the network layer needs a network IDS to catch it (see recommendations).

## 2. Attack

Ran an RDP brute force against the drill account:

```bash
hydra -l drilluser -P wordlist.txt rdp://<target>
```

## 3. Detect

Wazuh caught the attack as a burst of ~300 events in about two minutes — a clear spike against a flat baseline. That shape is the brute-force signature on its own.

![Wazuh Threat Hunting timeline showing the brute-force burst and its alerts](wazuh-bruteforce.png)

| Signal | Wazuh rule | Level | Meaning |
| --- | --- | --- | --- |
| Repeated failed logons | 60122 – Logon Failure, unknown user or bad password | 5 | The brute-force guesses (Event ID 4625) |
| Successful remote logon | 92657 – Successful Remote Logon, NTLM, possible pass-the-hash | 6 | The valid credential authenticated (Event ID 4624) |

The jump from many 60122 failures to a 92657 success is the "they got in" moment. Even though the attacking tool reported "no valid password" — because the account lacked interactive RDP rights — the credential *did* authenticate at the NTLM layer, and Wazuh caught it. Read the SIEM, not just the attacker's console. The times are in the [incident timeline](#incident-timeline).

## 4. Triage

| Question | Answer |
| --- | --- |
| Account targeted | `drilluser` (local account) |
| Source | Kali attacker on the isolated attack network |
| Failures / span | ~300 events in about 2 minutes |
| Did it succeed? | Yes — NTLM logon validated the credential |
| Scope | One account, one host |

Classified as a true positive and, because authentication succeeded, treated as a confirmed credential compromise.

## 5. Contain

Disabled the account:

```powershell
Disable-LocalUser -Name drilluser
```

Containment was confirmed two ways: Wazuh logged Windows **Event ID 4725 "A user account was disabled"** (AUDIT_SUCCESS), and `net user drilluser` showed **Account active: No**.

![Wazuh event 4725 showing the account was disabled](containment-4725.png)

## 6. Recover

Rolled the Windows Server back to its clean pre-exercise snapshot, which removed the drill account entirely, then re-enabled the lab LAN rule to bring the lab online.

## Incident timeline

All times are US Eastern (UTC−5), December 22–23, 2026.

| Time | Phase | Event | Source |
| --- | --- | --- | --- |
| Not recorded | Reconnaissance | nmap SYN scan found ports 3389 and 445 open; no Wazuh alert | nmap output |
| 23:00–23:02 | Attack and detection | Burst of ~300 events on the server | Wazuh histogram |
| 23:58:11 | Credential compromise | Logon failures (rule 60122) mixed with two successful NTLM logons by `drilluser` (rule 92657) | Wazuh event list |
| 00:31:53 | Containment | `drilluser` disabled (Event ID 4725) | Windows event time, corrected for clock skew |
| Not recorded | Recovery | Server rolled back to its clean snapshot, lab brought back online | Proxmox, OPNsense |

- **Time to contain:** about 34 minutes from the successful logons, and about 92 minutes from the start of the burst.
- **Two separate groups of events:** the successful logons in the screenshot are not part of the main burst. They came about 56 minutes later, in a much smaller group.
- **Start time:** the Wazuh view begins at 23:00, so the burst may have started slightly earlier.

### Clock skew

The Windows VMs' clocks ran three hours ahead of real time. The account-disable event is stamped 08:31:53 UTC in the screenshot, but the actual time was 05:31:53 UTC (00:31:53 Eastern). Wazuh's own timestamps were correct, and it also recorded activity at 00:31, which matches the corrected time.

The offset is easiest to see in [exercise 04](../04-detection-engineering/README.md): Wazuh lists the scheduled-task alert at 02:31:56 Eastern (07:31:56 UTC), while Windows stamped the same event 10:31:56 UTC. Three hours is the difference between Pacific and Eastern time, so the likely cause is Windows on its default Pacific time zone reading a hardware clock set to Eastern time.

## Recommendations

- **Account lockout policy** — lock accounts after a small number of failures (e.g. 5), which would have stopped this run after a handful of guesses.
- **Network-level authentication / restrict RDP** — require NLA and limit RDP exposure to a management jump host.
- **MFA on remote access** — a valid password alone should not grant access.
- **Reduce the SMB attack surface** — port 445 is also exposed; close it or scope it to the management network.
- **Add network-based detection** — the recon scan went undetected because Wazuh is host-based. A network IDS (Suricata or Zeek on OPNsense) would catch port scans and other on-the-wire activity.
- **Alerting** — notify on a threshold of 60122 events per minute per host, so a brute force pages someone instead of only sitting in the dashboard.
- **Time synchronization** — set the correct time zone on both Windows VMs and sync them to a common NTP source, so event times line up without manual correction.

## Lessons learned

- **The histogram told the story before the rules did** — volume-over-time is the fastest brute-force tell.
- **A failed brute-force tool run is not a failed attack** — the credential authenticated at the NTLM layer even though the tool reported no success.
- **Detection ≠ prevention** — Wazuh saw the attack, but nothing stopped the guessing. Lockout and MFA are what would block it.
- **Know your sensor's blind spots** — Wazuh caught the brute force (host logs) but not the recon scan (network layer). A host-based SIEM and a network IDS detect different phases of the same attack; running only one leaves a gap.
- **Check the clocks before building a timeline** — a three-hour skew on the endpoint would have put containment at the wrong time. Comparing the SIEM's timestamp with the endpoint's for the same event exposes it.
