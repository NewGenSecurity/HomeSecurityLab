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

Before the attack, I confirmed from Kali that the server's RDP port was reachable (`nc -vz <target> 3389`). After the attack, I ran a full SYN scan from Kali to confirm the target's exposed services:

```bash
nmap -sS -Pn --open -T4 <target>
```

Only two TCP ports answered; the other 998 were filtered — the host firewall is doing its job, leaving a small attack surface.

| Port | Service | Note |
| --- | --- | --- |
| 3389/tcp | ms-wbt-server (RDP) | The service I brute-forced |
| 445/tcp | microsoft-ds (SMB) | A second exposed service — see recommendations |

![nmap scan showing RDP and SMB open, 998 ports filtered](nmap-recon.png)

**The scan was not detected.** Wazuh showed no alert for it, which is expected: Wazuh is a host-based SIEM (HIDS) that reads logs on the endpoint, and a half-open SYN scan completes no connection and writes no Windows Security log entry. Reconnaissance at the network layer needs a network IDS to catch it (see recommendations).

## 2. Attack

Ran an RDP brute force against the drill account with a short wordlist:

```bash
hydra -l drilluser -P wordlist.txt rdp://<target>
```

Hydra made 4 login tries and finished within the same second:

```text
Hydra starting at 2026-12-22 23:58:10
[DATA] max 4 tasks per 1 server, overall 4 tasks, 4 login tries (l:1/p:4), ~1 try per task
[3389][rdp] account on <target> might be valid but account not active for remote desktop: login: drilluser password: <redacted>
1 of 1 target completed, 0 valid password found
Hydra finished at 2026-12-22 23:58:10
```

An earlier hydra run that evening could not reach RDP and produced no Wazuh alerts. RDP had to be enabled on the server first (see the [timeline](#incident-timeline)).

## 3. Detect

Wazuh logged the attack at 23:58:11, one second after hydra's start time: logon failures (rule 60122), successful NTLM logons by `drilluser` (rule 92657) and logoffs (rule 60137). Because the wordlist was short, the attack is only a small bar in the histogram at 23:58.

The tall bars at 23:00–23:02 are **not** the attack. They came before `drilluser` existed (its password was set at 23:16:09) and before RDP was reachable from Kali, and the screenshot doesn't show which events they were.

![Wazuh Threat Hunting view: the hydra run at 23:58:11 with logon failures and successful NTLM logons by drilluser](wazuh-bruteforce.png)

| Signal | Wazuh rule | Level | Meaning |
| --- | --- | --- | --- |
| Repeated failed logons | 60122 – Logon Failure, unknown user or bad password | 5 | The brute-force guesses (Event ID 4625) |
| Successful remote logon | 92657 – Successful Remote Logon, NTLM, possible pass-the-hash | 6 | The valid credential authenticated (Event ID 4624) |

The jump from 60122 failures to a 92657 success is the "they got in" moment. Even though the attacking tool reported "no valid password" — because the account lacked interactive RDP rights — the credential *did* authenticate at the NTLM layer, and Wazuh caught it. Read the SIEM, not just the attacker's console. The times are in the [incident timeline](#incident-timeline).

## 4. Triage

| Question | Answer |
| --- | --- |
| Account targeted | `drilluser` (local account) |
| Source | Kali attacker on the isolated attack network |
| Attempts / span | 4 login tries by hydra within one second (23:58:10); Wazuh logged them at 23:58:11 |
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

![net user output showing drilluser with Account active: No](containment.png)

## 6. Recover

Rolled the Windows Server back to its clean pre-exercise snapshot, which removed the drill account entirely, then re-enabled the lab LAN rule to bring the lab online.

## Incident timeline

All times are US Eastern (UTC−5), December 22–23, 2026.

| Time | Phase | Event | Source |
| --- | --- | --- | --- |
| 23:16:09 | Preparation | `drilluser` password set (account created for the drill) | `net user` output |
| Before 23:39 | Attack (first attempt) | First hydra run could not reach RDP; no Wazuh alert | My notes during the drill |
| By 23:54 | Preparation | After I changed the server's RDP settings, `nc -vz` from Kali reached port 3389 | My notes during the drill |
| 23:58:10 | Attack | hydra made 4 login tries against `drilluser` and finished in the same second | hydra output |
| 23:58:11 | Detection / credential compromise | Logon failures (rule 60122) and two successful NTLM logons by `drilluser` (rule 92657) | Wazuh event list |
| 00:11:35 | Attack (re-test) | Last logon by `drilluser`, matching a second hydra run after I added the account to Remote Desktop Users | `net user` output, my notes |
| 00:16 | Reconnaissance (confirmation) | nmap SYN scan found ports 3389 and 445 open; no Wazuh alert | nmap screenshot time |
| 00:31:53 | Containment | `drilluser` disabled (Event ID 4725) | Windows event time, corrected for clock skew |
| By 00:41 | Recovery | Server rolled back to its 11/20/2026 "attack ready" snapshot, lab brought back online | My notes during the drill |

- **Time to contain:** about 34 minutes from the successful logons to the account being disabled.
- **Unexplained earlier burst:** Wazuh shows about 300 events on the server at 23:00–23:02. They came before the drill account existed, so they are not part of the attack. The cause is not recorded.

### Clock skew

The Windows VMs' clocks ran three hours ahead of real time. The account-disable event is stamped 08:31:53 UTC in the screenshot, but the actual time was 05:31:53 UTC (00:31:53 Eastern). The 08:31:53 UTC stamp can't be real: the screenshot of that event was taken at 00:35 Eastern (05:35 UTC), so the stamp was still three hours in the future. The server's local time display was right, though: `net user` shows the password set at 23:16 and the last logon at 00:11, which match the drill.

The offset is easiest to see in [exercise 04](../04-detection-engineering/README.md): Wazuh lists the scheduled-task alert at 02:31:56 Eastern (07:31:56 UTC), while Windows stamped the same event 10:31:56 UTC. Three hours is the difference between Pacific and Eastern time, so the likely cause is Windows on its default Pacific time zone reading a hardware clock set to Eastern time.

## Recommendations

- **Account lockout policy** — lock accounts after a small number of failures (e.g. 5), so a real brute force with a long wordlist stops after a few guesses. This run had only 4 tries, so a threshold of 5 would not have triggered.
- **Network-level authentication / restrict RDP** — require NLA and limit RDP exposure to a management jump host.
- **MFA on remote access** — a valid password alone should not grant access.
- **Reduce the SMB attack surface** — port 445 is also exposed; close it or scope it to the management network.
- **Add network-based detection** — the recon scan went undetected because Wazuh is host-based. A network IDS (Suricata or Zeek on OPNsense) would catch port scans and other on-the-wire activity.
- **Alerting** — notify on a threshold of 60122 events per minute per host, so a brute force pages someone instead of only sitting in the dashboard.
- **Time synchronization** — set the correct time zone on both Windows VMs and sync them to a common NTP source, so event times line up without manual correction.

## Lessons learned

- **A spike is not always the attack** — the tallest bars in the histogram came before the drill account existed. Matching the alerts to the attacker's own output (hydra's start time) is what placed the attack at 23:58.
- **A failed brute-force tool run is not a failed attack** — the credential authenticated at the NTLM layer even though the tool reported no success.
- **Detection ≠ prevention** — Wazuh saw the attack, but nothing stopped the guessing. Lockout and MFA are what would block it.
- **Know your sensor's blind spots** — Wazuh caught the brute force (host logs) but not the recon scan (network layer). A host-based SIEM and a network IDS detect different phases of the same attack; running only one leaves a gap.
- **Check the clocks before building a timeline** — a three-hour skew on the endpoint would have put containment at the wrong time. Comparing the SIEM's timestamp with the endpoint's for the same event exposes it.
