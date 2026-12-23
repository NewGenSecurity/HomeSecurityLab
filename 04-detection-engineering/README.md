# 04: Detection coverage assessment and a custom Wazuh rule, mapped to MITRE ATT&CK

**CySA+ domain:** Security Operations / Detection Engineering
**Tools:** Windows 11 Enterprise, Sysmon (SwiftOnSecurity config), Wazuh SIEM (custom rules), `auditpol`, Proxmox snapshots
**Target:** Windows 11 Enterprise on the lab LAN — techniques run locally
**Date:** December 2026

## Goal

Run three benign attacker techniques on Windows 11 and, for each, assess whether Wazuh already detects it, find any gap, and act only where there's a real gap. The deliverable isn't three rules for their own sake; it's a coverage assessment plus one authored rule that closes a genuine blind spot, mapped to MITRE ATT&CK.

All techniques are harmless stand-ins (a `Write-Output`, a dummy task, a throwaway account) — enough to generate telemetry, nothing malicious.

## Preparation

Followed the [safety routine](../docs/safety-routine.md): snapshotted the Windows 11 target, took the lab offline at the firewall, confirmed Sysmon was feeding Wazuh.

## Method

For each technique: run it → check Wazuh (Threat Hunting for alerts, Discover for raw telemetry) → classify the coverage → act if there's a gap.

## A — Encoded PowerShell (ATT&CK T1059.001 / T1027)

```powershell
$cmd = 'Write-Output hi'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell -EncodedCommand $enc
```

**Coverage: already detected, no action.** Wazuh built-in **rule 92057 (level 12): "Powershell.exe spawned a powershell process which executed a base64 encoded command"** fired on the Sysmon process-create event.

![Wazuh alert 92057 on the encoded PowerShell command](techniqueA-wazuh-92057.png)

*Decision: no custom rule — writing one would duplicate solid existing coverage.*

## B — Scheduled task persistence (ATT&CK T1053.005) — the gap

```powershell
schtasks /create /tn drilltask /tr calc.exe /sc onlogon
```

**Coverage: a real gap, then closed.** Two findings.

**1. Data-source gap.** The task creation produced no event in Wazuh at all — not even raw telemetry in Discover. The scheduled-task-creation audit (Windows Security **Event 4698**) is governed by the "Other Object Access Events" subcategory, which is **disabled by default**. So scheduled-task persistence was completely invisible to the SIEM.

Fix — enabled the audit source:

```powershell
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

After this, re-creating the task produced Event 4698, which matched built-in **rule 60228 "A scheduled task was created"** — but only at **level 4**, too low to surface in default alerting.

![PowerShell session enabling the audit subcategory, then deleting and re-creating the task](techniqueB-4698-event.png)

![Wazuh built-in rule 60228 firing on event 4698 at level 4](techniqueB-builtin-60228.png)

**2. Priority gap → custom rule.** Scheduled-task persistence at level 4 would go unnoticed. I authored a chained rule to escalate it and tag the precise sub-technique, added through the Wazuh dashboard's rules editor (`local_rules.xml`):

```xml
<group name="local,windows,persistence,">
  <rule id="100100" level="10">
    <if_sid>60228</if_sid>
    <description>Scheduled task created ($(win.eventdata.taskName)) - escalated for review [T1053.005]</description>
    <mitre>
      <id>T1053.005</id>
    </mitre>
    <group>scheduled_task,persistence,</group>
  </rule>
</group>
```

**How it works:** `if_sid` chains to built-in rule 60228 — the custom rule evaluates only when 60228 matches, inheriting its detection and adding a higher severity level, the task name (`$(win.eventdata.taskName)`) in the description, and the specific ATT&CK sub-technique. After a manager restart, re-creating the task fired **custom rule 100100 at level 10**, tagged T1053.005.

![Custom rule 100100 firing at level 10 with the T1053.005 tag](techniqueB-custom-100100.png)

*The Windows event time in this screenshot is three hours ahead of the Wazuh timestamp. [Exercise 03](../03-incident-response/README.md#clock-skew) explains the clock skew.*

## C — New local admin account (ATT&CK T1136.001 / T1098)

```powershell
net user drilladmin <password> /add
net localgroup administrators drilladmin /add
```

**Coverage: already detected well, no action.** The admin-group add fired built-in **rule 60154 "Administrators Group Changed" at level 12**; the account creation fired **rule 60109 "User account enabled or created" (level 8)**. Related group/account-change rules and net.exe account-discovery rules also fired.

![Wazuh built-in rules firing on account creation and admin-group change](techniqueC-wazuh-builtin.png)

*Decision: no custom rule — the critical event is already a level-12 alert. A possible future enhancement is a correlation rule firing only when account creation and an admin-group add happen within a short window, for higher-confidence detection.*

## Coverage summary

| # | Technique | ATT&CK | Built-in coverage | Action taken |
| --- | --- | --- | --- | --- |
| A | Encoded PowerShell | T1059.001 / T1027 | rule 92057, level 12 | None — already covered |
| B | Scheduled task | T1053.005 | rule 60228, level 4 — and only after enabling audit | Enabled audit source + authored custom rule 100100 (level 10) |
| C | New admin account | T1136.001 / T1098 | rule 60154, level 12 | None — already covered |

## Lessons learned

- **Assess coverage before writing rules.** Two of three techniques were already well-covered; blindly authoring three rules would have added redundant noise. Detection engineering is knowing where the gap actually is.
- **No data source, no detection.** The scheduled-task gap wasn't a missing rule — Wazuh had rule 60228 all along. The audit subcategory that feeds it was disabled by default. Detection depends on the telemetry reaching the SIEM first.
- **A low-severity detection is a quiet gap.** Rule 60228 fired at level 4, below most alerting thresholds, so scheduled-task persistence would have gone unseen. Escalating an under-prioritized built-in rule is a legitimate, high-value custom rule.
- **Rule chaining (`if_sid`) beats re-detecting.** Chaining onto a built-in rule reuses its proven match and keeps the custom rule small and maintainable, rather than duplicating field logic.
