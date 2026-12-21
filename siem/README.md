# LabSIEM: a basic SIEM in Python, built twice

I'm learning Python by building my own SIEM for the home lab. I'm building it twice, on purpose:

| Version | How it's built | What it shows |
| --- | --- | --- |
| **v1** | Every line typed by me, no AI-generated code | I understand Python and how a SIEM works from first principles |
| **v2** | v1 revised with Claude (agentic AI coding), through reviewed pull requests | I can direct an AI coding agent, review its work, and ship better code faster |

Keeping v1 frozen next to v2 makes the difference easy to see, and the git history is the proof of how each was built.

## What a basic SIEM does

```mermaid
flowchart LR
    LOG["Log file<br/>/var/log/auth.log"] --> READ["Read lines"]
    READ --> PARSE["Parse<br/>line → event"]
    PARSE --> DETECT["Detect<br/>rules over events"]
    DETECT --> ALERT["Alert<br/>print + save"]
```

1. **Collect:** read log lines from a file.
2. **Parse:** turn each raw line into a structured event (time, host, event type, user, source IP).
3. **Detect:** run rules over the events, like "5 failed SSH logins from one IP within 60 seconds".
4. **Alert:** show the alert and save it, tagged with a MITRE ATT&CK technique.

## Phase 0: Learn Python with Sololearn

Work through [Sololearn's Python course](https://www.sololearn.com/learn/languages/python). As you finish each topic, it unlocks a piece of the SIEM:

| Sololearn topic | What it lets you build in v1 |
| --- | --- |
| Strings, variables, input/output | Print log lines and pieces of them |
| Conditionals and loops | Go through a file line by line and pick out the lines you care about |
| Lists and dictionaries | Count failed logins per IP address |
| Functions | One function per job: `read_lines`, `parse_line`, `detect` |
| Files | Read `auth.log`, write alerts to a file |
| Exceptions | Skip lines that don't parse instead of crashing |
| Classes (object-oriented programming) | An `Event` class and an `Alert` class |
| Modules, regular expressions | Split the code into files, and match log lines with `re` |

Practice along the way with [samples/auth.log](samples/auth.log). It contains a small SSH brute force, a successful root login and a new user account, so you know which alerts v1 should raise.

## Phase 1: v1, hand-typed

### Ground rules

- I type every line of code myself. No AI-generated code and no copy-pasting code from anywhere.
- Allowed: Sololearn, the [Python docs](https://docs.python.org/3/), reading Stack Overflow and blog posts to understand an idea, then writing it my own way.
- Commit small and often, so the history shows the code growing step by step.
- Python standard library only. No `pip install`.
- v1 lives in [`v1/`](v1/) and is frozen with a git tag (`v1.0`) when it's done.

### Milestones

Each milestone ends with something that runs. Check them off here as you go.

- [ ] **M1: Read a log.** Open `samples/auth.log` and print each line with its line number.
- [ ] **M2: Find failed logins.** Print only the lines that contain `Failed password`.
- [ ] **M3: Pull out the fields.** From each failed login, get the time, host, user and source IP. Start with `split()`, then redo it with a regular expression.
- [ ] **M4: Count per IP.** Use a dictionary to count failed logins for each source IP and print a summary.
- [ ] **M5: Brute force rule.** Alert when one IP has 5 or more failed logins within 60 seconds. (Hint: convert the time with `datetime.strptime`, and keep a list of recent times for each IP.)
- [ ] **M6: More event types.** Detect a successful root login over SSH, and a new local account (`useradd` lines).
- [ ] **M7: Events and alerts as classes.** Make an `Event` class and an `Alert` class. Give each alert a severity and a MITRE ATT&CK technique ID.
- [ ] **M8: Save alerts.** Write alerts to a CSV or JSON file, and print a count at the end.
- [ ] **M9: Command line.** Run it as `python labsiem.py <logfile>`, using `sys.argv` or `argparse`.
- [ ] **M10: Tests.** Write a few `unittest` tests: one parse test per event type, and one test that the sample log raises exactly 3 alerts.
- [ ] **M11: Real lab data.** Run v1 on a real `auth.log` from the Linux test container after an SSH brute force from Kali (see "Running it in the lab"). Did it catch it?

### What v1 should detect

| Rule | ATT&CK technique | Fires when |
| --- | --- | --- |
| SSH brute force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | 5+ failed SSH logins from one IP within 60 seconds |
| Root SSH login | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | A successful SSH login as `root` |
| New local account | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account | A `useradd` "new user" line |

Running v1 on `samples/auth.log` should raise exactly these 3 alerts, once each.

**Done when:** all milestones are checked, the tests pass, and v1 has caught a real attack in the lab. Then tag it: `git tag v1.0 && git push origin v1.0`.

## Phase 2: v2, revised with Claude

Copy v1 into [`v2/`](v2/) and improve it with Claude, one pull request per change. Leave `v1/` untouched.

### How to work

- Write a `CLAUDE.md` for the project first: goals, coding style, the safety rules, and "run the tests before every commit".
- Give Claude one clear change at a time, review every diff, and ask it to explain anything you don't understand before merging.
- Write each PR description in your own words: what changed, why, and what you checked.
- Keep a short log in this README of what Claude did well and where you had to correct it. That log is what interviewers ask about.

### Ideas for v2 changes

- [ ] Code review of v1: have Claude point out bugs and unclear code, then fix them together
- [ ] Rules in YAML files instead of hard-coded `if` statements
- [ ] A correlation rule: brute force followed by a successful login from the same IP within 5 minutes
- [ ] Store events and alerts in SQLite and add a search command
- [ ] Watch a log live, like `tail -f`, instead of reading it once
- [ ] More log sources: `sudo` commands, Apache or nginx access logs (web attacks from Kali)
- [ ] GitHub Actions CI that runs the tests on every push
- [ ] Compare with Wazuh on the same attacks: which ones did each catch, and how fast?

### v1 vs v2 comparison (fill in at the end)

| | v1 (hand-typed) | v2 (Claude-revised) |
| --- | --- | --- |
| Lines of code | | |
| Tests | | |
| Detections | | |
| Time spent | | |
| Bugs found in review | | |

## Running it in the lab

Follow the [safety routine](../docs/safety-routine.md). LabSIEM only reads log files, so it opens no network connections and needs no firewall changes.

- Run it on the Linux test container on the lab LAN, or copy `auth.log` from there to your workstation.
- For M11, take snapshots, take the lab offline at the firewall, then run an SSH brute force (for example Hydra) from Kali against the Linux test container only. Never target the home network or anything on the internet.
- Roll the targets back to their snapshots before bringing the lab back online.

## Resume bullets (fill in the numbers as you go)

- Built a log-based SIEM in **Python** from scratch (hand-written, standard library only): log parsing with regular expressions, time-window detection rules, and alerts mapped to **MITRE ATT&CK**
- Detected SSH brute force, root logins and account creation; validated each against live attacks from Kali in an isolated home lab
- Rebuilt the SIEM with an **agentic AI coding** workflow (Claude Code), shipping N reviewed pull requests that added YAML rules, correlation detection, SQLite storage and CI
- Compared detections against **Wazuh** on the same attack set: N of M techniques detected
