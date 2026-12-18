# LabSIEM: a small SIEM built from scratch in Python and Go

I'm building my own SIEM to learn Python and Go and to understand what tools like Wazuh do under the hood: collect logs, normalize them, run detection rules, and raise alerts mapped to MITRE ATT&CK. It runs inside my home lab, next to Wazuh, so I can compare the two on the same attacks.

## Architecture

```mermaid
flowchart LR
    subgraph Hosts["Lab LAN hosts"]
        LOG["/var/log/auth.log"]
        AGENT["labsiem-agent (Go)<br/>tails logs, batches, retries"]
        LOG --> AGENT
    end
    subgraph Engine["LabSIEM engine (Python)"]
        API["HTTP ingest API<br/>token auth"]
        PARSE["Parsers<br/>raw line → common event"]
        RULES["Detection rules (YAML)<br/>match + threshold, MITRE-tagged"]
        DB[("SQLite<br/>events + alerts")]
        API --> PARSE --> RULES --> DB
        PARSE --> DB
    end
    AGENT -- "JSON over HTTP" --> API
```

**Why two languages?** This mirrors real products. The agent runs on every endpoint, so it should be one small, fast binary with no dependencies, which is what Go is good at (and Go cross-compiles to a Windows `.exe` for the Sysmon phase). The engine is where detection logic changes all the time, which is easier to write and test in Python.

| Piece | Folder | Language | What it does |
| --- | --- | --- | --- |
| Engine | [`engine/`](engine/) | Python 3.11+ | Parses log lines into a common event format, runs rules, stores events and alerts, serves an HTTP API |
| Rules | [`engine/rules/`](engine/rules/) | YAML | One file per detection, each with a severity and ATT&CK technique |
| Agent | [`agent/`](agent/) | Go 1.22+ | Tails a log file like `tail -f`, survives truncation, buffers when the engine is down, ships batches |
| Sample data | [`samples/`](samples/) | | An `auth.log` with an SSH brute force, a root login and a new user |

### Detections so far

| Rule | Type | ATT&CK | Fires when |
| --- | --- | --- | --- |
| `ssh-bruteforce` | threshold | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | 5+ failed SSH logins from one IP in 60 seconds |
| `root-ssh-login` | match | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Someone logs in over SSH as root |
| `local-user-created` | match | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | A new local account is created |

## Quick start (on any machine, no lab needed)

```bash
# Engine
cd siem/engine
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m unittest -v                       # run the tests
python -m labsiem replay ../samples/auth.log
#   Parsed 10 events, raised 3 alerts
#   [HIGH] ssh-bruteforce (T1110.001) lab-linux: 5 events from src_ip=10.10.20.5 within 60s
#   ...

# Agent
cd ../agent
go test -v ./...
go build -o labsiem-agent .
```

End to end on one machine:

```bash
export LABSIEM_TOKEN=$(openssl rand -hex 16)
(cd siem/engine && python -m labsiem serve) &          # listens on 127.0.0.1:8514
siem/agent/labsiem-agent -file siem/samples/auth.log -from-start
```

## Running it in the lab

Follow the [safety routine](../docs/safety-routine.md). LabSIEM adds no new paths to the home network:

- **Engine:** a small Ubuntu VM or LXC container on the **lab LAN**, next to Wazuh. Start it with `--host <its lab LAN address>`. Never bind it to `0.0.0.0` on anything that also touches the home network.
- **Agents:** only on lab LAN hosts (the Linux test container first). The attack network stays blocked from the SIEM, the same as it is for Wazuh. Attacks from Kali against lab LAN targets get logged *on the target*, and the target's agent ships them.
- **Firewall:** the only new rule needed is lab LAN → engine on TCP 8514. Nothing changes for the home network or the attack network.
- **Token:** generate one per lab with `openssl rand -hex 16` and keep it out of the repo.

## Roadmap

Each phase teaches one set of language skills and produces something that works. The `TODO (Phase N exercise)` comments in the code mark where to start.

### Phase 1: Python fundamentals through parsing (weeks 1–3)
*Learn:* variables, functions, strings, regular expressions, dataclasses, `unittest`.
- [x] Parse sshd and useradd lines from `auth.log` (both timestamp styles)
- [ ] Parse `sudo` lines into a `sudo_command` event (TODO in `parsers.py`), and write tests first
- [ ] Add a parser for Apache/nginx access logs (`access.log`) for web attacks from Kali
- [ ] Add a `--json` flag to `replay` that prints events as JSON lines

### Phase 2: Detection engineering in Python (weeks 4–6)
*Learn:* classes, dictionaries, `collections`, time windows, YAML.
- [x] `match` and `threshold` rules with ATT&CK tags
- [ ] Rule: `sudo` to a root shell (T1548.003)
- [ ] **Correlation rule type:** "brute force followed by a successful login from the same IP within 5 minutes" (this one is a strong interview story)
- [ ] Web rules: directory brute force (many 404s from one IP), SQL injection patterns in URLs
- [ ] Write each rule's test from a real Kali run in the lab

### Phase 3: Go fundamentals through the agent (weeks 7–10)
*Learn:* packages, structs, errors, slices, `net/http`, `go test`, goroutines and channels.
- [x] Tail a file, handle truncation, buffer and retry, ship batches
- [ ] Detect rotation by inode (TODO in `tail.go`)
- [ ] Exponential backoff, then a disk buffer so lines survive a restart (TODO in `main.go`)
- [ ] Tail several files at once, one goroutine each, feeding one shipper over a channel
- [ ] Receive syslog over UDP 514, so OPNsense can send its firewall logs

### Phase 4: Deploy and validate in the lab (weeks 11–12)
- [ ] Engine VM on the lab LAN; agent as a systemd service on the Linux test container
- [ ] Run Kali attacks against lab LAN targets (SSH brute force with Hydra, new account after access) under the safety routine
- [ ] **Compare with Wazuh:** for each attack, did LabSIEM alert, did Wazuh alert, how fast? Write it up as exercise 02

### Phase 5: Windows and Sysmon (weeks 13–16)
- [ ] Cross-compile the agent: `GOOS=windows GOARCH=amd64 go build`
- [ ] Read Sysmon events from the Windows Event Log on Windows Server 2022 and Windows 11
- [ ] Parse Sysmon event IDs 1 (process creation), 3 (network connection) and 11 (file create)
- [ ] Rules: encoded PowerShell (T1059.001), LSASS access (T1003.001), scheduled task creation (T1053.005)

### Phase 6: Harden and polish
- [ ] TLS between agent and engine (a self-signed lab CA)
- [ ] A small web dashboard (Flask or FastAPI) for alerts and event search
- [ ] Load test: how many events per second can it take? Profile the slow part
- [ ] Import a few [Sigma](https://github.com/SigmaHQ/sigma) rules and convert them to LabSIEM's format

## Learning resources

- **Python:** the [official tutorial](https://docs.python.org/3/tutorial/), then *Automate the Boring Stuff with Python* (free online). [regex101.com](https://regex101.com) for testing parser regexes.
- **Go:** [A Tour of Go](https://go.dev/tour/), [Go by Example](https://gobyexample.com), and *Learn Go with Tests* (free online), which fits this project's test-first approach.
- **Detection:** [MITRE ATT&CK](https://attack.mitre.org), the [Sigma rule repo](https://github.com/SigmaHQ/sigma) for ideas.

## Resume bullets (fill in the numbers as you go)

- Built a SIEM from scratch in **Python** and **Go**: a cross-platform log agent, a parsing and normalization pipeline, and a YAML detection engine with rules mapped to **MITRE ATT&CK**
- Wrote threshold and correlation detections for SSH brute force, privilege escalation and persistence; validated each against live attacks from Kali in an isolated lab
- Benchmarked detections against **Wazuh** on the same attack set: N of M techniques detected, mean time to alert X seconds
- Extended the agent to Windows to collect **Sysmon** telemetry, detecting encoded PowerShell and credential-dumping behavior
- Unit-tested both components with CI on GitHub Actions
