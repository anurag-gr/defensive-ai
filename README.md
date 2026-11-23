# defensive-ai

An always-on security box that works with **no internet**. It checks a machine for weak spots, pieces separate alerts
together into one attack, and explains everything in plain language: **What we found / Why it matters / What we're
doing to protect you**. It runs on a Raspberry Pi 5 kit costing under $1,000 (see [docs/HARDWARE_BOM.md](docs/HARDWARE_BOM.md)).

- **Free:** pure Python plus PyYAML. No paid APIs, no cloud, no accounts.
- **Air-gapped:** all knowledge (MITRE ATT&CK-mapped attack patterns, vulnerability rules, playbooks) ships in the package.
  An internet guard blocks any outbound internet connection while the agent runs.
- **Safe by default:** every command only previews. Changes happen only with `--apply` (and admin rights). SSH hardening is
  staged, never auto-reloaded, so you can't lock yourself out.

## Quickstart

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # offline: pip install --no-index --find-links ./wheels -e .
defensive-ai status         # is the box healthy and internet-free?
defensive-ai scan           # check this machine (read-only)
defensive-ai simulate       # watch the agent stop a made-up multi-vector attack
defensive-ai defend --signals examples/signals.json --auth-log /var/log/auth.log
defensive-ai playbooks --show multi-vector-defense
pip install pytest && pytest   # 51 tests
```

Add `--report out.md`, `--json out.json` or `--sarif out.sarif` to save a report, and `--fail-on CRITICAL` to use it in scripts.

### Sample output (`defensive-ai simulate`)
```
[CRIT] CRITICAL  INC-001: multi-vector attack, danger score 10.0/10
  What we found:    Activity linked to 198.51.100.23: scanned for open doors (ports); then tried
    to guess SSH passwords; then tried one password against many accounts; then successfully
    logged in after many failed guesses; then tried to read the stored password file; then
    started regularly 'phoning home' to an outside server; then sent a large amount of data out.
  Attack stages:    Initial Access -> ... -> Command and Control -> Exfiltration
  ATT&CK:           T1003; T1041; T1046; T1071; T1078; T1110; T1110.001; T1110.003
[WARN] WARNING  INC-002: single alert, danger score 4.0/10

What we're doing to protect you
- Block all incoming traffic from 198.51.100.23.          Status: READY (run again with --apply to do it)
- Stop this network from sending anything to 203.0.113.50. Status: READY
- Lock the account 'backup' and end its sessions.          Status: ACTION NEEDED: a person must do this
```

## How it works: one agent, playbooks, one toolbox

There is **one agent** (`agent.py`), not a swarm of bots. For each job it looks at what it knows, picks the playbook that
fits, runs that playbook's steps with tools from the **shared toolbox**, then decides again. One working memory means no
context is split between bots and there is no bot-to-bot handoff to go wrong.

| Playbook (`src/defensive_ai/playbooks/*.yaml`) | Runs when |
|---|---|
| `local-vuln-triage` | `scan`: VulnHunter results (if any) + built-in scanner -> ATT&CK -> fixes |
| `multi-vector-defense` | `defend`/`simulate`: correlate alerts by attacker/target/time, score by severity + attack stages + blast radius, contain worst first |
| `port-and-service-lockdown` | ATT&CK T1046/T1595/T1133/T1190/T1210/T1562.004 seen: close risky ports, enable firewall |
| `credential-and-brute-force` | T1110.x/T1078/T1003/T1552.004 seen: block guessing sources, require SSH keys, lock broken-into accounts |
| `airgap-health-check` | `status`: offline KB, rules, playbooks, scanner self-test, internet guard |

Toolbox (`toolbox.py`): `scan_local_system`, `lookup_attack_pattern`, `correlate_signals`, `run_mitigation`,
`write_report`, `check_airgap_readiness`. Add your own playbooks with `DEFENSIVE_AI_PLAYBOOKS=/path/to/dir`.

**VulnHunter:** Capital One's VulnHunter (https://github.com/capitalone/VulnHunter) is a source-code scanner that needs
paid frontier-model access, so the box imports its results (or talks to an on-site bridge) and otherwise falls back to
the free built-in scanner. See [docs/VULNHUNTER_BRIDGE.md](docs/VULNHUNTER_BRIDGE.md).

## Layout
```
pyproject.toml            console script: defensive-ai
src/defensive_ai/
  cli.py                  plain-language CLI
  agent.py                the single defensive agent + attack simulation
  toolbox.py              shared tools used by playbooks
  playbooks.py            YAML playbook loader/executor
  scanner.py              VulnHunter connector + offline local scanner
  correlate.py            multi-vector correlation, auth.log parsing
  mitigate.py             dry-run/apply defensive actions (ufw / nftables / iptables)
  common.py               severity levels, version compare, air-gap guard
  data/attack_kb.json     27 ATT&CK techniques (defensive-only)
  data/local_vulns.json   offline port / banner / sshd / permission / component rules
  playbooks/*.yaml        5 operational playbooks
tests/                    pytest suite (51 tests)
examples/                 signals.json, auth.log
docs/                     HARDWARE_BOM.md, FUNDING_BRIEF.md, ROADMAP.md, VULNHUNTER_BRIDGE.md
```

## Scope and limits
Version-based CVE matches are "likely" because distros backport fixes, so confirm them with your package manager. The scanner
inspects the machine it runs on. Network-wide sensing (Suricata/Zeek on a mirrored port) feeds `defend` as signals (see
[docs/ROADMAP.md](docs/ROADMAP.md)). Defensive use only. Licensed Apache-2.0.
