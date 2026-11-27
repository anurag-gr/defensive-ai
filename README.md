# defensive-ai

[![CI](https://github.com/anurag-gr/defensive-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/anurag-gr/defensive-ai/actions/workflows/ci.yml)

An always-on security check that works with **no internet**. It looks at the services and settings on a Linux
machine, flags known-vulnerable versions and risky configurations, and explains each one in plain language with a
suggested fix: **What we found / Why it matters / What to do**. One agent runs YAML playbooks that turn findings and
alerts into containment steps, previewed by default. It's pure Python plus PyYAML, needs no cloud or accounts, and is
small enough for a Raspberry Pi 5 ([docs/HARDWARE_BOM.md](docs/HARDWARE_BOM.md)).

## See it catch a real vulnerability (one command)

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
./demo.sh          # or: bash demo.sh
```

Needs Linux, Docker and python3. `demo.sh` starts a deliberately outdated OpenSSH 9.7p1 server (pinned by digest,
loopback-only, nobody can log in), installs defensive-ai into `./.venv` if needed, runs a read-only scan, prints the
target's finding with the suggested fix, and removes the container on exit, even on error or Ctrl-C. It exits 0 only
if the CVE-2024-6387 ("regreSSHion") finding was reported.

![demo.sh output: CRITICAL OpenSSH 9.7 on port 2222 matches CVE-2024-6387, with plain-language explanation and fix](docs/demo-terminal.png)

<sub>Rendered from a real run on 2026-11-27 (the full scan report in the middle is cut). The "other findings" are
real services on the test machine, not the demo target.</sub>

The fix text follows the evidence. Here `docker ps` (read-only, local daemon only) shows the port belongs to a
container, so it says to rebuild the image instead of suggesting `apt-get`. A Debian or Ubuntu tag in the
service's greeting gets the matching `apt-get` command. With no evidence, the advice stays generic.

## Speed and footprint

`defensive-ai --no-color scan` of the whole machine with the demo target running: **1.38 s / 1.39 s / 1.42 s** (min /
median / max of 3 timed runs), **27.8 MiB** peak RSS (`/usr/bin/time -v`). Measured 2026-11-27 on an 8-vCPU Intel Xeon
with 15 GiB RAM, Debian 13, kernel 6.12, as a non-root user. Most of the time is spent waiting up to 0.5 s on silent
ports while reading service greetings (56 listening TCP sockets on that machine). In a quick check, the same scan
with `--no-banners` took 0.15-0.19 s.

## How it compares

Same target, same machine. **These tools look at different things**, so finding counts aren't a score. Full commands,
methodology and caveats: [COMPARISON.md](COMPARISON.md).

| Tool | What it inspects | Internet needed | Scan time | Peak RAM | On the demo target |
|---|---|---|---|---|---|
| **defensive-ai** | live services (greetings) + host config | **no** | 1.38-1.42 s* | 27.8 MiB* | 1 CRITICAL: CVE-2024-6387, plain language + fix |
| nmap 7.95 + vulners | live service | yes (sends the CPE to vulners.com) | 0.28-0.52 s | 50.1 MiB | 35 unique CVEs for OpenSSH 9.7 (incl. CVE-2024-6387), version-based |
| nuclei 3.11.1 | live service | yes, to download templates | 472.9 s | 948.3 MiB | 3 *info* SSH facts, no CVE template for it |
| Trivy 0.76.2 | the container **image's packages** | yes, to download its vuln DB | 0.11-0.17 s | 129.3 MiB | 49 unique vuln IDs, distro-aware (knows 9.7_p1-r4 is fixed) |
| Grype 0.122.1 | the container **image's packages** | yes, to download its vuln DB | 3.52-5.34 s | 225.8 MiB | 102 unique vuln IDs (incl. CVE-2024-6387) |
| Lynis 3.1.7 | the host's own config | no | 34.53 s | 103.6 MiB | 0 (audits the host, not other services) |

<sub>*defensive-ai re-timed after the 2026-11-27 rule and fix-text update; the earlier benchmark run in COMPARISON.md
measured 1.11-1.12 s and 25.6 MiB on the same machine when it had fewer listening ports. An interleaved A/B run showed
the code change itself adds about 0.05 s and 1.5 MiB. The other rows are from that earlier benchmark.</sub>

## Why this is different

- **Fully offline.** All knowledge ships in the package: MITRE ATT&CK-mapped patterns, vulnerability and
  misconfiguration rules, and playbooks. An internet guard blocks outbound connections while the agent runs.
- **Tiny footprint.** About a second and under 30 MiB of RAM, with one dependency (PyYAML). It fits a Pi or an
  old mini PC that stays on all the time.
- **Plain-language findings with suggested fixes.** Every finding says what was found, why it matters to a
  non-expert, and what to do, using fix text based on evidence (container vs distro vs unknown).
- **Playbook-driven response.** One agent picks YAML playbooks, links related alerts into one incident, and
  plans containment such as firewall blocks, closing ports and staged SSH hardening. Everything is a preview
  until you pass `--apply`.

**What it doesn't do:** other tools find far more CVEs. nmap+vulners lists every CVE for a version but needs
internet. Trivy and Grype are distro-aware and thorough, but they scan images and packages, not the services
actually listening on a machine. defensive-ai's bundled ruleset is small (5 banner rules), and a version match is
reported as "likely" because distros backport fixes. Use it as an offline first pass that explains itself, alongside
those tools.

## Before / after examples

[examples/before-after/](examples/before-after/) has three reproducible Docker cases (`./run-all.sh`), each showing
plain-English output before and after a fix:

| Case | Caught before, gone after |
|---|---|
| SSH: `PermitRootLogin yes`, `PasswordAuthentication yes` vs hardened | CRITICAL root login, WARNING password login, WARNING too many tries |
| Docker API on `tcp://0.0.0.0:2375` vs local socket only | CRITICAL unencrypted Docker API reachable |
| Redis bound to `0.0.0.0` vs `127.0.0.1` | CRITICAL Redis reachable |

A "missing firewall" case was left out because it can't be shown honestly inside a container (see that README).

## Architecture

![Architecture: CLI, single agent, playbook engine, shared toolbox, offline scanner, VulnHunter connector, correlator and mitigation](architecture.svg)

Every box and arrow is taken from the source and cites its file. Threat model: [THREAT_MODEL.md](THREAT_MODEL.md).

## Install and everyday commands

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # offline: pip install --no-index --find-links ./wheels -e .
defensive-ai status         # is the box healthy and internet-free?
defensive-ai scan           # check this machine (read-only)
defensive-ai simulate       # watch the agent stop a made-up multi-vector attack
defensive-ai defend --signals examples/signals.json --auth-log /var/log/auth.log
defensive-ai playbooks --show multi-vector-defense
pip install pytest && pytest   # 65 tests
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
  platform_hints.py       evidence for fix text: docker-proxy / local `docker ps`, banner distro tag, os-release
  correlate.py            multi-vector correlation, auth.log parsing
  mitigate.py             dry-run/apply defensive actions (ufw / nftables / iptables)
  common.py               severity levels, version compare, air-gap guard
  data/attack_kb.json     27 ATT&CK techniques (defensive-only)
  data/local_vulns.json   offline port / banner / sshd / permission / component rules
  playbooks/*.yaml        5 operational playbooks
tests/                    pytest suite (65 tests)
examples/                 signals.json, auth.log, before-after/ (reproducible Docker cases)
demo.sh                   one-command catch demo (Linux + Docker)
architecture.svg          architecture diagram, from the source
COMPARISON.md             measured comparison vs free open-source scanners
THREAT_MODEL.md           assets, attack surfaces, residual risks
docs/                     HARDWARE_BOM.md, FUNDING_BRIEF.md, ROADMAP.md, VULNHUNTER_BRIDGE.md, demo-terminal.png
```

## Scope and limits
This project is the offline host-defense CLI. Defense against prompt injection and unsafe tool calls in AI agents is a
separate companion project. Version-based CVE matches are "likely" because distros backport fixes, so confirm them with
your package manager. The scanner inspects the machine it runs on (or a folder given with `--root`). Network-wide sensing
(Suricata/Zeek on a mirrored port) feeds `defend` as signals (see [docs/ROADMAP.md](docs/ROADMAP.md)). Defensive use
only. Licensed Apache-2.0.
