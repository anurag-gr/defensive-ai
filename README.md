# defensive-ai

[![CI](https://github.com/anurag-gr/defensive-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/anurag-gr/defensive-ai/actions/workflows/ci.yml)

An always-on security box that works with **no internet**. It checks a machine for weak spots, pieces separate alerts
together into one attack, and explains everything in plain language: **What we found / Why it matters / What we're
doing to protect you**. It runs on a Raspberry Pi 5 kit costing under $1,000 (see [docs/HARDWARE_BOM.md](docs/HARDWARE_BOM.md)).

- **Free:** pure Python plus PyYAML. No paid APIs, no cloud, no accounts.
- **Air-gapped:** all knowledge (MITRE ATT&CK-mapped attack patterns, vulnerability rules, playbooks) ships in the package.
  An internet guard blocks any outbound internet connection while the agent runs.
- **Safe by default:** every command only previews. Changes happen only with `--apply` (and admin rights). SSH hardening is
  staged, never auto-reloaded, so you can't lock yourself out.
- **Threat model:** [THREAT_MODEL.md](THREAT_MODEL.md).

## How it compares

Measured on 2026-11-27 against one deliberately outdated SSH server running in Docker on the same machine.
**These tools look at different things:** defensive-ai, nmap and nuclei talk to the *running service* over the network;
Trivy and Grype read the *packages inside the container image*; Lynis audits the *host's own configuration*.
Finding counts are therefore not a score. Full commands, methodology, and caveats: [COMPARISON.md](COMPARISON.md).

On an 8-core Intel Xeon with 15 GiB RAM, Debian 13, kernel 6.12, `defensive-ai --no-color scan` completed in
**1.11 s / 1.12 s / 1.12 s** (min / median / max of 3 timed runs) with a peak RSS of **25.6 MiB**.

| tool name | install method | scan time | findings surfaced (count and brief description) | RAM peak |
|---|---|---|---|---|
| defensive-ai 0.1.0 | `pip install -e .` in a venv (only dependency: PyYAML) | 1.11 / 1.12 / 1.12 s (min / median / max of 3) | **1** on the target: CRITICAL "OpenSSH 9.7 on port 2222 matches CVE-2024-6387" (version match from the SSH greeting, flagged as "may already be patched by your distro"). Also 3 findings that are **not** the target (pre-existing on this machine): Docker API on 2375 (CRITICAL), no active firewall (ACTION NEEDED), 9 other exposed ports (WARNING). Fully offline. | 25.6 MiB (26,172 KB) |
| nmap 7.95 `-sV --script vulners` | `apt install nmap` (Debian 7.95+dfsg-3; `vulners.nse` ships with it) | 0.28 / 0.28 / 0.52 s (min / median / max of 3) | Identified the service as "OpenSSH 9.7 (protocol 2.0)" and listed **164** vulners.com entries for CPE `openssh:9.7`: **35** unique CVE IDs (CVE-2024-6387 included, CVSS 8.1) and 129 entries tagged `*EXPLOIT*` (exploit/PoC references). Version-based only; it does not know about distro back-ports. Sends the CPE to vulners.com (needs internet). | 50.1 MiB (51,312 KB) |
| nuclei v3.11.1 (templates v10.5.3, default template set) | official release binary from GitHub; templates auto-downloaded free | 472.9 s (1 run; 7 min 53 s) | **3**, all severity *info*: `ssh-auth-methods` (publickey, keyboard-interactive), `ssh-server-enumeration` (banner `SSH-2.0-OpenSSH_9.7`), `ssh-sha1-hmac-algo`. No CVE finding: the template set has no CVE-2024-6387 template (checked with `grep -r CVE-2024-6387 ~/nuclei-templates`, no match). Most of the run time is the default set's HTTP templates being tried against a non-HTTP port. | 948.3 MiB (971,028 KB) |
| Trivy 0.76.2 (image mode, also measured) | official release binary from GitHub; vuln DB downloaded free | 0.11 / 0.14 / 0.17 s (min / median / max of 3, warm cache: image layers had been analysed once before) | **49** unique vulnerability IDs (114 package-level rows across 16 packages): 2 CRITICAL, 14 HIGH, 17 MEDIUM, 16 LOW (unique-ID severity). Includes CVE-2024-6387 on `openssh-server-common 9.7_p1-r3`, fixed in `9.7_p1-r4` (distro-aware). | 129.3 MiB (132,456 KB) |
| Grype 0.122.1 (image mode, also measured) | official release binary from GitHub; vuln DB downloaded free | 3.52 / 3.92 / 5.34 s (min / median / max of 3) | **102** unique vulnerability IDs (173 matches across 24 packages): 14 Critical, 44 High, 39 Medium, 5 Low (unique-ID severity). Includes CVE-2024-6387 on the openssh packages. Warned: "61 packages from EOL distro alpine 3.20.1". | 225.8 MiB (231,188 KB) |
| Lynis 3.1.7 `audit system --quick` (host audit, also measured) | `git clone` of CISOfy/lynis, checked out tag 3.1.7, run with sudo | 34.53 s (1 run) | **0 on the target.** Lynis audits the host it runs on, not other services' banners or container images; it reported "Checking running SSH daemon: NOT FOUND". Host results (not the target): 2 warnings (PKGS-7392 vulnerable host packages, LOGG-2138 klogd not running), 37 suggestions, hardening index 63, 239 tests. | 103.6 MiB (106,040 KB) |

Plain-language takeaway: on this target, every tool that understands OpenSSH versions caught CVE-2024-6387.
defensive-ai reported only that one, in plain language, offline, in about a second with ~26 MiB of RAM.
nmap+vulners, Trivy and Grype surfaced many more CVEs for the same software (nmap's list is version-based and needs
internet; Trivy and Grype read the image's packages and know which Alpine build has the fix). nuclei's default
templates only produced informational SSH facts. defensive-ai's bundled ruleset is small (5 banner rules) and missed
a second, older target during selection (see [COMPARISON.md](COMPARISON.md)), so it is a plain-language first pass,
not a replacement for these tools.

## Quick Start

One-command catch demo against a vulnerable local Docker target (needs Linux + Docker):

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
bash demo.sh
```

`demo.sh` starts a pinned, loopback-only OpenSSH 9.7 container, runs a read-only `defensive-ai scan`, and removes the
container when it finishes. If `defensive-ai` is not already installed, it creates a venv and installs this repo.
Run it with `bash demo.sh` (the file is not marked executable in the repository).

Install and everyday commands:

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
demo.sh                   one-command catch demo (Linux + Docker)
COMPARISON.md             measured comparison vs free open-source scanners
THREAT_MODEL.md           assets, attack surfaces, residual risks
docs/                     HARDWARE_BOM.md, FUNDING_BRIEF.md, ROADMAP.md, VULNHUNTER_BRIDGE.md
```

## Scope and limits
Version-based CVE matches are "likely" because distros backport fixes, so confirm them with your package manager. The scanner
inspects the machine it runs on. Network-wide sensing (Suricata/Zeek on a mirrored port) feeds `defend` as signals (see
[docs/ROADMAP.md](docs/ROADMAP.md)). Defensive use only. Licensed Apache-2.0.
