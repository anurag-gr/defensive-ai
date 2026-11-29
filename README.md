<div align="center">

# defensive-ai

**An offline host-security scanner that tells you *how* it knows.**

Distro-aware CVE checks · exposed AI-infrastructure checks (Ollama, Docker API, MCP, Open WebUI) · evidence-graded findings · fixes that verify themselves and roll back

[![CI](https://github.com/anurag-gr/defensive-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/anurag-gr/defensive-ai/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fanurag-gr%2Fdefensive-ai%2Fmain%2Fpyproject.toml&query=%24.project.version&label=version&color=blue)](CHANGELOG.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Network at scan time: none](https://img.shields.io/badge/network%20at%20scan%20time-none-2ea44f.svg)](THREAT_MODEL.md)
[![Results: pre-registered](https://img.shields.io/badge/results-pre--registered-8957e5.svg)](PREREGISTRATION.md)

[Quickstart](#try-it-in-one-command) · [Results](#results) · [How it works](#how-it-works) · [Prior art](#prior-art-and-what-is-different) · [Limitations](#limitations) · [Threat model](THREAT_MODEL.md) · [Changelog](CHANGELOG.md)

</div>

<!-- BEGIN:claim -->
**defensive-ai is a fully offline host-security scanner.** It never fetches data while scanning, grades the evidence behind every finding (a version-banner match is capped at WARNING), checks for exposed AI infrastructure (Ollama, Docker API, MCP HTTP/SSE, Open WebUI, OpenClaw), and fixes through playbooks that show a diff, back the file up, re-scan to verify and roll back.

Distro-aware package matching is not new: Trivy does it too, and it also had 0/267 false positives here (Trivy needs internet to download its vulnerability database; defensive-ai reads offline snapshots). On a preregistered OpenSSH corpus of 267 not-affected pairs in a 310-pair corpus (62 images × 5 CVEs), checking the installed package against the distro's own security data cut false positives from 71/267 to 2/267 **versus naive version-only matching** (with 0 false negatives each; the 95% intervals do not overlap on all labels or tracker-only labels, so H5b is supported). Sensitivity is 43/43 (100.00%, 95% CI 91.80-100.00%) on the affected pairs.

| Method (same corpus) | False positives on the 267 not-affected pairs | Detected on the 43 affected pairs (sensitivity) |
|---|---|---|
| naive version-only matching (`scan --version-only`) | 71/267 (26.59%, 95% CI 21.65-32.20%) | 43/43 (100.00%, 95% CI 91.80-100.00%) |
| defensive-ai distro-aware (`scan`) | 2/267 (0.75%, 95% CI 0.21-2.69%) | 43/43 (100.00%, 95% CI 91.80-100.00%) |
| Trivy (reported, not in the decision) | 0/267 (0.00%, 95% CI 0.00-1.42%) | 43/43 (100.00%, 95% CI 91.80-100.00%) |

The earlier 50-pair run was inconclusive: version-only 10/40 (25.00%, 95% CI 14.19-40.19%) vs distro-aware 2/40 (5.00%, 95% CI 1.38-16.50%), intervals overlapped (H5: inconclusive). Source: [results/h5b.json](results/h5b.json), [results/corpus.json](results/corpus.json).
<!-- END:claim -->

> **Portfolio thesis:** "Can an everyday laptop run an AI agent that is both safe and cheap?" ToolStrike attacks the
> agent, the Skill Packager guard defends it, the Cost Ladder measures what that safety costs in joules, Defensive AI
> secures the host it runs on.

An always-on security check that works with **no internet**. It looks at the services and settings on a Linux
machine, flags known-vulnerable versions, risky configurations and exposed AI infrastructure (Ollama, Open WebUI, MCP HTTP/SSE servers, the OpenClaw gateway, the Docker API),
and explains each one in plain language with a suggested fix: **What we found / Why it matters / What to do**. Every
finding carries an **evidence grade** saying how we know. One agent runs YAML playbooks that turn findings and alerts
into containment steps, previewed by default. It's pure Python plus PyYAML, needs no cloud or accounts, and is small
enough for a Raspberry Pi 5 ([docs/HARDWARE_BOM.md](docs/HARDWARE_BOM.md)).

![demo.sh output: CRITICAL OpenSSH on port 2222 is vulnerable to CVE-2024-6387, evidence verified_package, openssh-server 1:8.9p1-3 read with docker exec dpkg-query, Ubuntu jammy fixed it in 1:8.9p1-3ubuntu0.10](docs/demo.gif)

<sub>Real recording of `./demo.sh` on the Ubuntu 22.04 target (date, command and notes in
[results/raw/demo-gif/](results/raw/demo-gif/)). The "other findings" (Docker API on this machine, no firewall, other
open ports) are from the box that ran the demo, because `demo.sh` scans the whole host, not only the target.</sub>

## Try it in one command

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
./demo.sh          # or: bash demo.sh
```

Or install just the CLI and scan your own machine (read-only by default). This needs only Linux and
Python 3.10 or newer, not Docker:

```bash
pipx install git+https://github.com/anurag-gr/defensive-ai.git    # or: pip install git+https://github.com/anurag-gr/defensive-ai.git
defensive-ai status && defensive-ai scan
```

The demo (`./demo.sh`) needs Linux, Docker and python3 (and internet once, to build the target image). It builds
[`corpus/ubuntu-22.04-vulnerable`](corpus/ubuntu-22.04-vulnerable/Dockerfile): Ubuntu 22.04 (pinned by digest) with
Ubuntu's own `openssh-server 1:8.9p1-3` from the jammy release pocket, older than the CVE-2024-6387 ("regreSSHion")
fix `1:8.9p1-3ubuntu0.10`. It runs it on loopback only (nobody can log in), installs defensive-ai into `./.venv` if
needed, runs a read-only scan, prints the target's findings with evidence and fix, and removes the container on exit,
even on error or Ctrl-C. It exits 0 only if CVE-2024-6387 was reported as `verified_package`.

**Why this one is CRITICAL:** the SSH greeting alone (`OpenSSH_8.9p1 Ubuntu-3`) would only justify WARNING
(`banner_only`), because distros patch packages without changing that version string. Here the port belongs to a local
container, so the scanner runs `docker exec <container> dpkg-query -W openssh-server` (read-only, local daemon only),
gets `1:8.9p1-3`, and compares it with Debian version rules against the bundled offline Ubuntu security snapshot,
which says jammy fixed CVE-2024-6387 in `1:8.9p1-3ubuntu0.10`. Installed is older, so the finding is
`verified_package` at the rule's CRITICAL. An installed version at or above the fix is reported as OK
("not affected") instead of a false alarm (see the H5b and H5 results below).

The fix text follows the evidence too. Here `docker ps` (read-only, local daemon only) shows the port belongs to a
container, so it says to rebuild the image instead of suggesting `apt-get`. A Debian or Ubuntu tag in the
service's greeting gets the matching `apt-get` command. With no evidence, the advice stays generic.

## Results

### H5b labeled corpus (preregistered)

<!-- BEGIN:h5b -->
| Label set | Method | False positives (of not-affected) | False negatives (of affected) |
|---|---|---|---|
| all labels (n=310) | version-only (`scan --version-only`) | 71/267 (26.59%, 95% CI 21.65-32.20%) | 0/43 (0.00%, 95% CI 0.00-8.20%) |
| all labels (n=310) | distro-aware (`scan`) | 2/267 (0.75%, 95% CI 0.21-2.69%) | 0/43 (0.00%, 95% CI 0.00-8.20%) |
| all labels (n=310) | Trivy 0.76.2 (not in the H5b decision) | 0/267 (0.00%, 95% CI 0.00-1.42%) | 0/43 (0.00%, 95% CI 0.00-8.20%) |
| tracker-only labels (n=277) | version-only (`scan --version-only`) | 71/234 (30.34%, 95% CI 24.81-36.51%) | 0/43 (0.00%, 95% CI 0.00-8.20%) |
| tracker-only labels (n=277) | distro-aware (`scan`) | 2/234 (0.85%, 95% CI 0.23-3.06%) | 0/43 (0.00%, 95% CI 0.00-8.20%) |
| tracker-only labels (n=277) | Trivy 0.76.2 (not in the H5b decision) | 0/234 (0.00%, 95% CI 0.00-1.62%) | 0/43 (0.00%, 95% CI 0.00-8.20%) |

310 (image, CVE) pairs from 62 official point-in-time openssh-server images (Ubuntu 20.04/22.04/24.04, Debian 11/12/13) × 5 OpenSSH CVEs. Distro-aware calls: 110 `verified_package`, 4 fell back to `banner_only` (no snapshot verdict: Debian 11), 196 out of the version range (same call as version-only). Scanned 2026-11-27T20:21:06-05:00 to 2026-11-27T20:24:57-05:00 from commit `59bc635`. Source: [results/h5b.json](results/h5b.json) (raw files in `results/raw/h5b/`).

| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | H5b holds on this set? |
|---|---|---|---|
| all labels (n=310) | yes (A 21.65-32.20%, B 0.21-2.69%) | yes (0 vs 0) | yes |
| tracker-only labels (n=277) | yes (A 24.81-36.51%, B 0.23-3.06%) | yes (0 vs 0) | yes |

**Outcome: H5b supported** (rule: supported only if it holds on both label sets (all labels AND tracker-only), otherwise inconclusive (PREREGISTRATION.md H5b)). Preregistration commit `59bc635`. Source: [results/h5b.json](results/h5b.json).
<!-- END:h5b -->

A false positive here is a CVE reported for an image whose distro tracker says the installed package is not affected;
a false negative is a missed CVE the tracker says affects it. Labels and their sources: [corpus/h5b/](corpus/h5b/README.md).

### H5 labeled corpus (earlier run, inconclusive)

<!-- BEGIN:corpus -->
| Label set | Method | False positives (of not-affected) | False negatives (of affected) |
|---|---|---|---|
| all labels (n=50) | version-only (`scan --version-only`) | 10/40 (25.00%, 95% CI 14.19-40.19%) | 0/10 (0.00%, 95% CI 0.00-27.75%) |
| all labels (n=50) | distro-aware (`scan`) | 2/40 (5.00%, 95% CI 1.38-16.50%) | 0/10 (0.00%, 95% CI 0.00-27.75%) |
| all labels (n=50) | Trivy 0.76.2 (not in the H5 decision) | 0/40 (0.00%, 95% CI 0.00-8.76%) | 0/10 (0.00%, 95% CI 0.00-27.75%) |
| tracker-only labels (n=44) | version-only (`scan --version-only`) | 10/34 (29.41%, 95% CI 16.83-46.17%) | 0/10 (0.00%, 95% CI 0.00-27.75%) |
| tracker-only labels (n=44) | distro-aware (`scan`) | 2/34 (5.88%, 95% CI 1.63-19.09%) | 0/10 (0.00%, 95% CI 0.00-27.75%) |
| tracker-only labels (n=44) | Trivy 0.76.2 (not in the H5 decision) | 0/34 (0.00%, 95% CI 0.00-10.15%) | 0/10 (0.00%, 95% CI 0.00-27.75%) |

50 (image, CVE) pairs from 10 images (Ubuntu 20.04/22.04/24.04, Debian 11/12, each security-updated and older openssh-server) × 5 OpenSSH CVEs. Distro-aware calls: 16 `verified_package`, 4 fell back to `banner_only` (no snapshot verdict: Debian 11), 30 out of the version range (same call as version-only). Scanned 2026-11-27T14:29:51-05:00 to 2026-11-27T14:30:43-05:00 from commit `6fadeac`. Source: [results/corpus.json](results/corpus.json) (raw files in `results/raw/corpus/`).
<!-- END:corpus -->

Same FP/FN definition as H5b. Labels and their sources: [corpus/](corpus/README.md).

### Speed and footprint

<!-- BEGIN:headline -->
`defensive-ai --no-color scan` of the whole machine with the demo target (`dai-demo-target:ubuntu-22.04-openssh-8.9p1-3`) running: **1.3 s / 1.3 s / 1.3 s** (min / median / max of 3 timed runs), **28.1 MiB** peak RSS (`/usr/bin/time -v`). Measured 2026-11-27T14:12:30-05:00 on 8 vCPU Intel(R) Xeon(R) Processor (KVM VM), 15.6 GiB RAM, Debian GNU/Linux 13 (trixie), Linux 6.12.113+ x86_64, Python 3.13.5, with 43 listening TCP sockets on the machine. Target result: `CVE-2024-6387-2222` reported as CRITICAL (verified_package, installed 1:8.9p1-3, fixed in 1:8.9p1-3ubuntu0.10); `CVE-2023-48795-2222` reported as WARNING (verified_package, installed 1:8.9p1-3, fixed in 1:8.9p1-3ubuntu0.5).
Source: [results/timing.json](results/timing.json), [results/machine.json](results/machine.json) (raw files in `results/raw/timing/`).
<!-- END:headline -->

### Compared with other free scanners

Same target, same machine, one time window. **These tools look at different things** (live service, image packages,
host configuration), so finding counts aren't a score. Commands, data versions and caveats: [COMPARISON.md](COMPARISON.md).

<!-- BEGIN:comparison -->
| Tool | What it inspects | Internet needed | Scan time (min-max s, runs) | Peak RSS (MiB) | On the target |
|---|---|---|---|---|---|
| **defensive-ai** | live services (greetings) + host config | **no** | 1.47-1.65 (3) | 28.1 | CVE-2024-6387 CRITICAL (verified_package); CVE-2023-48795 WARNING (verified_package) |
| nmap 7.95 + vulners | live service | yes (sends the CPE to vulners.com) | 0.34-0.44 (3) | 50.4 | 38 unique CVE IDs from 186 vulners entries; CVE-2024-6387 listed, CVE-2023-48795 listed |
| nuclei 3.11.1 | live service | yes, to download templates | 472.01-472.01 (1) | 738.8 | 4 results (3 info); CVE-2024-6387 not listed, CVE-2023-48795 listed |
| Trivy 0.76.2 | container image packages | yes, to download its vuln DB | 0.13-0.16 (3) | 128.6 | 75 unique vulnerability IDs; CVE-2024-6387 listed, CVE-2023-48795 listed |
| Grype 0.122.1 | container image packages | yes, to download its vuln DB | 3.19-3.93 (3) | 233.9 | 126 unique vulnerability IDs; CVE-2024-6387 listed, CVE-2023-48795 listed |
| Lynis 3.1.7 | host configuration | no | 41.89-41.89 (1) | 103.4 | 0 on the target (audits the host): 2 host warnings, 37 suggestions; CVE-2024-6387 not listed, CVE-2023-48795 not listed |
| Snyk | - | - | - | - | not run (no account) |

Target: dai-demo-target:ubuntu-22.04-openssh-8.9p1-3 (built from corpus/ubuntu-22.04-vulnerable) (openssh-server=1:8.9p1-3, greeting SSH-2.0-OpenSSH_8.9p1 Ubuntu-3) on 127.0.0.1:2222. Measured 2026-11-27T14:32:08-05:00 to 2026-11-27T14:41:01-05:00 (one window, same machine). Source: [results/comparison.json](results/comparison.json) (raw files in `results/raw/comparison-ubuntu-target/`).
<!-- END:comparison -->

<details><summary>Archive: the earlier comparison on the Alpine target (before <code>verified_package</code>)</summary>

<!-- BEGIN:comparison_archive -->
| Tool | What it inspects | Internet needed | Scan time (min-max s, runs) | Peak RSS (MiB) | On the target |
|---|---|---|---|---|---|
| **defensive-ai** | live services (greetings) + host config | **no** | 1.39-1.4 (3) | 27.6 | CVE-2024-6387 WARNING (banner_only) |
| nmap 7.95 + vulners | live service | yes (sends the CPE to vulners.com) | 0.28-0.52 (3) | 50.1 | 35 unique CVE IDs from 164 vulners entries; CVE-2024-6387 listed, CVE-2023-48795 not listed |
| nuclei 3.11.1 | live service | yes, to download templates | 472.87-472.87 (1) | 948.3 | 3 results (3 info); CVE-2024-6387 not listed, CVE-2023-48795 not listed |
| Trivy 0.76.2 | container image packages | yes, to download its vuln DB | 0.11-0.17 (3) | 129.4 | 49 unique vulnerability IDs; CVE-2024-6387 listed, CVE-2023-48795 not listed |
| Grype 0.122.1 | container image packages | yes, to download its vuln DB | 3.52-5.34 (3) | 225.8 | 102 unique vulnerability IDs; CVE-2024-6387 listed, CVE-2023-48795 not listed |
| Lynis 3.1.7 | host configuration | no | 34.53-34.53 (1) | 103.6 | 0 on the target (audits the host): 2 host warnings, 37 suggestions; CVE-2024-6387 not listed, CVE-2023-48795 not listed |

Target: linuxserver/openssh-server:version-9.7_p1-r3 (OpenSSH 9.7p1, Alpine 3.20.1) on 127.0.0.1:2222. Source: [results/comparison_alpine_archive.json](results/comparison_alpine_archive.json) (raw files in `results/raw/comparison/`, measured 2026-11-27 (America/New_York), see COMPARISON.md for commands and methodology; defensive-ai row from `results/raw/timing-alpine-target/`, measured 2026-11-27T13:25:02-05:00, before `verified_package` existed).
<!-- END:comparison_archive -->

</details>

### Laptop-like setup with an exposed Ollama

Ubuntu 22.04 with security-updated OpenSSH plus a stock Ollama container (no model pulled) listening on every
interface, as the official image does by default. Both run in one `--network none` namespace, so nothing is reachable
from any network; the scanner reads a snapshot of their sockets, process environments and sshd config
([scripts/laptop_scan.sh](scripts/laptop_scan.sh)).

<!-- BEGIN:laptop -->
| Severity | Finding | Evidence |
|---|---|---|
| ACTION NEEDED | Ollama API port 11434 is reachable from the network | config_observed |
| WARNING | SSH is reachable from the network | config_observed |
| WARNING | SSH setting 'maxauthtries' is risky | config_observed |
| WARNING | SSH setting 'x11forwarding' is risky | config_observed |

Setup: Ubuntu 22.04, openssh-server 1:8.9p1-3ubuntu0.18, Ollama `sha256:1cabd20e1762...` with 0 models, network `none` and 0 published ports (not reachable from anywhere). Scanned 2026-11-27T14:41:24-05:00. Source: [results/laptop.json](results/laptop.json) (raw files in `results/raw/laptop/`).
<!-- END:laptop -->

## How it works

![Architecture: CLI, single agent, playbook engine, shared toolbox, offline scanner, VulnHunter connector, correlator and mitigation](architecture.svg)

Every box and arrow is taken from the source and cites its file. Threat model: [THREAT_MODEL.md](THREAT_MODEL.md).

### Evidence grades

| Grade | Meaning | Today |
|---|---|---|
| `verified_package` | installed package version read locally (`docker exec <container> dpkg-query -W` for a port that belongs to a local container) and compared with Debian's version rules against the distro's own security data; says "vulnerable" (rule severity) or "not affected" (OK) | OpenSSH CVE rules on Debian/Ubuntu containers, when a distro snapshot has an entry for that CVE |
| `banner_only` | only a banner or version string is known. Text says "possible — version match only; your distro may have patched it", and severity never goes above WARNING | OpenSSH/vsftpd/ProFTPD/Exim greetings, `sudo -V`, `pkexec --version` |
| `config_observed` | a fact read directly: listening socket, environment variable, config file line, file mode | ports, Docker API, Ollama, MCP HTTP/SSE, Open WebUI, OpenClaw, sshd settings, firewall, permissions |
| `code_pattern` | a source-code match, not verified at runtime; severity never goes above WARNING | imported VulnHunter findings |
| `event_observed` | a log, process or network event seen directly | `defend` / `simulate` incidents |

The grade appears in the text report (`Evidence:` line), in `--json` (field `evidence_grade`, schema
[`schemas/findings-v2.json`](schemas/findings-v2.json), checked in CI) and in `--sarif` (`properties.evidence_grade`).
`data_snapshot_sha256` is the hash of the distro security snapshot a finding used (null when none was used), and
`rules_sha256` is the hash of the bundled rules file ([schemas/README.md](schemas/README.md)).

### Distro security data (offline)

`verified_package` needs the distro's own security data, read from an offline snapshot; scans never use the network.

- **Ubuntu** (focal, jammy, noble; source package `openssh`): bundled as
  [`src/defensive_ai/data/distro/ubuntu-oval.json`](src/defensive_ai/data/distro/README.md), an adapted extract of
  Canonical's [Ubuntu CVE OVAL data](https://security-metadata.canonical.com/oval/), Copyright (C) Canonical Ltd.,
  licensed [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) and shared under the same license. See [NOTICE](NOTICE).
- **Debian** (bullseye, bookworm, trixie): **not bundled**, because the
  [Debian Security Tracker](https://security-tracker.debian.org/tracker/data/json) states no license. Run
  `defensive-ai update-data --distro debian` to download it into `~/.local/share/defensive-ai/distro/`.

`defensive-ai update-data` is the only command that uses the network. The download date and sha256 of every snapshot
used for this repo's results are recorded in [`src/defensive_ai/data/LOCK.json`](src/defensive_ai/data/LOCK.json); each
finding's `data_snapshot_sha256` is the sha256 of the snapshot it used. Without a snapshot entry for a CVE, the finding
stays `banner_only`.

### CISA KEV and FIRST EPSS (offline, per finding)

Each finding that has a CVE also shows whether it is in CISA's Known Exploited Vulnerabilities catalog and its FIRST
EPSS score, read from offline snapshots. Scans never fetch these feeds.

- **CISA KEV** is U.S. government public-domain data, distributed under [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt).
  A compact extract is bundled as [`src/defensive_ai/data/kev.json`](src/defensive_ai/data/kev.json)
  (date added for every catalog CVE, plus details for this ruleset's CVEs). LOCK.json records the extract sha256 and
  the sha256 of the [full official JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json).
  Use of the catalog is not an endorsement by CISA or DHS and does not grant use of the CISA logo or DHS seal.
- **FIRST EPSS** is **not bundled**. Scores are [published freely](https://www.first.org/epss/data) and
  [attribution is requested](https://www.first.org/epss/faq), but the [FIRST Services Terms of Use](https://www.first.org/about/policies/terms)
  (v1.0.0, September 2023) are a limited, revocable license and do not clearly allow redistributing the daily CSV
  (hosted at epss.empiricalsecurity.com) in a third-party repository. Run `defensive-ai update-data --set epss` to
  download a snapshot into `~/.local/share/defensive-ai/feeds/`; only the date and full-file sha256 are recorded in
  LOCK.json. See [NOTICE](NOTICE).

Refresh: `defensive-ai update-data --set kev --out src/defensive_ai/data --lock src/defensive_ai/data/LOCK.json`
and `defensive-ai update-data --set epss --lock src/defensive_ai/data/LOCK.json`.

### One agent, playbooks, one toolbox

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

### Rules

<!-- BEGIN:rules -->
Generated from [`src/defensive_ai/data/local_vulns.json`](src/defensive_ai/data/local_vulns.json) (ruleset `2026.11.27d`) and `src/defensive_ai/ai_infra.py` by `scripts/render_readme.py`.

**Evidence rule:** a `banner_only` finding can never be reported above **WARNING**. The only way above it is `verified_package`: the installed package version read locally and matched against the distro's own security data. There are no other exceptions.

| CVE / check | Matches | Evidence | Rule severity | Reported at most | Source |
|---|---|---|---|---|---|
| CVE-2024-6387 | OpenSSH version in the service greeting: 8.5p1 ≤ v < 9.8 or v < 4.4 | banner_only; verified_package when `openssh-server` is read from a Debian/Ubuntu container | CRITICAL | WARNING (banner_only); CRITICAL (verified_package) | https://nvd.nist.gov/vuln/detail/CVE-2024-6387 |
| CVE-2018-15473 | OpenSSH version in the service greeting: v < 7.8 | banner_only; verified_package when `openssh-server` is read from a Debian/Ubuntu container | WARNING | WARNING (banner_only); WARNING (verified_package) | https://nvd.nist.gov/vuln/detail/CVE-2018-15473 |
| CVE-2011-2523 | vsftpd version in the service greeting: 2.3.4 ≤ v < 2.3.5 | banner_only | CRITICAL | WARNING | https://nvd.nist.gov/vuln/detail/CVE-2011-2523 |
| CVE-2015-3306 | ProFTPD version in the service greeting: 1.3.5 ≤ v < 1.3.5.1 | banner_only | CRITICAL | WARNING | https://nvd.nist.gov/vuln/detail/CVE-2015-3306 |
| CVE-2019-10149 | Exim version in the service greeting: 4.87 ≤ v < 4.92 | banner_only | CRITICAL | WARNING | https://nvd.nist.gov/vuln/detail/CVE-2019-10149 |
| CVE-2023-48795 | OpenSSH version in the service greeting: v < 9.6 | banner_only; verified_package when `openssh-server` is read from a Debian/Ubuntu container | WARNING | WARNING (banner_only); WARNING (verified_package) | https://nvd.nist.gov/vuln/detail/CVE-2023-48795 |
| CVE-2021-41617 | OpenSSH version in the service greeting: 6.2 ≤ v < 8.8 | banner_only; verified_package when `openssh-server` is read from a Debian/Ubuntu container | WARNING | WARNING (banner_only); WARNING (verified_package) | https://nvd.nist.gov/vuln/detail/CVE-2021-41617 |
| CVE-2025-26466 | OpenSSH version in the service greeting: 9.5p1 ≤ v < 9.9p2 | banner_only; verified_package when `openssh-server` is read from a Debian/Ubuntu container | WARNING | WARNING (banner_only); WARNING (verified_package) | https://nvd.nist.gov/vuln/detail/CVE-2025-26466 |
| CVE-2021-3156 | `sudo -V` reports sudo version 1.8.2 ≤ v < 1.9.5p2 | banner_only | CRITICAL | WARNING | https://nvd.nist.gov/vuln/detail/CVE-2021-3156 |
| CVE-2021-4034 | `pkexec --version` reports pkexec version v < 0.120 | banner_only | WARNING | WARNING | https://nvd.nist.gov/vuln/detail/CVE-2021-4034 |
| port tcp/23 (Telnet) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL |  |
| port tcp/21 (FTP) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port tcp/22 (SSH) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port tcp/3389 (Remote Desktop (RDP)) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL |  |
| port tcp/5900 (VNC remote screen) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL |  |
| port tcp/445 (Windows file sharing (SMB)) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port tcp/139 (NetBIOS file sharing) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port tcp/6379 (Redis database) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL |  |
| port tcp/27017 (MongoDB database) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL |  |
| port tcp/9200 (Elasticsearch) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL |  |
| port tcp/11211 (Memcached) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port tcp/2375 (Docker API (unencrypted)) | listening on a non-loopback address | config_observed | CRITICAL | CRITICAL | https://docs.docker.com/engine/daemon/remote-access/ |
| port tcp/3306 (MySQL/MariaDB database) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port tcp/5432 (PostgreSQL database) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port udp/161 (SNMP) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| port udp/69 (TFTP) | listening on a non-loopback address | config_observed | WARNING | WARNING |  |
| Ollama exposed | listener on 11434/tcp (or the OLLAMA_HOST port) on a non-loopback address | config_observed | ACTION NEEDED | ACTION NEEDED | https://docs.ollama.com/api/authentication |
| Ollama configured open | OLLAMA_HOST in a systemd unit/drop-in or an `ollama` process environment binds a non-loopback address, nothing listening yet | config_observed | WARNING | WARNING | https://docs.ollama.com/faq#how-can-i-expose-ollama-on-my-network |
| MCP HTTP/SSE exposed | MCP server on the HTTP, SSE, or Streamable HTTP transport bound beyond loopback (FastMCP env/CLI or fastmcp.json, plus a listening socket) | config_observed | ACTION NEEDED | ACTION NEEDED | https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http |
| MCP HTTP/SSE configured open | same identification, host is non-loopback, nothing listening yet | config_observed | WARNING | WARNING | https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http |
| Open WebUI auth disabled | WEBUI_AUTH set to a value other than True (documented: WEBUI_AUTH=False disables authentication) | config_observed | ACTION NEEDED (WARNING if loopback-only and not listening) | ACTION NEEDED (WARNING if loopback-only and not listening) | https://docs.openwebui.com/reference/env-configuration/#webui_auth |
| OpenClaw gateway exposed | OpenClaw gateway (default port 18789) listening or bound beyond loopback; ACTION NEEDED if auth is off or missing, WARNING if auth is configured | config_observed | ACTION NEEDED / WARNING | ACTION NEEDED / WARNING | https://docs.openclaw.ai/gateway/security/network-exposure |
| OpenClaw auth disabled | gateway.auth.mode is "none" in openclaw.json (official path ~/.openclaw/openclaw.json) | config_observed | ACTION NEEDED if also bound beyond loopback, else WARNING | ACTION NEEDED if also bound beyond loopback, else WARNING | https://docs.openclaw.ai/gateway/config-gateway |
| sshd permitrootlogin | sshd_config: permitrootlogin in ['yes'] | config_observed | CRITICAL | CRITICAL | |
| sshd passwordauthentication | sshd_config: passwordauthentication in ['yes'] (or unset) | config_observed | WARNING | WARNING | |
| sshd permitemptypasswords | sshd_config: permitemptypasswords in ['yes'] | config_observed | CRITICAL | CRITICAL | |
| sshd x11forwarding | sshd_config: x11forwarding in ['yes'] | config_observed | WARNING | WARNING | |
| sshd maxauthtries | sshd_config: maxauthtries > 4 (unset counts as 6) | config_observed | WARNING | WARNING | |
| permissions /etc/shadow | mode wider than 640 | config_observed | CRITICAL | CRITICAL | |
| permissions /etc/gshadow | mode wider than 640 | config_observed | CRITICAL | CRITICAL | |
| permissions /etc/passwd | mode wider than 644 | config_observed | CRITICAL | CRITICAL | |
| permissions /etc/sudoers | mode wider than 440 | config_observed | CRITICAL | CRITICAL | |
| permissions /etc/ssh/sshd_config | mode wider than 644 | config_observed | WARNING | WARNING | |
| permissions /etc/crontab | mode wider than 644 | config_observed | WARNING | WARNING | |
| CISA KEV (per CVE finding) | whether the finding's CVE is in the offline KEV snapshot (catalog 2026.11.27, 1808 entries; bundled, CC0) | shown on the finding, not a separate check | — | — | [src/defensive_ai/data/kev.json](src/defensive_ai/data/kev.json), [LOCK.json](src/defensive_ai/data/LOCK.json) |
| FIRST EPSS (per CVE finding) | EPSS score from the offline snapshot if present (model v2026.06.15; **not bundled**, see Limitations) | shown on the finding, not a separate check | — | — | [LOCK.json](src/defensive_ai/data/LOCK.json) (`defensive-ai update-data --set epss`) |

Range notes:
- CVE-2024-6387: Qualys advisory (https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt): 8.5p1 <= OpenSSH < 9.8p1, and OpenSSH < 4.4p1 unless backport-patched for CVE-2006-5051 / CVE-2008-4109. Upper bounds are written as 9.8 and 4.4 (not 9.8p1 / 4.4p1) so the fixed releases' non-portable banners 'OpenSSH_9.8' and 'OpenSSH_4.4' are not flagged; every portable version inside the advisory's ranges still matches.
- CVE-2018-15473: NVD lists cpe openbsd:openssh versionEndIncluding 7.7 ('OpenSSH through 7.7'); 7.7p1 is the portable build of 7.7, and 7.8 is the first fixed release, so the range is < 7.8.
- CVE-2023-48795: NVD: cpe openbsd:openssh versionEndExcluding 9.6.
- CVE-2021-41617: NVD: cpe openbsd:openssh versionStartIncluding 6.2, versionEndExcluding 8.8.
- CVE-2025-26466: NVD lists exactly openssh 9.5p1 through 9.9p1 (9.6, 9.7, 9.8, 9.9 with and without p1); 9.9p2 is the fixed release. Range: 9.5p1 ≤ v < 9.9p2.
- MCP transports (official spec): Streamable HTTP (current; replies may be JSON or a request-scoped SSE stream) https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http; earlier HTTP+SSE transport https://modelcontextprotocol.io/specification/2024-11-05/basic/transports. Local servers SHOULD bind only to localhost (127.0.0.1). Open WebUI auth: https://docs.openwebui.com/reference/env-configuration/#webui_auth. OpenClaw port and auth: https://docs.openclaw.ai/gateway/security/network-exposure, https://docs.openclaw.ai/gateway/config-gateway.
<!-- END:rules -->

### Before / after examples

[examples/before-after/](examples/before-after/) has reproducible Docker cases (`./run-all.sh`), each showing
plain-English output before and after a fix:

| Case | Caught before, gone after |
|---|---|
| SSH: `PermitRootLogin yes`, `PasswordAuthentication yes` vs hardened | CRITICAL root login, WARNING password login, WARNING too many tries |
| Docker API on `tcp://0.0.0.0:2375` vs local socket only | CRITICAL unencrypted Docker API reachable |
| Redis bound to `0.0.0.0` vs `127.0.0.1` | CRITICAL Redis reachable |
| Ollama with `OLLAMA_HOST=0.0.0.0:11434` (the official image's default) vs `127.0.0.1:11434` | ACTION NEEDED Ollama API reachable |
| MCP HTTP/SSE (`FASTMCP_TRANSPORT=sse`, `FASTMCP_HOST=0.0.0.0`) vs `127.0.0.1` | ACTION NEEDED MCP HTTP/SSE reachable |
| Open WebUI with `WEBUI_AUTH=False` vs `WEBUI_AUTH=True` | ACTION NEEDED authentication disabled |
| OpenClaw gateway `bind: lan` and `auth.mode: none` vs `loopback` with token auth | ACTION NEEDED unauthenticated gateway reachable |

A "missing firewall" case was left out because it can't be shown honestly inside a container (see that README).

The same SSH, Redis-bind and Ollama-bind fixes can be applied for real, but **only inside a demo
container** (`examples/playbook-fix/`, `--network none`). `defensive-ai fix` is a dry-run by default and
prints a unified diff of each planned file change. `defensive-ai fix --apply` copies the file aside first,
writes the change, re-scans the targeted finding, and restores the backup if the finding is still there
(`defensive-ai rollback` does that restore by hand). The CLI refuses `--apply` on the live host unless the
process is inside a container or you pass `--allow-host-apply`. The demo never uses that flag, and never
applies on the host. Demo output is in `examples/playbook-fix/` and `results/raw/playbook-fix/`.

### Install and everyday commands

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # offline: pip install --no-index --find-links ./wheels -e .
defensive-ai status         # is the box healthy and internet-free?
defensive-ai scan           # check this machine (read-only; planned file fixes include a unified diff)
defensive-ai fix            # plan SSH / Redis / Ollama bind fixes (diffs only; nothing is changed)
defensive-ai fix --apply    # inside a container: backup, apply, re-scan; rolls back if the finding remains
defensive-ai rollback       # restore the last --apply backup (also automatic when verify fails)
defensive-ai simulate       # watch the agent stop a made-up multi-vector attack
defensive-ai defend --signals examples/signals.json --auth-log /var/log/auth.log
defensive-ai playbooks --show config-bind-hardening
pip install pytest jsonschema && pytest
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

### Layout

```
pyproject.toml            console script: defensive-ai
src/defensive_ai/
  cli.py                  plain-language CLI
  agent.py                the single defensive agent + attack simulation
  toolbox.py              shared tools used by playbooks
  playbooks.py            YAML playbook loader/executor
  scanner.py              VulnHunter connector + offline local scanner
  ai_infra.py             AI-infrastructure checks (Ollama, MCP HTTP/SSE, Open WebUI, OpenClaw)
  verified.py             installed package vs offline distro snapshots
  distro_data.py          Ubuntu OVAL / Debian tracker snapshot access
  kev_epss.py             offline CISA KEV and FIRST EPSS enrichment
  fixcycle.py             dry-run diffs, backup, re-scan verify, rollback
  platform_hints.py       evidence for fix text: docker-proxy / local `docker ps`, banner distro tag, os-release
  correlate.py            multi-vector correlation, auth.log parsing
  mitigate.py             dry-run/apply defensive actions (ufw / nftables / iptables)
  common.py               severity levels, version compare, air-gap guard
  data/attack_kb.json     ATT&CK techniques (defensive-only)
  data/local_vulns.json   offline port / banner / sshd / permission / component rules
  data/kev.json           compact CISA KEV extract (public domain / CC0)
  data/LOCK.json          download date + sha256 of every snapshot (full official file too)
  playbooks/*.yaml        operational playbooks (including config-bind-hardening)
tests/                    pytest suite
examples/                 signals.json, auth.log, before-after/ (reproducible Docker cases)
demo.sh                   one-command catch demo (Linux + Docker)
architecture.svg          architecture diagram, from the source
schemas/findings-v2.json  JSON Schema for --json output
results/                  measured results (*.json) + raw files; `make results` renders README numbers
scripts/                  build_results.py, render_readme.py, corpus_scan.sh, h5b_scan.sh, h5b_build.py, compare_tools.sh, laptop_scan.sh, make_social_preview.py
corpus/                   H5 labeled corpus and corpus/h5b/ (larger official OpenSSH corpus)
PREREGISTRATION.md        preregistered hypotheses H5 and H5b, metrics, decision rule, addenda
COMPARISON.md             measured comparison vs free open-source scanners
THREAT_MODEL.md           assets, attack surfaces, residual risks
docs/                     HARDWARE_BOM.md, FUNDING_BRIEF.md, ROADMAP.md, VULNHUNTER_BRIDGE.md, RESUME_LINE.md, demo.gif, demo.cast, demo-terminal.png, social-preview.png
```

## Prior art and what is different

Distro-aware matching is not new: [Trivy](https://github.com/aquasecurity/trivy) and
[Grype](https://github.com/anchore/grype) do it for container images and filesystems,
[Vuls](https://github.com/future-architect/vuls) does it for hosts with OVAL/tracker data, and
[OpenVAS](https://github.com/greenbone/openvas-scanner) runs authenticated package checks.
[nmap](https://nmap.org/) with the [vulners](https://github.com/vulnersCom/nmap-vulners) script and
[nuclei](https://github.com/projectdiscovery/nuclei) check live services; [Lynis](https://github.com/CISOfy/lynis) audits
host configuration. Snyk was not run (no account).

- **Fully offline.** All knowledge ships in the package: MITRE ATT&CK-mapped patterns, vulnerability and
  misconfiguration rules, and playbooks. An internet guard blocks outbound connections while the agent runs.
- **Small footprint.** One dependency (PyYAML); timing and memory above. It fits a Pi or an old mini PC that stays on.
- **Evidence-graded, plain-language findings with suggested fixes.** Every finding says what was found, how we
  know it, why it matters to a non-expert, and what to do.
- **Checks AI infrastructure** that general host scanners ignore: an Ollama API reachable from the network, an
  MCP server on the HTTP/SSE or Streamable HTTP transport bound beyond loopback, Open WebUI with authentication
  disabled (`WEBUI_AUTH=False`), an OpenClaw gateway exposed or running with auth disabled, and the Docker API
  without TLS.
- **Playbook-driven response.** One agent picks YAML playbooks, links related alerts into one incident, and
  plans containment such as firewall blocks, closing ports and staged SSH hardening. Everything is a preview
  until you pass `--apply`. File-based fixes (`defensive-ai fix`) print a unified diff; `--apply` backs the
  file up first, re-scans the targeted finding, and rolls back if it is still there. `--apply` on the live
  host is refused unless you are inside a container or you pass `--allow-host-apply`.

**What it doesn't do:** Trivy and Grype already do distro-aware vulnerability matching for container images and
filesystems and find far more CVEs; Lynis audits host configuration; nmap+vulners matches network banners but needs
internet for the CVE lookup. defensive-ai scans the live host offline, grades its evidence, and explains itself. Its
bundled ruleset is small (see Rules). Use it alongside those tools, not instead of them.

## Pre-registered hypotheses and outcomes

<!-- BEGIN:hypotheses_head -->
[PREREGISTRATION.md](PREREGISTRATION.md) records both hypotheses before their respective scans. H5 was preregistered in commit `7a021f3`; H5b was appended as a dated section and preregistered in commit `59bc635` (the original H5 text was left intact).
<!-- END:hypotheses_head -->

### H5 (earlier corpus)

> **H5:** on the labeled corpus, distro-aware matching has fewer false positives than version-only matching, with
> non-overlapping 95% intervals, and no more false negatives. Report regardless, including Trivy's numbers.

<!-- BEGIN:h5 -->
| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | H5 holds on this set? |
|---|---|---|---|
| all labels (n=50) | no (A 14.19-40.19%, B 1.38-16.50%) | yes (0 vs 0) | no |
| tracker-only labels (n=44) | no (A 16.83-46.17%, B 1.63-19.09%) | yes (0 vs 0) | no |

**Outcome: H5 inconclusive** (rule: supported only if it holds on both label sets, otherwise inconclusive (PREREGISTRATION.md addenda)). Preregistration commit `7a021f3`. Source: [results/corpus.json](results/corpus.json).
<!-- END:h5 -->

**Deviations and disclosures (H5)**
- The demo image is the corpus image `ubuntu-22.04-vulnerable`. `demo.sh` (distro-aware) ran on it before the
  preregistration commit while building the demo, and again afterwards for the demo screenshot and timing. No other
  corpus image was scanned before the preregistered run.
- Debian 11: the Debian tracker JSON (2026-11-27) has no bullseye rows, so the distro-aware method had no verdict for the
  Debian 11 images and used its `banner_only` result there (disclosed in the preregistration before scanning). Both of
  its false positives are on `debian-11-current`.
- Erratum (appended to the preregistration): the CVE-2023-48795 reason overstated it for noble, whose release
  pocket already has the fix.
- The decision-rule wording was clarified before the scan ("inconclusive" unless H5 holds on both label sets).
- `corpus/ground_truth.json` gained `tracker_json_sha256` / `tracker_json_field` on 4 labels after the preregistration
  pinned its sha256. Labels, label sources and versions are identical (checked in `results/raw/corpus/preflight.txt`).

### H5b (larger corpus)

> **H5b:** the same hypothesis as H5, on a larger labeled OpenSSH corpus: distro-aware matching has fewer false
> positives than version-only matching, with non-overlapping 95% intervals, and no more false negatives. Supported
> only if it holds on both all-labels and tracker-only labels; otherwise inconclusive. Report Trivy's numbers, which
> are not in the decision.

<!-- BEGIN:h5b_outcome -->
| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | H5b holds on this set? |
|---|---|---|---|
| all labels (n=310) | yes (A 21.65-32.20%, B 0.21-2.69%) | yes (0 vs 0) | yes |
| tracker-only labels (n=277) | yes (A 24.81-36.51%, B 0.23-3.06%) | yes (0 vs 0) | yes |

**Outcome: H5b supported** (rule: supported only if it holds on both label sets (all labels AND tracker-only), otherwise inconclusive (PREREGISTRATION.md H5b)). Preregistration commit `59bc635`. Source: [results/h5b.json](results/h5b.json).
<!-- END:h5b_outcome -->

**Deviations and disclosures (H5b)**
- Dated addendum after the H5b preregistration commit: Docker tags cannot contain `+`, so image names that contained `+` were
  tagged `dai-corpus:<name with + replaced by _>`. Frozen label names in the preregistration were not changed.
- All planned images were built or reused; the label count was not shrunk or padded.
- Both distro-aware false positives are `banner_only` on `debian-11-current` (CVE-2023-48795, CVE-2021-41617): the
  locked snapshot has no bullseye rows, so those packages are patched but method B cannot see that (disclosed in the
  preregistration before scanning).
- The recorded `docs/demo.gif` was made after the H5b results, from `./demo.sh` on this box (notes in
  [results/raw/demo-gif/](results/raw/demo-gif/)).

## Limitations

This project is the offline host-defense CLI. Defense against prompt injection and unsafe tool calls in AI agents is a
separate companion project. Version-based CVE matches are graded `banner_only` (capped at WARNING) because distros backport
fixes. They become `verified_package` only when the installed package can be read (today: a local Debian/Ubuntu
container via `docker exec ... dpkg-query`) and the offline distro snapshot has an entry for that release and CVE.
Host packages, Alpine/RPM images and Debian 11 (no rows in the current Debian tracker data) stay `banner_only`. The scanner inspects the machine it runs on (or a folder given with `--root`). Network-wide sensing
(Suricata/Zeek on a mirrored port) feeds `defend` as signals (see [docs/ROADMAP.md](docs/ROADMAP.md)). Defensive use
only. Licensed Apache-2.0.

- The earlier H5 corpus is small, so false-negative intervals there are wide. H5b is the larger preregistered OpenSSH
  run (counts in the Results tables above). Both cover one package (OpenSSH) on Debian/Ubuntu containers only.
- Debian 11 has no tracker rows in the locked Debian security snapshot, so method B falls back to `banner_only` there
  (the distro-aware false positives are on `debian-11-current`).
- The laptop-like result comes from a snapshot of containers, not a physical laptop.
- Container setups show no firewall by design, so a FIREWALL-OFF finding from a container snapshot is expected and is omitted from the laptop example.
- FIRST EPSS is not bundled: the license does not clearly allow redistributing the dataset in a third-party
  repository. Record the snapshot with `defensive-ai update-data --set epss` (see [src/defensive_ai/data/LOCK.json](src/defensive_ai/data/LOCK.json)).
- Container CI tests for the AI-infra checks use recorded fixtures (fake `/proc` and config trees). Live trigger/clean
  container runs are on the box; see [results/raw/ai-infra/NOTES.txt](results/raw/ai-infra/NOTES.txt).
- The demo GIF shows box host findings (Docker API on this machine, no firewall, other open ports) because `demo.sh`
  scans the whole host, not only the Ubuntu 22.04 target.
- `--apply` and `rollback` refuse to change the live host unless the process is inside a container or you pass `--allow-host-apply`. The playbook-fix demo runs only inside a container (`--network none`).
- The comparison target is one image; Trivy's and Grype's caches were warm (the same image had been analysed before).

## Reproduce

```bash
make reproduce       # rebuild results/*.json from the raw files and re-render every README number
make check-results   # what CI runs: fail if results or README differ from the raw files
```

Re-measure (needs Linux + Docker): `scripts/corpus_scan.sh` (H5 corpus, per the preregistration Procedure),
`scripts/h5b_scan.sh` (H5b corpus; images from `scripts/h5b_build.py` and the locked Debian snapshot),
`scripts/compare_tools.sh` (comparison), `scripts/laptop_scan.sh` (laptop-like setup), `demo.sh` (demo). The demo
recording is in [results/raw/demo-gif/](results/raw/demo-gif/). Versions of the tools and data used are recorded next
to the raw files (`results/raw/corpus/preflight.txt`, `results/raw/h5b/preflight.txt`,
`results/raw/corpus/trivy_version.txt`, `results/raw/comparison-ubuntu-target/data_versions.txt`,
`src/defensive_ai/data/LOCK.json`); the hardware is in [results/machine.json](results/machine.json).

## Related projects

These four projects ask one question: **can an everyday laptop run an AI agent that is both safe and cheap?**

```mermaid
flowchart LR
  subgraph laptop["One laptop · local Qwen3 via Ollama on 127.0.0.1"]
    TS["ToolStrike<br/>attack the agent"]
    SG["Skill Packager guard<br/>defend the agent"]
    CL["Local Cost Ladder<br/>measure the cost"]
    DA["defensive-ai<br/>defend the host"]
    HOST[("Ollama · MCP servers · Docker API")]
  end
  TS -- "compiled policy.yaml<br/>(opt-in loader, provisional schema)" --> SG
  TS -. "shared agent-trace format" .-> SG
  SG -. "shared agent-trace format" .-> CL
  DA -- "checks for exposure" --> HOST
```

- **Attack the agent**: **ToolStrike** (publishing with its results): maps every tool-call path in an AI agent, scores it for prompt-injection risk, runs the attacks on a local model, and compiles confirmed paths into a deny policy.
- **Defend the agent**: **Skill Packager guard** (publishing with its results): a deterministic guard at the tool-call boundary that blocks sensitive actions whose arguments came from untrusted tool output.
- **Measure the cost**: **Local Cost Ladder** (publishing with its results): whole-laptop energy (GPU + CPU) per safe, successful task for local Qwen3 models, and when a bigger model saves energy.
- **Defend the host**: **defensive-ai** (this repo): a fully offline host-security scanner with evidence-graded findings, AI-infrastructure exposure checks, and fixes that verify and roll back.
