# defensive-ai vs. other free, open-source scanners

## Current comparison: Ubuntu 22.04 demo target (2026-11-27)

All six tools were run against the demo target (`corpus/ubuntu-22.04-vulnerable`: Ubuntu 22.04 with Ubuntu's
`openssh-server 1:8.9p1-3`, published on 127.0.0.1:2222 only) in one time window on the same machine, with
[`scripts/compare_tools.sh`](scripts/compare_tools.sh). Every number is in the README table, rendered from
[`results/comparison.json`](results/comparison.json); raw outputs, `/usr/bin/time -v` files and the exact data versions
(`data_versions.txt`: Trivy DB, Grype DB, nuclei-templates, nmap) are in `results/raw/comparison-ubuntu-target/`.
All tools are free and local; nmap's vulners script sends the detected CPE to vulners.com (no account). Snyk: not run
(no account). Nothing was paid for.

Commands (each wrapped in `/usr/bin/time -v -o <file>`):

```bash
.venv/bin/defensive-ai --no-color scan --json defensive-ai_runN.json            # x3
nmap -sV --script vulners -p 2222 127.0.0.1                                      # x3
trivy image --skip-db-update --scanners vuln -q --format json -o trivy.json dai-demo-target:ubuntu-22.04-openssh-8.9p1-3   # x3
grype docker:dai-demo-target:ubuntu-22.04-openssh-8.9p1-3 -o json --file grype.json    # x3
sudo ./lynis audit system --quick --no-colors                                    # x1 (host audit)
nuclei -u 127.0.0.1:2222 -no-color -silent -disable-update-check                 # x1
```

Caveats: one target image; Trivy's and Grype's caches were warm (the same image had been analysed in the corpus run
earlier that afternoon), so their times are warm-cache times; Lynis audits the host, not the target; nuclei's default
template set spends most of its time on HTTP templates against a non-HTTP port.

---

## Archive: original comparison on the Alpine target (before `verified_package`)

> **Note (2026-11-27):** this page records the original comparison run. Since then the defensive-ai finding on the
> target is reported as **WARNING** with evidence grade `banner_only` (rule severity CRITICAL, capped because only the
> greeting version is known), and it was re-timed with the current code. Numbers built from this run's raw files:
> [results/comparison_alpine_archive.json](results/comparison_alpine_archive.json). Raw files: `results/raw/comparison/`.

Measured on 2026-11-27 against one deliberately outdated SSH server running in Docker on the same
machine. Every number below comes from a real run; raw outputs were kept alongside the run.

**Read this first: these tools look at different things.** defensive-ai, nmap and nuclei talk to the
*running service* over the network (here, its SSH greeting). Trivy and Grype read the *packages inside
the container image*. Lynis audits the *host's own configuration*. Finding counts are therefore not a
score; see "What each tool is designed for" below.

## Results on the target

Primary comparison (same input as defensive-ai: a live listening service): **nmap + vulners** and
**nuclei**. Trivy, Grype and Lynis were also installed and measured during selection and are kept so
nothing is hidden.

| tool name | install method | scan time | findings surfaced (count and brief description) | RAM peak |
|---|---|---|---|---|
| defensive-ai 0.1.0 | `pip install -e .` in a venv (only dependency: PyYAML) | 1.11 / 1.12 / 1.12 s (min / median / max of 3) | **1** on the target: CRITICAL "OpenSSH 9.7 on port 2222 matches CVE-2024-6387" (version match from the SSH greeting, flagged as "may already be patched by your distro"). Also 3 findings that are **not** the target (pre-existing on this machine): Docker API on 2375 (CRITICAL), no active firewall (ACTION NEEDED), 9 other exposed ports (WARNING). Fully offline. | 25.6 MiB (26,172 KB) |
| nmap 7.95 `-sV --script vulners` | `apt install nmap` (Debian 7.95+dfsg-3; `vulners.nse` ships with it) | 0.28 / 0.28 / 0.52 s (min / median / max of 3) | Identified the service as "OpenSSH 9.7 (protocol 2.0)" and listed **164** vulners.com entries for CPE `openssh:9.7`: **35** unique CVE IDs (CVE-2024-6387 included, CVSS 8.1) and 129 entries tagged `*EXPLOIT*` (exploit/PoC references). Version-based only; it does not know about distro back-ports. Sends the CPE to vulners.com (needs internet). | 50.1 MiB (51,312 KB) |
| nuclei v3.11.1 (templates v10.5.3, default template set) | official release binary from GitHub; templates auto-downloaded free | 472.9 s (1 run; 7 min 53 s) | **3**, all severity *info*: `ssh-auth-methods` (publickey, keyboard-interactive), `ssh-server-enumeration` (banner `SSH-2.0-OpenSSH_9.7`), `ssh-sha1-hmac-algo`. No CVE finding: the template set has no CVE-2024-6387 template (checked with `grep -r CVE-2024-6387 ~/nuclei-templates`, no match). Most of the run time is the default set's HTTP templates being tried against a non-HTTP port. | 948.3 MiB (971,028 KB) |
| Trivy 0.76.2 (image mode, also measured) | official release binary from GitHub; vuln DB downloaded free | 0.11 / 0.14 / 0.17 s (min / median / max of 3, warm cache: image layers had been analysed once before) | **49** unique vulnerability IDs (114 package-level rows across 16 packages): 2 CRITICAL, 14 HIGH, 17 MEDIUM, 16 LOW (unique-ID severity). Includes CVE-2024-6387 on `openssh-server-common 9.7_p1-r3`, fixed in `9.7_p1-r4` (distro-aware). | 129.3 MiB (132,456 KB) |
| Grype 0.122.1 (image mode, also measured) | official release binary from GitHub; vuln DB downloaded free | 3.52 / 3.92 / 5.34 s (min / median / max of 3) | **102** unique vulnerability IDs (173 matches across 24 packages): 14 Critical, 44 High, 39 Medium, 5 Low (unique-ID severity). Includes CVE-2024-6387 on the openssh packages. Warned: "61 packages from EOL distro alpine 3.20.1". | 225.8 MiB (231,188 KB) |
| Lynis 3.1.7 `audit system --quick` (host audit, also measured) | `git clone` of CISOfy/lynis, checked out tag 3.1.7, run with sudo | 34.53 s (1 run) | **0 on the target.** Lynis audits the host it runs on, not other services' banners or container images; it reported "Checking running SSH daemon: NOT FOUND". Host results (not the target): 2 warnings (PKGS-7392 vulnerable host packages, LOGG-2138 klogd not running), 37 suggestions, hardening index 63, 239 tests. | 103.6 MiB (106,040 KB) |

Plain-language takeaway: on this target, every tool that understands OpenSSH versions caught
CVE-2024-6387. defensive-ai reported only that one, in plain language, offline, in about a second
with ~26 MiB of RAM. nmap+vulners, Trivy and Grype surfaced many more CVEs for the same software
(nmap's list is version-based and needs internet; Trivy and Grype read the image's packages and know
which Alpine build has the fix). nuclei's default templates only produced informational SSH facts.
defensive-ai's bundled ruleset is small (5 banner rules) and missed a second, older target during
selection (see below; that rule gap was fixed afterwards), so it is a plain-language first pass, not a
replacement for these tools.

## The target

- Container `dai-vuln-target` from `linuxserver/openssh-server:version-9.7_p1-r3`
  (digest `sha256:f643c0c4e8fde5d9726e3ae8ab8e93a6f8547a6b41cc68d401d473019f234015`), Alpine 3.20.1,
  OpenSSH 9.7p1 (`openssh-server-common-9.7_p1-r3`).
- Why it is vulnerable: the Alpine security database lists the CVE-2024-6387 ("regreSSHion") fix for
  Alpine 3.20 in `openssh 9.7_p1-r4` (https://secdb.alpinelinux.org/v3.20/main.json); this image has
  `-r3`. Qualys' advisory (https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt) describes it as exploitable "on glibc-based Linux systems"; whether it is exploitable on
  Alpine/musl is not demonstrated here, so treat it as "unpatched version", not "proven exploitable".
- Started with: `docker run -d --name dai-vuln-target -p 127.0.0.1:2222:2222 -e PUID=1000 -e PGID=1000 linuxserver/openssh-server@sha256:f643c0c4e8fde5d9726e3ae8ab8e93a6f8547a6b41cc68d401d473019f234015`
  (loopback only; password login disabled by the image, no keys installed). Greeting: `SSH-2.0-OpenSSH_9.7`.

## Exact commands (each wrapped in `/usr/bin/time -v -o <file>` for time and peak RSS)

```bash
# defensive-ai (from a local clone of this repo, existing .venv, run as a normal user)
.venv/bin/defensive-ai --no-color scan
# nmap + vulners
nmap -sV --script vulners -p 2222 127.0.0.1
# nuclei (templates installed with: nuclei -update-templates)
nuclei -u 127.0.0.1:2222 -no-color -silent -disable-update-check
# Trivy (DB fetched first with: trivy image --download-db-only)
trivy image --skip-db-update --scanners vuln -q --format json -o trivy.json linuxserver/openssh-server:version-9.7_p1-r3
# Grype (DB fetched first with: grype db update)
grype docker:linuxserver/openssh-server:version-9.7_p1-r3 -o json --file grype.json
# Lynis (host audit, root)
sudo ./lynis audit system --quick --no-colors
```

Data versions: Trivy DB updated 2026-11-27 13:04 UTC; Grype DB v6.1.10 built 2026-11-27 06:22 UTC;
nuclei-templates v10.5.3; vulners.com queried live on 2026-11-27.

## Machine

Intel(R) Xeon(R) Processor (model string as reported by `lscpu`), 8 cores / 8 threads, 1 socket;
15 GiB RAM (`free -h`); Debian GNU/Linux 13 (trixie), kernel 6.12; Docker Engine 29.1.4. The machine
was also running other services during the tests (that is where defensive-ai's 3 non-target findings
come from).

## What each tool is designed for

- **defensive-ai**: offline, plain-language check of *this* machine: listening ports, local service
  greetings matched against a small bundled ruleset, sshd settings, firewall state, sensitive-file
  permissions and a few installed components; then a single agent picks playbooks and previews fixes.
  Never needs the internet. Small ruleset by design, so expect fewer CVEs than the tools below.
- **nmap + vulners** (https://github.com/nmap/nmap, Nmap Public Source License https://nmap.org/npsl/ —
  free to use, source available; it is a custom license, not OSI-approved): network discovery and
  service/version detection; the bundled `vulners` script looks up CVEs for each detected version at
  vulners.com (no account or API key needed).
- **nuclei** (https://github.com/projectdiscovery/nuclei, MIT; templates https://github.com/projectdiscovery/nuclei-templates, MIT):
  template-driven scanner, strongest for web/HTTP; network/JavaScript templates cover some services.
  Results depend entirely on which templates exist for the service.
- **Trivy** (https://github.com/aquasecurity/trivy, Apache-2.0): reads packages in container images,
  filesystems and repos and matches them to distro advisories (also misconfig/secrets/SBOM).
- **Grype** (https://github.com/anchore/grype, Apache-2.0): matches packages in images/filesystems
  against Anchore's vulnerability DB.
- **Lynis** (https://github.com/CISOfy/lynis, GPL-3.0): local security audit and hardening advice for
  the host it runs on (config, packages, logging, etc.).

## How the tools were chosen (two research rounds)

Round 1 surveyed free, open-source scanners and host-defense projects on GitHub (stars, license and
last push read from the GitHub API on 2026-11-27): nuclei (MIT, 33.4k stars, pushed 2026-11-26,
release v3.11.1 2026-08-08), Trivy (Apache-2.0, 39.8k, pushed 2026-11-27, v0.76.2 2026-11-05), Grype
(Apache-2.0, 13.4k, pushed 2026-11-27, v0.122.1 2026-11-18), nmap (NPSL, 14.1k, pushed 2026-11-24,
Nmap 7.993 released 2026-10-23), Lynis (GPL-3.0, 16.9k, pushed 2026-11-20, 3.1.7 2026-06-25),
OpenVAS scanner (GPL-2.0, 5.0k, pushed 2026-11-27), Vuls (GPL-3.0, 12.4k, pushed 2026-11-27),
Wazuh (17.9k, pushed 2026-11-27), osquery (23.8k, pushed 2026-11-25), CrowdSec (MIT, 15.8k,
pushed 2026-11-27), osv-scanner (Apache-2.0, 11.6k, pushed 2026-11-26), Nikto (10.9k, pushed 2026-11-15).
All are maintained. Not tested further, with reasons: OpenVAS/Greenbone (needs the full multi-service
Greenbone Community stack and a long feed sync; too heavy for a like-for-like single-target run),
Vuls (needs separately built CVE/OVAL databases and SSH-based host config), Wazuh (manager + agent
platform, not a one-shot scanner), osquery (instrumentation without vulnerability verdicts), CrowdSec
(log-based intrusion prevention, overlaps `defensive-ai defend`, not `scan`), osv-scanner
(lockfiles/source code, out of scope), Nikto (web servers only; the target is SSH).

Round 2 installed and ran nmap+vulners, nuclei, Trivy, Grype and Lynis against the target (all
installed free, all ran without errors). nmap+vulners and nuclei were locked as the primary pair
because they take the same input as defensive-ai (a live service), are widely used and are
maintained. The others are kept in the table rather than dropped, including where they surface far
more findings than defensive-ai.

Target selection (also two rounds): candidates were matched against defensive-ai's bundled banner
rules (OpenSSH CVE-2024-6387 / CVE-2018-15473, vsftpd 2.3.4, ProFTPD 1.3.5, Exim 4.87-4.91).
`vulhub/openssh:7.7` (from https://github.com/vulhub/vulhub, MIT) was started and **not detected** by
defensive-ai: its greeting `SSH-2.0-OpenSSH_7.7` falls outside the rule ranges (the CVE-2018-15473 rule
stops *before* 7.7, while NVD (https://nvd.nist.gov/vuln/detail/CVE-2018-15473) says "OpenSSH through 7.7"), a real gap in the
ruleset. **Fixed on 2026-11-27 after this benchmark:** the rule now matches every version below 7.8 (NVD's
CPE data says `versionEndIncluding 7.7`; 7.7p1 is the portable build of 7.7 and 7.8 is the first fixed
release). Re-tested live: `vulhub/openssh@sha256:74d2d9c6f899aed40d9b3c50e6b0b0887a7275798a51f175d1577fe657cbac60`
is now reported as `[WARN] WARNING  OpenSSH 7.7 on port 2223 matches CVE-2018-15473`, and the CVE-2024-6387
catch on this page's target is unchanged (`tests/test_platform_hints.py` covers both). The timings and
finding counts in the table above were measured before the fix and were not re-run for the other tools.
Public vsftpd 2.3.4 images (e.g. `clintmint/vsftpd-2.3.4`, whose linked GitHub repo no
longer resolves) and repackaged Metasploitable2 images were discarded: they run a real backdoor from
unverifiable third-party publishers. A Docker Hub search for ProFTPD 1.3.5 / Exim 4.89 returned only
general-purpose images with no identifiable vulnerable version; not pursued further. The linuxserver.io image (open source at
https://github.com/linuxserver/docker-openssh-server, GPL-3.0, maintained) was locked.

Reproduce the defensive-ai part with one command: `./demo.sh` or `bash demo.sh` (needs Linux + Docker).
