# defensive-ai threat model

Version covered: `defensive-ai` 1.0.0 (`pyproject.toml`, `src/defensive_ai/__init__.py`).
Every statement here was checked against `pyproject.toml`, `README.md` and the source in `src/defensive_ai/`
(Python, playbook YAML and data JSON). Line numbers refer to that code as of this document's commit.
Where the code does not settle a question, this document says **unknown**.

Method: the four questions of the Threat Modeling Manifesto as used by the OWASP Threat Modeling Cheat Sheet
(what are we working on, what can go wrong, what are we doing about it, did we do enough). Threats are tagged
with STRIDE categories: Spoofing (S), Tampering (T), Repudiation (R), Information disclosure (I),
Denial of service (D), Elevation of privilege (E).

## Scope

**In scope: the `defensive-ai` command-line tool as shipped in this repository.**

- Entry point: console script `defensive-ai = defensive_ai.cli:main` (`pyproject.toml`). Python `>=3.10`; the only
  runtime dependency is `PyYAML>=5.4` (`pyproject.toml`).
- Commands (`src/defensive_ai/cli.py:419-495`): `scan`, `defend`, `simulate`, `playbooks`, `fix`, `rollback`, `status`, `update-data` (`cli.py:495`, the only command that uses the network). Global flags:
  `--no-color`, `--no-airgap-guard` (`cli.py:274-275`).
- One agent (`src/defensive_ai/agent.py:25-79`) picks YAML playbooks (`src/defensive_ai/playbooks/*.yaml`) and runs
  their steps with six toolbox functions (`src/defensive_ai/toolbox.py:264-271`): `scan_local_system`,
  `lookup_attack_pattern`, `correlate_signals`, `run_mitigation`, `write_report`, `check_airgap_readiness`.
- Bundled offline data: `data/attack_kb.json` (27 techniques, labeled "MITRE ATT&CK Enterprise v20.1") and
  `data/local_vulns.json` (ruleset `2026.11.27d`: 16 port, 8 banner, 2 component, 5 sshd, 6 permission rules), plus offline distro
  security snapshots: `data/distro/ubuntu-oval.json` (bundled, CC BY-SA 4.0) and a Debian snapshot that
  `update-data` writes to `~/.local/share/defensive-ai/distro/` (not bundled); CISA KEV compact extract `data/kev.json` (public domain / CC0, bundled); FIRST EPSS snapshot written by `update-data --set epss` to `~/.local/share/defensive-ai/feeds/` (not bundled — redistribution not clearly allowed); date + sha256 of each in `data/LOCK.json`.
- Default behavior is a preview. Changes happen only with `--apply` **and** root (`mitigate.py:247-250`).
  `simulate` always runs with `apply=False` (`cli.py:250`).

**What the tool does to the host (read side):**

- Reads `/proc/net/{tcp,tcp6,udp,udp6}` to list listening sockets (`scanner.py:70-90`); falls back to
  `netstat -an` when there is no `/proc` (`scanner.py:93-115`, `588-589`).
- Connects to each listening TCP port on `127.0.0.1` and reads up to 256 bytes of greeting, without sending
  anything (`scanner.py:118-127`, `179-238`), unless `--no-banners`.
- Reads `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` (`scanner.py:276-299`), `/etc/ufw/ufw.conf` and
  `/etc/nftables.conf` (`scanner.py:330-336`); when run as root on `/`, runs `nft list ruleset` / `iptables -S`
  (`scanner.py:339-347`).
- `stat`s six system files and globs SSH private keys and `authorized_keys` (`scanner.py:364-415`,
  `local_vulns.json` `permission_rules`, `key_globs`, `authorized_keys_globs`).
- Runs `sudo -V` and `pkexec --version` to read versions when scanning `/` (`scanner.py:418-444`, `603-604`).
- Only when a version rule matches a service greeting while scanning `/` (`scanner.py:206`), it looks up which
  host ports Docker publishes, to choose the fix text. It reads `docker-proxy` command lines from `/proc/*/cmdline`
  (`platform_hints.py:82`) and runs `docker ps` (read-only, 5 s timeout, `platform_hints.py:124`, `133`). The `docker`
  CLI is pinned to a local daemon: `DOCKER_HOST` unset means `unix:///var/run/docker.sock`, and an `ssh://` or
  public-address `DOCKER_HOST` is refused (`platform_hints.py:106`).
- Looks for `OLLAMA_HOST` (`scanner.py:591`, `ai_infra.py:75-100`): reads
  `{etc,lib,usr/lib}/systemd/system/ollama.service` and `etc/systemd/system/ollama.service.d/*.conf` under the root,
  and for each `/proc/<pid>` whose `comm` is `ollama`, reads that process's `environ` and keeps only the
  `OLLAMA_HOST` value. Other users' `environ` files are unreadable without root and are skipped. Nothing is sent to
  the Ollama API.
- Also runs `check_ai_infra()` (`scanner.py:591`, `ai_infra.py:713`): `check_mcp` (`ai_infra.py:348`)
  identifies MCP HTTP/SSE or Streamable HTTP servers from process environment, argv, or `fastmcp.json`
  and whether they are bound beyond loopback; `check_open_webui` (`ai_infra.py:442`) reads `WEBUI_AUTH`
  and related config/env; `check_openclaw` (`ai_infra.py:627`) reads `~/.openclaw/openclaw.json` bind
  and `auth.mode` plus the default gateway port 18789. These checks only read sockets, environment,
  command lines and config files; nothing is sent to those services. The Docker API on port 2375 is a
  port rule in `local_vulns.json`, not an `ai_infra` check.
- **Package reads inside containers (`verified_package`).** Only when a CVE banner rule that names a Debian package
  (`deb_package`, e.g. `openssh-server`) matches a greeting on a port that `docker ps` maps to a container
  (`scanner.py:213`), it runs, inside that container, `docker exec <container> dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\n' <package>`
  and `docker exec <container> cat /etc/os-release` (`verified.py:49-52`; 10 s timeout each, no shell, same
  local-daemon pinning as `docker ps`, refused for `ssh://` or public `DOCKER_HOST`, `verified.py:45-47`). Both
  commands only read. Results are cached per container for one scan. The installed version is compared with
  Debian version rules (`debversion.py`) against the newest snapshot found in `~/.local/share/defensive-ai/distro/`
  or the bundled folder (`distro_data.py:189`). No snapshot entry for that release and CVE means no verdict and the
  finding stays `banner_only` (`verified.py:73`). `--version-only` skips these reads entirely.
- `update-data` (only when the user runs it) downloads `https://security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2`
  `https://security-tracker.debian.org/tracker/data/json`, the CISA KEV catalog JSON, and the FIRST EPSS daily CSV with `urllib` over HTTPS, 300 s timeout (`distro_data.py` / `kev_epss.py`). It writes the filtered snapshot (and, with `--lock`, `LOCK.json`). It does not run under the air-gap guard, which wraps agent runs only. Scans never fetch these feeds.
- `defend` reads a user-given signals JSON file and an sshd auth log (`cli.py:215`, `toolbox.py:73-78`).

**What the tool can do to the host (write side, only with `--apply` as root):** the allow-list in
`mitigate.py:37-40`: `block_ip`, `block_outbound`, `close_port`, `enable_firewall` (via `ufw`, `nft` or `iptables`,
`mitigate.py:83-110`), `fix_permissions` (`os.chmod`, `mitigate.py:270`, `348`), `harden_ssh` (writes
`/etc/ssh/sshd_config.d/90-defensive-ai.conf`, never reloads sshd, `mitigate.py:273-279`, `338-346`) and
`bind_loopback` (edits Redis `bind` or an Ollama systemd drop-in so the service listens on 127.0.0.1,
`fixcycle.py` `planned_change`; inside a container it may also issue `redis-cli CONFIG SET bind` or restart a
non-PID-1 `ollama` process, `fixcycle.py` `try_live_rebind`). File-based actions copy each target to
`<root>/var/lib/defensive-ai/backups/<timestamp>/` before writing (`fixcycle.py:328`). After the write, a
re-scan must clear the targeted finding or the backup is restored automatically (`mitigate.py:295-332`);
`defensive-ai rollback` restores it by hand (`cli.py:395-410`). The CLI refuses `--apply` and `rollback` on
the live host (`root=/`) unless the process is inside a container or `--allow-host-apply` is given
(`fixcycle.py:74-88`, `cli.py:181-188`). Applying to a snapshot tree (`--root` other than `/`) is allowed
without that flag, because it does not change the live machine. `lock_account`,
`isolate_host`, `update_package`, `code_fix`, `review_*` are only printed as manual steps (`mitigate.py:243-244`).
Reports are written to paths given by `--report/--json/--sarif` (`toolbox.py:259-277`). Firewall actions are
not covered by the file backup; a failed verify rolls back the file edits only.

**Out of scope:** the hardware build and other files in `docs/`; VulnHunter itself (an external project the tool
only imports results from or calls, `scanner.py:1-13`); any network sensor that produces signals for `defend`
(README "Scope and limits"); the operating system and Python interpreter.

**Unknown:** the intended deployment model beyond what the README states (who runs it, how often, under which
account, whether as a service); whether it is meant to run on non-Linux hosts in production (the mitigation
commands are Linux-only, `mitigate.py:53-106`).

## Assets

| Asset | Where in code | Why it matters |
|---|---|---|
| Host firewall state | `mitigate.py:83-110` | `--apply` can add DROP rules or set the INPUT policy to DROP. |
| File permissions of `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/crontab`, SSH private keys, `authorized_keys` | `local_vulns.json` `permission_rules`, `key_globs`, `authorized_keys_globs`; `mitigate.py:270`, `348` | Read by the scanner; changed by `--apply`. |
| SSH server configuration | `mitigate.py:273-279`, `fixcycle.py` `SSH_DROPIN` | `--apply` stages a drop-in that disables password login. |
| Redis `bind` and Ollama `OLLAMA_HOST` | `fixcycle.py` `rewrite_redis_bind`, `ollama_dropin_text`; `try_live_rebind` | `--apply` can edit those configs and, inside a container, rebind or restart the process. |
| File backups under `<root>/var/lib/defensive-ai/backups/` | `fixcycle.py:328-390` | Pre-apply copies of configs (a Redis `requirepass` in the same file is copied to the backup, not printed in the bind-line diff). |
| Remote access to the box (SSH, port 22) | `mitigate.py:101-110` | Firewall and SSH changes can lock the owner out if misapplied (SSH drop-in is still not reloaded automatically). |
| Integrity of findings and incident reports | `scanner.py`, `correlate.py`, `toolbox.py:189-256` | Users act on them; copy-paste commands are printed. |
| Bundled knowledge (`attack_kb.json`, `local_vulns.json`) and playbooks | `common.py:118-130`, `playbooks.py:46-55` | Decide what is flagged and what actions are planned. |
| Air-gap property ("Internet: not used") | `common.py:181-226`, `cli.py:49` | The tool tells the user no internet is used. |
| Report files | `toolbox.py:259-277` | Contain host details (listening ports, banners, usernames, IPs). |

## Adversaries

Derived from the inputs the code accepts. Motivation and skill levels are **unknown**; the code does not define them.

1. **Network attacker** whose activity shows up in an auth log or signals file (the attacker the tool defends
   against). They control the usernames and source strings that sshd writes into the log
   (`correlate.py:155-197`).
2. **Local unprivileged user** on the scanned host who can create files under paths the tool reads: symlinks in
   their own home directory (`home/*/.ssh/...` globs) or a `*_VULNHUNT_RESULTS_*` folder in the working directory.
3. **Supplier of a VulnHunter results folder, bridge (`VULNHUNTER_URL`) or command (`VULNHUNTER_CMD`)**
   (`scanner.py:491-553`).
4. **Anyone who can set the environment** of the run (`VULNHUNTER_*`, `DEFENSIVE_AI_PLAYBOOKS`,
   `DEFENSIVE_AI_ALLOWLIST`; `scanner.py:494-496`, `playbooks.py:22`, `mitigate.py:134`).
5. **The operator by mistake**: running `--apply` as root on a remote box (lockout), including with
   `--allow-host-apply` on a machine that is not a container.

## Attack surfaces

| # | Surface | Code | STRIDE |
|---|---|---|---|
| AS1 | Auth log text passed with `--auth-log` (regex `\S+` for user and source) | `correlate.py:155-197`, `toolbox.py:73-78` | T, S |
| AS2 | Signals JSON passed with `--signals` (fields `type`, `src`, `target`, `user`, `host`, `time`) | `cli.py:215`, `cli.py:447`, `correlate.py:87-148` | T, S, D |
| AS3 | Filesystem under `--root` (default `/`): config files, globbed key paths, symlinks | `scanner.py:276-415` | T, E |
| AS4 | Local service greetings read from `127.0.0.1` ports | `scanner.py:118-127`, `179-238` | T |
| AS5 | VulnHunter results: folder from `VULNHUNTER_RESULTS_DIR`, `--vulnhunter-results`, or **auto-found** under `--target` (default `.`) | `scanner.py:511-532`, `cli.py:430` | T, S |
| AS6 | VulnHunter bridge over HTTP (`VULNHUNTER_URL`, local hosts only unless `allow_remote`) | `scanner.py:534-544` | T, I |
| AS7 | VulnHunter command (`VULNHUNTER_CMD`, run with `subprocess.run` after `shlex.split`) | `scanner.py:546-553` | E, T |
| AS8 | Extra playbook directory `DEFENSIVE_AI_PLAYBOOKS` (YAML loaded with `yaml.safe_load`; steps limited to the six toolbox tools) | `playbooks.py:20-55` | T |
| AS9 | `--apply` / `fix --apply` / `rollback` mitigation path (firewall commands via `subprocess.run`, `os.chmod`, file write, backup restore, optional in-container service rebind) | `mitigate.py:207-332`, `fixcycle.py:328-416`, `cli.py:181-188` | E, D |
| AS10 | Terminal and report output (titles, usernames, IPs, unified diffs printed and written to Markdown) | `cli.py:66-155`, `toolbox.py:189-230` | T |
| AS11 | Network egress during a run (governed by the air-gap guard) | `common.py:163-226`, `agent.py:61` | I |
| AS12 | Output of `dpkg-query` and `/etc/os-release` from inside a local container (controlled by whoever controls that container) | `verified.py:30-60`, `scanner.py:213-222` | T, S |
| AS13 | Distro snapshot files: the newest (by `downloaded_at`) of the user data dir copy (writable by the user) and the bundled copy is used | `distro_data.py:186-203` | T |
| AS14 | `update-data` downloads (HTTPS, no signature check; sha256 recorded, not compared with an expected value) | `distro_data.py:124-160`, `cli.py:238-261` | T, I |

## Mitigations

What the code already does, with references:

- **Preview by default.** Nothing is changed without `--apply`; dry-run of file-based actions prints a unified
  diff and does not write (`mitigate.py:207-250`, `fixcycle.py` `unified_diff`). With `--apply` but without root
  the status is `needs-admin` (`mitigate.py:247-250`). `simulate` hard-codes `apply=False` (`cli.py:250`).
- **Allow-list of automatic actions.** Only seven local action types can be applied (`mitigate.py:37-40`); account
  locks, host isolation, package updates and code fixes are printed for a human (`mitigate.py:243-244`).
- **Live-host apply is refused** unless the process is inside a container, `--root` is not `/`, or
  `--allow-host-apply` is given (`fixcycle.py:74-88`, `cli.py:181-188`). Documented in `--help` and the README.
- **Backup, re-scan verify, rollback.** File-based apply copies each target aside first (`fixcycle.py:328`). A
  re-scan must clear the targeted finding or the backup is restored automatically (`mitigate.py:295-332`);
  `defensive-ai rollback` restores it by hand (`cli.py:395-410`). A unit test checks that a failed verify leaves
  the original file byte-identical.
- **Mitigation commands run without a shell.** Commands are lists passed to `subprocess.run` with a 30 s timeout
  (`mitigate.py:355-360`), so the shell does not interpret them when applied. (The printed preview text is a
  different matter, see Residual risk R4.)
- **IP validation before block rules.** `block_ip` / `block_outbound` are only planned for strings that parse as IP
  addresses, skip loopback, and honor `DEFENSIVE_AI_ALLOWLIST` (`mitigate.py:67-72`, `187-195`).
- **SSH lockout guard.** The hardening file is staged and sshd is deliberately not reloaded (`mitigate.py:345`);
  the firewall-enable commands keep port 22 open (`mitigate.py:101-110`). Live rebind of Redis/Ollama is attempted
  only inside a container and never against PID 1 (`fixcycle.py` `try_live_rebind`).
- **Firewall reads only as root on `/`**, and listing commands only, during a scan (`scanner.py:339-347`).
- **Banner grabbing is loopback-only and receive-only** (`scanner.py:118-127`); a version match is labeled
  graded `banner_only`, capped at WARNING (it goes higher only as `verified_package`, after the read-only
  package check above), and labeled "Possible — version match only; your distro may have patched
  it." (`common.py:88-91`).
- **Air-gap guard** wraps every agent run (`agent.py:61`): it patches `socket.socket.connect`,
  `socket.socket.connect_ex` and `socket.getaddrinfo` to refuse non-local addresses and DNS names
  (`common.py:181-226`). `status` tests that it blocks a connection to `192.0.2.1:443` (`toolbox.py:141-150`).
- **VulnHunter bridge host check:** `VULNHUNTER_URL` must resolve to a local address unless `allow_remote=True`
  (`scanner.py:535-537`); `status` warns when the bridge host is not local (`toolbox.py:158-162`).
- **VulnHunter failures never crash the scan**; it falls back to the built-in scanner (`scanner.py:522-523`).
- **Playbooks:** parsed with `yaml.safe_load` (`playbooks.py:51`), every step must name a known toolbox tool
  (`playbooks.py:35-37`), and the condition language is a small regex-based evaluator, not `eval`
  (`playbooks.py:70-92`).
- **Simulation uses documentation-only addresses** (RFC 5737 ranges, `agent.py:82-102`).
- **No color codes in non-interactive output:** color only when stdout is a TTY and `--no-color`/`NO_COLOR` are not
  set (`cli.py:512`).

## Residual risk

Each item below was confirmed by reading the code and, where marked, reproduced locally in a scratch directory
under `/tmp` (no repository files were changed).

**R1. `--apply` follows symlinks and can change permissions outside `--root` (T, E). Confirmed and reproduced.**
`check_permissions` uses `Path.stat()` and `os.stat()`, which follow symlinks, and has no check that the resolved
path stays under `--root` (`scanner.py:368-370`, `383-387`, `400-402`). `_apply` then calls
`os.chmod(Path(root) / path)`, which also follows symlinks (`mitigate.py:270`, `348`). Repro: a fake root whose
`etc/shadow` was a symlink to a `0644` file outside the root; `run_actions(..., apply=True, is_root=True)` returned
`applied` and the outside file became `0640`. Because the key globs include `home/*/.ssh/id_*` and
`home/*/.ssh/authorized_keys`, a local user controls symlinks in paths a root `--apply` run will `chmod`.

**R2. The air-gap guard is narrower than "Internet: not used" suggests (I). Confirmed and reproduced.**
- `is_local_address` returns `True` for link-local (`169.254.0.0/16`, which includes cloud metadata at
  `169.254.169.254`), the unspecified address `0.0.0.0`, and IPv4-mapped forms such as `::ffff:169.254.169.254`
  (`common.py:166-174`, explicit `ip.is_link_local or ip.is_unspecified`). Reproduced: all three returned `True`.
- `airgap_guard` only patches `socket.socket.connect`, `connect_ex` and `socket.getaddrinfo` (`common.py:191-220`).
  It does not cover `sendto`/`sendmsg` on UDP sockets, or any child process (`subprocess.run` in
  `scanner.py:98`, `343`, `426`, `548` and `mitigate.py:212`, plus `docker ps` at `platform_hints.py:133`, which refuses non-local daemons itself). Reproduced: UDP `sendto(b"x", ("192.0.2.1", 53))`
  succeeded inside the guard.
- `--no-airgap-guard` turns it off entirely (`cli.py:418`).
- The bridge request uses `urllib.request.urlopen` with default redirect handling (`scanner.py:538-541`); only the
  original URL host is checked (`scanner.py:535-537`). Whether a redirect to a public host is blocked depends on
  the guard being on. A test of this redirect case was not run here: **unknown in practice**.

**R3. VulnHunter results are auto-imported and always described as a confirmed working exploit (T, S). Confirmed
and reproduced.** With no `VULNHUNTER_*` setting, the connector imports the last `*_VULNHUNT_RESULTS_*` folder found
under `--target`, which defaults to the current directory (`scanner.py:519-521`, `cli.py:429`). Every row gets the
text "VulnHunter confirmed an exploitable flaw" and "VulnHunter only reports flaws it could back with a working
proof of concept" regardless of its `Exploit Test` or `Status` columns (`scanner.py:462-463`, parsed at `452-454`).
`Low`, `Informational` and `Info` map to `OK` (`scanner.py:451-452`). Reproduced: a planted folder with two rows
marked `FAIL` / `Unconfirmed` was imported (`Scanner used: vulnhunter+local`), both shown as "confirmed", and the
`Low` row shown as `[ OK ]`. Titles are copied as-is into terminal and Markdown output (`scanner.py:458-461`,
`cli.py:65`, `toolbox.py:201`).

**R4. Auth-log usernames are put unsanitized into printed commands (T). Confirmed and reproduced.** The auth-log
regexes capture any non-space string as the username (`correlate.py:155-157`). An `Accepted` line after enough
failures becomes a `login_success_after_failures` signal with that `user` (`correlate.py:186-190`), which becomes a
compromised user (`correlate.py:122`) and a `lock_account` action (`mitigate.py:197-199`). The preview joins the
argument list with spaces (`mitigate.py:125-126`, `235`) and prints it after `$ ` (`cli.py:134-137`) and into the
Markdown report (`toolbox.py:214`). Reproduced with a log line `Accepted password for x;id from 198.51.100.9`:
the output showed `$ usermod -L x;id` and `$ pkill -KILL -u x;id`. `lock_account` is never auto-applied
(`mitigate.py:37-40`, `243-244`), so the risk is a person copy-pasting the line into a root shell. Source strings
(`src`) used in narratives are also not sanitized (`correlate.py:116`, `129-130`); they are validated as IPs only
before block rules (`mitigate.py:187-195`).

**R5. `defend` can plan live-host lockdown (D). Confirmed and reproduced.** The `port-and-service-lockdown`
playbook triggers on the `defend` job when techniques such as `T1046` are seen (`port-and-service-lockdown.yaml:6-7`).
Its first step runs `scan_local_system` when no scan has run yet (`yaml:9-13`), with `--root` defaulting to `/`
(`cli.py:449`, `233`), then plans `close_port` and `enable_firewall` (`yaml:14-17`). For the `iptables` backend that
includes `iptables -P INPUT DROP` (`mitigate.py:110`). Reproduced (preview only) with
`defensive-ai defend --signals examples/signals.json --auth-log examples/auth.log`: three playbooks were chosen,
including `port-and-service-lockdown`, and the plan listed `iptables -I INPUT -p tcp --dport 2375 -j DROP` and
`iptables -P INPUT DROP`. Port 22 is accepted first (`mitigate.py:109`), but SSH on another port, or any other
remote-management service, is not; with `--apply` as root that could cut off remote access.

**Other residual risks seen in the code:**

- **R6. `VULNHUNTER_CMD` runs any command from the environment (E).** It is split with `shlex` and run as the
  current user, which is root during `--apply` (`scanner.py:546-548`). Air-gap guard does not apply to that process
  (see R2).
- **R7. Extra playbooks from `DEFENSIVE_AI_PLAYBOOKS` can override bundled ones by `id`** (later directories
  overwrite earlier entries, `playbooks.py:48-54`) and so change which actions are planned. They cannot call tools
  outside the toolbox (`playbooks.py:35-37`).
- **R8. Missing or unparseable timestamps merge unrelated signals (T).** `_ts` returns `0.0` on failure
  (`correlate.py:44-56`) and the window check treats `0` as "always within window" (`correlate.py:99`).
- **R9. Firewall detection can be fooled by text.** `nftables.conf` is matched with `policy\s+drop` anywhere in the
  file, comments included (`scanner.py:335`); the root-only rule check also accepts any `-j DROP` or `drop` word
  (`scanner.py:346`).
- **R10. SSH settings inside or after a `Match` block are not read**: parsing of a file stops at the first `Match`
  line (`scanner.py:292-294`).
- **R11. Malformed `--signals` input stops the run with a Python traceback**: `json.loads(Path(path).read_text())`
  has no error handling (`cli.py:215`).
- **R12. `--fail-on` is ignored by `simulate`** (it always returns 0, `cli.py:185-191`), and SARIF output contains
  findings only, not incidents (`toolbox.py:218-230`).
- **R15. A container can lie about its packages (T, S).** `verified_package` trusts `dpkg-query` and
  `/etc/os-release` inside the container (AS12). A container whose owner edits the dpkg database or os-release
  can turn a real CRITICAL into an "OK, not affected" (a false negative) or invent one. The banner is still shown
  in the finding's details, but no cross-check against the banner is made.
- **R16. Snapshot tampering or staleness changes verdicts (T).** Anyone who can write
  `~/.local/share/defensive-ai/distro/` can change verdicts (AS13). Every finding reports the snapshot's sha256
  (`data_snapshot_sha256`) and download date so it can be compared with `data/LOCK.json`, but the tool does not
  enforce that match. A stale snapshot misses newer CVEs; those stay `banner_only`. The Debian tracker JSON
  downloaded 2026-11-27 has no bullseye rows, so Debian 11 containers never get a verdict.
- **R13. Detection coverage is limited to the bundled rules** (16 ports, 8 banners, 2 components, 5 sshd settings,
  6 file-permission rules in `local_vulns.json`); anything else on an open port is reported only as a generic
  `PORT-OTHER` warning (`scanner.py:167-174`). The built-in scanner does not inspect source code or secrets.
- **R14. Report files** can include usernames, IPs, banners and port lists, and are written wherever the user
  points `--report/--json/--sarif` with default file permissions (`toolbox.py:259-277`). Who may read them is
  **unknown** (deployment-dependent).

- **R17. Apply still has residual write-side risk.** File backups do not cover firewall/nft/iptables changes, so a
  failed verify after `scan --apply` can roll back the file edits and leave new firewall rules in place. Use
  `defensive-ai fix --apply` for the SSH/Redis/Ollama file cycle (it does not enable the firewall).
  `--allow-host-apply` on a non-container host still has the lockout risk in R5. A live Redis/Ollama rebind is
  only attempted inside a container and never against PID 1, but it can drop current client connections. Backup
  directories store a byte copy of each edited file (a Redis `requirepass` in the same file would be in the
  backup). `fixcycle.py` refuses to change a symlink, but `fix_permissions` still follows symlinks (R1).

**Unknown:** whether the bundled ATT&CK data and banner rules are kept up to date (no update mechanism exists for
them; `update-data` refreshes distro, KEV, and EPSS snapshots only); integrity protection of the installed package (the code records SHA-256 digests of
the data files in `status` output, `toolbox.py:134`, but does not compare them to any expected value); logging or
audit trail of applied actions beyond the printed output and optional reports (none is written by default, so
repudiation (R) is not addressed by the code).
