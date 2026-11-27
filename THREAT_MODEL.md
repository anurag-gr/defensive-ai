# defensive-ai threat model

Version covered: `defensive-ai` 0.1.0 (`pyproject.toml`, `src/defensive_ai/__init__.py`).
Every statement here was checked against `pyproject.toml`, `README.md` and the source in `src/defensive_ai/`
(Python, playbook YAML and data JSON). Line numbers refer to that code as of this document's commit.
Where the code does not settle a question, this document says **unknown**.

Method: the four questions of the Threat Modeling Manifesto as used by the OWASP Threat Modeling Cheat Sheet
(what are we working on, what can go wrong, what are we doing about it, did we do enough). Threats are tagged
with STRIDE categories: Spoofing (S), Tampering (T), Repudiation (R), Information disclosure (I),
Denial of service (D), Elevation of privilege (E).

## Scope

**In scope: the `defensive-ai` command-line tool as shipped in this repository.**

- Entry point: console script `defensive-ai = defensive_ai.cli:main` (`pyproject.toml`). Python `>=3.9`; the only
  runtime dependency is `PyYAML>=5.4` (`pyproject.toml`).
- Commands (`src/defensive_ai/cli.py:252-282`): `scan`, `defend`, `simulate`, `playbooks`, `status`. Global flags:
  `--no-color`, `--no-airgap-guard` (`cli.py:242-243`).
- One agent (`src/defensive_ai/agent.py:25-79`) picks YAML playbooks (`src/defensive_ai/playbooks/*.yaml`) and runs
  their steps with six toolbox functions (`src/defensive_ai/toolbox.py:263-270`): `scan_local_system`,
  `lookup_attack_pattern`, `correlate_signals`, `run_mitigation`, `write_report`, `check_airgap_readiness`.
- Bundled offline data: `data/attack_kb.json` (27 techniques, labeled "MITRE ATT&CK Enterprise v20.1") and
  `data/local_vulns.json` (ruleset `2026.11.27b`: 16 port, 5 banner, 2 component, 5 sshd, 6 permission rules).
- Default behavior is a preview. Changes happen only with `--apply` **and** root (`mitigate.py:187-194`).
  `simulate` always runs with `apply=False` (`cli.py:186`).

**What the tool does to the host (read side):**

- Reads `/proc/net/{tcp,tcp6,udp,udp6}` to list listening sockets (`scanner.py:69-89`); falls back to
  `netstat -an` when there is no `/proc` (`scanner.py:92-114`, `536-537`).
- Connects to each listening TCP port on `127.0.0.1` and reads up to 256 bytes of greeting, without sending
  anything (`scanner.py:117-126`, `178-220`), unless `--no-banners`.
- Reads `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` (`scanner.py:223-246`), `/etc/ufw/ufw.conf` and
  `/etc/nftables.conf` (`scanner.py:277-283`); when run as root on `/`, runs `nft list ruleset` / `iptables -S`
  (`scanner.py:286-294`).
- `stat`s six system files and globs SSH private keys and `authorized_keys` (`scanner.py:311-362`,
  `local_vulns.json` `permission_rules`, `key_globs`, `authorized_keys_globs`).
- Runs `sudo -V` and `pkexec --version` to read versions when scanning `/` (`scanner.py:365-391`, `550-551`).
- Only when a version rule matches a service greeting while scanning `/` (`scanner.py:202`), it looks up which
  host ports Docker publishes, to choose the fix text. It reads `docker-proxy` command lines from `/proc/*/cmdline`
  (`platform_hints.py:82`) and runs `docker ps` (read-only, 5 s timeout, `platform_hints.py:124`, `133`). The `docker`
  CLI is pinned to a local daemon: `DOCKER_HOST` unset means `unix:///var/run/docker.sock`, and an `ssh://` or
  public-address `DOCKER_HOST` is refused (`platform_hints.py:106`).
- Looks for `OLLAMA_HOST` (`scanner.py:539`, `ai_infra.py:75-100`): reads
  `{etc,lib,usr/lib}/systemd/system/ollama.service` and `etc/systemd/system/ollama.service.d/*.conf` under the root,
  and for each `/proc/<pid>` whose `comm` is `ollama`, reads that process's `environ` and keeps only the
  `OLLAMA_HOST` value. Other users' `environ` files are unreadable without root and are skipped. Nothing is sent to
  the Ollama API.
- `defend` reads a user-given signals JSON file and an sshd auth log (`cli.py:155-157`, `toolbox.py:72-77`).

**What the tool can do to the host (write side, only with `--apply` as root):** the allow-list in
`mitigate.py:18`: `block_ip`, `block_outbound`, `close_port`, `enable_firewall` (via `ufw`, `nft` or `iptables`,
`mitigate.py:53-88`), `fix_permissions` (`os.chmod`, `mitigate.py:207-209`) and `harden_ssh` (writes
`/etc/ssh/sshd_config.d/90-defensive-ai.conf`, never reloads sshd, `mitigate.py:200-206`). `lock_account`,
`isolate_host`, `update_package`, `code_fix`, `review_*` are only printed as manual steps (`mitigate.py:187-188`).
Reports are written to paths given by `--report/--json/--sarif` (`toolbox.py:241-260`).

**Out of scope:** the hardware build and other files in `docs/`; VulnHunter itself (an external project the tool
only imports results from or calls, `scanner.py:1-13`); any network sensor that produces signals for `defend`
(README "Scope and limits"); the operating system and Python interpreter.

**Unknown:** the intended deployment model beyond what the README states (who runs it, how often, under which
account, whether as a service); whether it is meant to run on non-Linux hosts in production (the mitigation
commands are Linux-only, `mitigate.py:53-106`).

## Assets

| Asset | Where in code | Why it matters |
|---|---|---|
| Host firewall state | `mitigate.py:61-88` | `--apply` can add DROP rules or set the INPUT policy to DROP. |
| File permissions of `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/crontab`, SSH private keys, `authorized_keys` | `local_vulns.json` `permission_rules`, `key_globs`, `authorized_keys_globs`; `mitigate.py:207-209` | Read by the scanner; changed by `--apply`. |
| SSH server configuration | `mitigate.py:200-206` | `--apply` stages a drop-in that disables password login. |
| Remote access to the box (SSH, port 22) | `mitigate.py:79-88`, `152-153` | Firewall and SSH changes can lock the owner out if misapplied. |
| Integrity of findings and incident reports | `scanner.py`, `correlate.py`, `toolbox.py:183-238` | Users act on them; copy-paste commands are printed. |
| Bundled knowledge (`attack_kb.json`, `local_vulns.json`) and playbooks | `common.py:111-123`, `playbooks.py:46-55` | Decide what is flagged and what actions are planned. |
| Air-gap property ("Internet: not used") | `common.py:174-219`, `cli.py:49` | The tool tells the user no internet is used. |
| Report files | `toolbox.py:241-260` | Contain host details (listening ports, banners, usernames, IPs). |

## Adversaries

Derived from the inputs the code accepts. Motivation and skill levels are **unknown**; the code does not define them.

1. **Network attacker** whose activity shows up in an auth log or signals file (the attacker the tool defends
   against). They control the usernames and source strings that sshd writes into the log
   (`correlate.py:154-196`).
2. **Local unprivileged user** on the scanned host who can create files under paths the tool reads: symlinks in
   their own home directory (`home/*/.ssh/...` globs) or a `*_VULNHUNT_RESULTS_*` folder in the working directory.
3. **Supplier of a VulnHunter results folder, bridge (`VULNHUNTER_URL`) or command (`VULNHUNTER_CMD`)**
   (`scanner.py:440-502`).
4. **Anyone who can set the environment** of the run (`VULNHUNTER_*`, `DEFENSIVE_AI_PLAYBOOKS`,
   `DEFENSIVE_AI_ALLOWLIST`; `scanner.py:443-445`, `playbooks.py:22`, `mitigate.py:134`).
5. **The operator by mistake**: running `--apply` as root on a remote box (lockout).

## Attack surfaces

| # | Surface | Code | STRIDE |
|---|---|---|---|
| AS1 | Auth log text passed with `--auth-log` (regex `\S+` for user and source) | `correlate.py:154-196`, `toolbox.py:72-77` | T, S |
| AS2 | Signals JSON passed with `--signals` (fields `type`, `src`, `target`, `user`, `host`, `time`) | `cli.py:155-157`, `correlate.py:87-147` | T, S, D |
| AS3 | Filesystem under `--root` (default `/`): config files, globbed key paths, symlinks | `scanner.py:223-362` | T, E |
| AS4 | Local service greetings read from `127.0.0.1` ports | `scanner.py:117-126`, `178-220` | T |
| AS5 | VulnHunter results: folder from `VULNHUNTER_RESULTS_DIR`, `--vulnhunter-results`, or **auto-found** under `--target` (default `.`) | `scanner.py:460-481`, `cli.py:254-255` | T, S |
| AS6 | VulnHunter bridge over HTTP (`VULNHUNTER_URL`, local hosts only unless `allow_remote`) | `scanner.py:483-493` | T, I |
| AS7 | VulnHunter command (`VULNHUNTER_CMD`, run with `subprocess.run` after `shlex.split`) | `scanner.py:495-502` | E, T |
| AS8 | Extra playbook directory `DEFENSIVE_AI_PLAYBOOKS` (YAML loaded with `yaml.safe_load`; steps limited to the six toolbox tools) | `playbooks.py:20-55` | T |
| AS9 | `--apply` mitigation path (firewall commands via `subprocess.run`, `os.chmod`, file write) | `mitigate.py:164-217` | E, D |
| AS10 | Terminal and report output (titles, usernames, IPs printed and written to Markdown) | `cli.py:54-110`, `toolbox.py:183-214` | T |
| AS11 | Network egress during a run (governed by the air-gap guard) | `common.py:156-219`, `agent.py:61` | I |

## Mitigations

What the code already does, with references:

- **Preview by default.** Nothing is changed without `--apply`; with `--apply` but without root the status is
  `needs-admin` (`mitigate.py:187-194`). `simulate` hard-codes `apply=False` (`cli.py:186`).
- **Allow-list of automatic actions.** Only six local action types can be applied (`mitigate.py:18`); account
  locks, host isolation, package updates and code fixes are printed for a human (`mitigate.py:187-188`).
- **Mitigation commands run without a shell.** Commands are lists passed to `subprocess.run` with a 30 s timeout
  (`mitigate.py:210-214`), so the shell does not interpret them when applied. (The printed preview text is a
  different matter, see Residual risk R4.)
- **IP validation before block rules.** `block_ip` / `block_outbound` are only planned for strings that parse as IP
  addresses, skip loopback, and honor `DEFENSIVE_AI_ALLOWLIST` (`mitigate.py:45-50`, `132-150`).
- **SSH lockout guard.** The hardening file is staged and sshd is deliberately not reloaded (`mitigate.py:200-206`);
  the firewall-enable commands keep port 22 open (`mitigate.py:79-88`).
- **Firewall reads only as root on `/`**, and listing commands only, during a scan (`scanner.py:286-294`).
- **Banner grabbing is loopback-only and receive-only** (`scanner.py:117-126`); a version match is labeled
  graded `banner_only`, capped at WARNING, and labeled "Possible — version match only; your distro may have patched
  it." (`common.py:78-84`).
- **Air-gap guard** wraps every agent run (`agent.py:61`): it patches `socket.socket.connect`,
  `socket.socket.connect_ex` and `socket.getaddrinfo` to refuse non-local addresses and DNS names
  (`common.py:174-219`). `status` tests that it blocks a connection to `192.0.2.1:443` (`toolbox.py:140-149`).
- **VulnHunter bridge host check:** `VULNHUNTER_URL` must resolve to a local address unless `allow_remote=True`
  (`scanner.py:484-486`); `status` warns when the bridge host is not local (`toolbox.py:157-161`).
- **VulnHunter failures never crash the scan**; it falls back to the built-in scanner (`scanner.py:471-472`).
- **Playbooks:** parsed with `yaml.safe_load` (`playbooks.py:51`), every step must name a known toolbox tool
  (`playbooks.py:35-37`), and the condition language is a small regex-based evaluator, not `eval`
  (`playbooks.py:70-92`).
- **Simulation uses documentation-only addresses** (RFC 5737 ranges, `agent.py:82-102`).
- **No color codes in non-interactive output:** color only when stdout is a TTY and `--no-color`/`NO_COLOR` are not
  set (`cli.py:288`).

## Residual risk

Each item below was confirmed by reading the code and, where marked, reproduced locally in a scratch directory
under `/tmp` (no repository files were changed).

**R1. `--apply` follows symlinks and can change permissions outside `--root` (T, E). Confirmed and reproduced.**
`check_permissions` uses `Path.stat()` and `os.stat()`, which follow symlinks, and has no check that the resolved
path stays under `--root` (`scanner.py:315-317`, `330-334`, `347-349`). `_apply` then calls
`os.chmod(Path(root) / path)`, which also follows symlinks (`mitigate.py:207-209`). Repro: a fake root whose
`etc/shadow` was a symlink to a `0644` file outside the root; `run_actions(..., apply=True, is_root=True)` returned
`applied` and the outside file became `0640`. Because the key globs include `home/*/.ssh/id_*` and
`home/*/.ssh/authorized_keys`, a local user controls symlinks in paths a root `--apply` run will `chmod`.

**R2. The air-gap guard is narrower than "Internet: not used" suggests (I). Confirmed and reproduced.**
- `is_local_address` returns `True` for link-local (`169.254.0.0/16`, which includes cloud metadata at
  `169.254.169.254`), the unspecified address `0.0.0.0`, and IPv4-mapped forms such as `::ffff:169.254.169.254`
  (`common.py:159-167`, explicit `ip.is_link_local or ip.is_unspecified`). Reproduced: all three returned `True`.
- `airgap_guard` only patches `socket.socket.connect`, `connect_ex` and `socket.getaddrinfo` (`common.py:184-213`).
  It does not cover `sendto`/`sendmsg` on UDP sockets, or any child process (`subprocess.run` in
  `scanner.py:97`, `290`, `373`, `497` and `mitigate.py:212`, plus `docker ps` at `platform_hints.py:133`, which refuses non-local daemons itself). Reproduced: UDP `sendto(b"x", ("192.0.2.1", 53))`
  succeeded inside the guard.
- `--no-airgap-guard` turns it off entirely (`cli.py:243`, `133`).
- The bridge request uses `urllib.request.urlopen` with default redirect handling (`scanner.py:487-490`); only the
  original URL host is checked (`scanner.py:484-486`). Whether a redirect to a public host is blocked depends on
  the guard being on. A test of this redirect case was not run here: **unknown in practice**.

**R3. VulnHunter results are auto-imported and always described as a confirmed working exploit (T, S). Confirmed
and reproduced.** With no `VULNHUNTER_*` setting, the connector imports the last `*_VULNHUNT_RESULTS_*` folder found
under `--target`, which defaults to the current directory (`scanner.py:468-470`, `cli.py:254`). Every row gets the
text "VulnHunter confirmed an exploitable flaw" and "VulnHunter only reports flaws it could back with a working
proof of concept" regardless of its `Exploit Test` or `Status` columns (`scanner.py:409-410`, parsed at `399-401`).
`Low`, `Informational` and `Info` map to `OK` (`scanner.py:398-399`). Reproduced: a planted folder with two rows
marked `FAIL` / `Unconfirmed` was imported (`Scanner used: vulnhunter+local`), both shown as "confirmed", and the
`Low` row shown as `[ OK ]`. Titles are copied as-is into terminal and Markdown output (`scanner.py:405-408`,
`cli.py:65`, `toolbox.py:200`).

**R4. Auth-log usernames are put unsanitized into printed commands (T). Confirmed and reproduced.** The auth-log
regexes capture any non-space string as the username (`correlate.py:154-156`). An `Accepted` line after enough
failures becomes a `login_success_after_failures` signal with that `user` (`correlate.py:185-189`), which becomes a
compromised user (`correlate.py:122`) and a `lock_account` action (`mitigate.py:154-156`). The preview joins the
argument list with spaces (`mitigate.py:93-94`, `186`) and prints it after `$ ` (`cli.py:109-110`) and into the
Markdown report (`toolbox.py:208`). Reproduced with a log line `Accepted password for x;id from 198.51.100.9`:
the output showed `$ usermod -L x;id` and `$ pkill -KILL -u x;id`. `lock_account` is never auto-applied
(`mitigate.py:18`, `187-188`), so the risk is a person copy-pasting the line into a root shell. Source strings
(`src`) used in narratives are also not sanitized (`correlate.py:116`, `129-130`); they are validated as IPs only
before block rules (`mitigate.py:145`, `149`).

**R5. `defend` can plan live-host lockdown (D). Confirmed and reproduced.** The `port-and-service-lockdown`
playbook triggers on the `defend` job when techniques such as `T1046` are seen (`port-and-service-lockdown.yaml:6-7`).
Its first step runs `scan_local_system` when no scan has run yet (`yaml:9-13`), with `--root` defaulting to `/`
(`cli.py:266`, `178`), then plans `close_port` and `enable_firewall` (`yaml:14-17`). For the `iptables` backend that
includes `iptables -P INPUT DROP` (`mitigate.py:85-88`). Reproduced (preview only) with
`defensive-ai defend --signals examples/signals.json --auth-log examples/auth.log`: three playbooks were chosen,
including `port-and-service-lockdown`, and the plan listed `iptables -I INPUT -p tcp --dport 2375 -j DROP` and
`iptables -P INPUT DROP`. Port 22 is accepted first (`mitigate.py:87`), but SSH on another port, or any other
remote-management service, is not; with `--apply` as root that could cut off remote access.

**Other residual risks seen in the code:**

- **R6. `VULNHUNTER_CMD` runs any command from the environment (E).** It is split with `shlex` and run as the
  current user, which is root during `--apply` (`scanner.py:495-497`). Air-gap guard does not apply to that process
  (see R2).
- **R7. Extra playbooks from `DEFENSIVE_AI_PLAYBOOKS` can override bundled ones by `id`** (later directories
  overwrite earlier entries, `playbooks.py:48-54`) and so change which actions are planned. They cannot call tools
  outside the toolbox (`playbooks.py:35-37`).
- **R8. Missing or unparseable timestamps merge unrelated signals (T).** `_ts` returns `0.0` on failure
  (`correlate.py:44-56`) and the window check treats `0` as "always within window" (`correlate.py:99`).
- **R9. Firewall detection can be fooled by text.** `nftables.conf` is matched with `policy\s+drop` anywhere in the
  file, comments included (`scanner.py:282`); the root-only rule check also accepts any `-j DROP` or `drop` word
  (`scanner.py:293`).
- **R10. SSH settings inside or after a `Match` block are not read**: parsing of a file stops at the first `Match`
  line (`scanner.py:239-241`).
- **R11. Malformed `--signals` input stops the run with a Python traceback**: `json.loads(Path(path).read_text())`
  has no error handling (`cli.py:155-157`).
- **R12. `--fail-on` is ignored by `simulate`** (it always returns 0, `cli.py:184-190`), and SARIF output contains
  findings only, not incidents (`toolbox.py:217-229`).
- **R13. Detection coverage is limited to the bundled rules** (16 ports, 5 banners, 2 components, 5 sshd settings,
  6 file-permission rules in `local_vulns.json`); anything else on an open port is reported only as a generic
  `PORT-OTHER` warning (`scanner.py:166-173`). The built-in scanner does not inspect source code or secrets.
- **R14. Report files** can include usernames, IPs, banners and port lists, and are written wherever the user
  points `--report/--json/--sarif` with default file permissions (`toolbox.py:249-256`). Who may read them is
  **unknown** (deployment-dependent).

**Unknown:** whether the bundled ATT&CK and vulnerability data are kept up to date after `2026.11.23` (no update
mechanism exists in the code); integrity protection of the installed package (the code records SHA-256 digests of
the data files in `status` output, `toolbox.py:133`, but does not compare them to any expected value); logging or
audit trail of applied actions beyond the printed output and optional reports (none is written by default, so
repudiation (R) is not addressed by the code).
