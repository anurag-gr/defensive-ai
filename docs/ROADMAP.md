# Roadmap

Each phase must pass its acceptance check before the next one starts. Everything uses free/open-source tools only.

| Phase | Deliverable | Acceptance check | Effort |
|---|---|---|---|
| **0. CLI MVP (done)** | `defensive-ai` package: scan / defend / simulate / playbooks / status, 5 YAML playbooks, offline ATT&CK KB (27 techniques), offline vuln rules, VulnHunter connector + local fallback, air-gap guard | `pip install -e .` works; `pytest` passes 51/51; CLI runs with no internet | done |
| **1. Pi bring-up** | Raspberry Pi OS Lite on the primary BOM; second NIC on the SPAN port; `defensive-ai status` reports all OK | Box boots unattended after power loss (UPS); `status` shows OK with WAN unplugged | 1 weekend |
| **2. Sensors** | Suricata with offline ET Open rules (https://rules.emergingthreats.net/open/), Zeek (https://zeek.org/), auditd watches for `/etc/shadow`, `authorized_keys`, cron | A test port scan from a LAN laptop shows up as a `port_scan` signal | 1–2 weeks |
| **3. Signal adapters** | Small parsers: Suricata `eve.json` -> signals, Zeek `conn.log` beacon detection -> `beacon_outbound`, auditd -> `credential_file_access`; systemd timer runs `defensive-ai defend` every minute | A replayed PCAP of scan + brute force + beacon produces one CRITICAL incident | 2 weeks |
| **4. Detection content** | Sigma rules (https://github.com/SigmaHQ/sigma) evaluated offline (e.g., Zircolite, https://github.com/wagga40/Zircolite); YARA (https://github.com/VirusTotal/yara); refresh the ATT&CK KB from the official STIX (https://github.com/mitre-attack/attack-stix-data) | Every KB technique has at least one rule; rule-to-technique mapping tests pass | 2 weeks |
| **5. Local LLM explainer (optional)** | hailo-ollama (Pi) / llama.cpp (x86) rewrites the report in plain language; falls back to template text if no model | Report generation works with the model removed | 1 week |
| **6. Signed sneakernet updates** | `defensive-ai-update.tar` with KB + rules + playbooks, signed with cosign (https://github.com/sigstore/cosign) or minisign on an offline staging laptop; box verifies the signature before import | An unsigned or tampered bundle is rejected; a signed one changes the ruleset version | 1 week |
| **7. VulnHunter bridge** | Optional on-site bridge that runs VulnHunter (or the harness-portable fork) on a connected staging machine and exports `*_VULNHUNT_RESULTS_*` over sneakernet | `scan --vulnhunter-results DIR` merges findings into the report | 1 week |
| **8. Windows `.exe`** | Single-file builds with **PyInstaller** (free, https://pyinstaller.org) and/or **Nuitka** (free, https://nuitka.net); Windows-specific checks (netstat fallback, firewall via `netsh`) | `defensive-ai.exe status` and `simulate` work on a clean Windows VM with no Python installed | 1–2 weeks |
| **9. Pilot** | One design-partner site (air-gapped lab, clinic, or small manufacturer) | 30 days of uptime, every CRITICAL triaged, false-positive rate tracked | 30 days |
