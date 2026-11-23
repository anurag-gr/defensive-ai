# VulnHunter integration

**What VulnHunter is (verified 2026-11-23):** Capital One's open-source (Apache-2.0) *agentic source-code* security
tool. It ships as Claude Code skills (`/vulnhunt`, `/vulnhunter-fix`, `/vulnhunt-fix-verify`) and a headless runtime
(`vulnhunter-agent/`). Its findings come with executable proofs of concept, and it writes a `*_VULNHUNT_RESULTS_*`
directory whose `README.md` holds a summary table `ID | Title | CWE | Severity | Exploit Test | Status`.
It **requires frontier "Claude Opus" model access that you supply yourself (a paid service)**, so it cannot run inside an
air gap. Sources: https://github.com/capitalone/VulnHunter,
https://www.capitalone.com/tech/open-source/announcing-vulnhunter/,
https://github.com/capitalone/VulnHunter/blob/main/vulnhunt/phases/phase4_report.md,
https://github.com/capitalone/VulnHunter/blob/main/vulnhunter-agent/README.md.
A maintained fork makes it harness-portable (any agent harness / open-weight models):
https://github.com/nealbridges/VulnHunter.

## How defensive-ai connects (all optional; it falls back to the built-in scanner automatically)

| Mode | How to enable | What happens |
|---|---|---|
| Results import (air-gap friendly) | `VULNHUNTER_RESULTS_DIR=/media/usb/svc_VULNHUNT_RESULTS_x` or `scan --vulnhunter-results DIR`, or a results folder inside `--target` | Parses the README summary table into findings |
| On-site bridge | `VULNHUNTER_URL=http://192.168.50.5:8088` (loopback/private LAN only unless explicitly allowed) | `POST /scan {"target": "<path>"}` returns `{"findings": [...]}` |
| Local command | `VULNHUNTER_CMD="/opt/vh-bridge/run"` | Runs `<cmd> <target>` and reads the same JSON from stdout |

**Bridge JSON contract (defined by defensive-ai, not an upstream VulnHunter API):**
```json
{"findings": [{"id": "VULN-001", "title": "SQL injection in /login", "cwe": "CWE-89",
               "severity": "High+|High|Medium|Low|Informational", "location": "app/login.py:42",
               "status": "Confirmed", "fix": "Use parameterized queries"}]}
```
Severity mapping: High+ -> CRITICAL, High -> ACTION NEEDED, Medium -> WARNING, Low/Informational -> OK.
Exports: `--json`, `--report` (Markdown), and `--sarif` (SARIF 2.1.0).

## Local fallback (always runs, free, offline)
Read-only checks: listening ports from `/proc/net/*` (netstat fallback), loopback-only service banners matched against
`data/local_vulns.json` (e.g., CVE-2024-6387, CVE-2011-2523), sudo/pkexec versions, sshd settings, firewall state,
and permissions on shadow/passwd/sudoers/private keys. Free OSS tools to add later: Trivy (offline DB,
https://trivy.dev/latest/docs/advanced/air-gap/), Grype (https://github.com/anchore/grype), Semgrep CE
(https://github.com/semgrep/semgrep).
