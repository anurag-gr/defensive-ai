# Changelog

All notable changes to defensive-ai. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [semantic versioning](https://semver.org/).

## [1.0.0] - 2026-11-28

First public release.

### Scanning
- **Distro-aware package verification** (`verified_package`): checks the installed package against Ubuntu and
  Debian security data with a Debian version comparator (stdlib only), so a patched package with an old-looking
  version string isn't reported. Snapshots are pinned in `src/defensive_ai/data/LOCK.json`.
- **Evidence grade on every finding**: `verified_package`, `banner_only` (capped at WARNING), `config_observed`,
  `code_pattern`, `event_observed`.
- **Exposed AI infrastructure checks**: Ollama, Docker API, MCP HTTP/SSE, Open WebUI and the OpenClaw gateway.
- **Offline CISA KEV and FIRST EPSS context** per CVE finding. Scans never fetch; `update-data` is the only
  command that uses the network.
- `scan --version-only` baseline, for comparing against naive version matching.
- JSON output that conforms to `schemas/findings-v2.json`, plus Markdown and SARIF reports.

### Fixing
- Playbook fix cycle for SSH, Redis and Ollama bind settings: unified-diff dry run by default, then
  backup → apply → re-scan to verify → automatic rollback if the finding remains. `rollback` restores the last backup.

### Evidence
- Pre-registered H5 (50 pairs, inconclusive) and H5b (310 pairs, supported) corpus evaluations. Every README number
  is rendered from `results/*.json` and checked in CI (`make check-results`).
- Six-tool comparison on the same target, a recorded one-command demo (`./demo.sh`), and a threat model.

[1.0.0]: https://github.com/anurag-gr/defensive-ai/commits/main
