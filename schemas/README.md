# JSON report schemas

| Schema | Status | Notes |
|---|---|---|
| [`findings-v2.json`](findings-v2.json) | **current**; `defensive-ai ... --json` writes `"schema": "findings-v2"`, checked in CI | adds grades `code_pattern` (VulnHunter source-code findings, capped at WARNING) and `event_observed` (defend/simulate incidents); `data_snapshot_sha256` = distro security snapshot used for that finding, else null; new required `rules_sha256` = bundled rules file |
| [`findings-v1.json`](findings-v1.json) | superseded (Week 1) | kept unchanged for reference; in v1, `data_snapshot_sha256` held the rules file hash |

Why a major bump and not v1.1: the meaning of an existing field changed and a new field became required, so v1
documents don't validate against v2 and v1 consumers would misread `data_snapshot_sha256`.

Additive fields on v2 (optional, so older v2 documents still validate): `kev` (CISA Known Exploited Vulnerabilities status from the offline snapshot) and `epss` (FIRST EPSS score from the offline snapshot). Current `defensive-ai --json` always emits them; they are `null` when the finding has no CVE, or when the matching snapshot is not installed. Scans never fetch these feeds.
