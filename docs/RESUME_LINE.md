# Resume line

The current line is filled from [results/timing.json](../results/timing.json) and
[results/h5b.json](../results/h5b.json). `make check-results` and pytest verify every number in this file against
those results. This file is the approved text and is not auto-rendered.

Note on the comparison: distro-aware package matching is not new (Trivy does it too, and its row is next to ours in the
README results table). What is different here is that it is fully offline, grades its evidence, checks AI infrastructure, and
fixes with verify and rollback.

Built a fully offline, air-gapped host-security CLI (Python, ~1.3 s, 28.1 MiB) that grades the evidence behind every finding (version-banner matches capped at WARNING), detects exposed AI infrastructure (Ollama, MCP, Open WebUI, OpenClaw, Docker API) with plain-language fixes, and applies playbook fixes with re-scan verification and rollback; on a preregistered corpus of 62 OpenSSH package versions (267 not-affected pairs in a 310-pair corpus), checking the installed package against distro security data gave 2/267 false positives vs 71/267 for naive version-only matching (Trivy also 0/267) and detected 43/43 affected pairs (Wilson 95% CI 91.80-100.00%).

## History

Earlier lines, kept for the record.

### Earlier version (H5b framing, commit 5abcb29)

Led with 71 to 2 and did not show Trivy's row next to it.

Built an offline host-security CLI (Python, ~1.3 s, 28.1 MiB): on a preregistered corpus of 62 patched/unpatched OpenSSH package versions (310 image–CVE labels), distro-aware matching cut false positives from 71/267 to 2/267 vs version-only matching (non-overlapping 95% intervals) with 0 false negatives; detects exposed AI infrastructure (Ollama, MCP, Open WebUI, OpenClaw, Docker API) with plain-language fixes and verified rollback.

### Earlier version (H5, inconclusive)

Filled from [results/timing.json](../results/timing.json) and [results/corpus.json](../results/corpus.json).

Built an offline host-security CLI (Python, ~1.3 s, 28.1 MiB): on a preregistered set of 10 patched/unpatched OpenSSH images (50 image–CVE labels), distro-aware matching gave 2/40 false positives vs 10/40 for version-only matching, with 0 false negatives (95% intervals overlap); detects exposed AI infrastructure (Ollama, Docker API) with plain-language fixes.
