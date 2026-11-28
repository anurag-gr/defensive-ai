# Resume line

The current line is filled from [results/timing.json](../results/timing.json) and [results/h5b.json](../results/h5b.json). `make check-results` and pytest verify every number in this file against those results. This file is the approved text and is not auto-rendered.

Built an offline host-security CLI (Python, ~1.3 s, 28.1 MiB): on a preregistered corpus of 62 patched/unpatched OpenSSH package versions (310 image–CVE labels), distro-aware matching cut false positives from 71/267 to 2/267 vs version-only matching (non-overlapping 95% intervals) with 0 false negatives; detects exposed AI infrastructure (Ollama, MCP, Open WebUI, OpenClaw, Docker API) with plain-language fixes and verified rollback.

## Earlier version (H5, inconclusive)

Filled from [results/timing.json](../results/timing.json) and [results/corpus.json](../results/corpus.json).

Built an offline host-security CLI (Python, ~1.3 s, 28.1 MiB): on a preregistered set of 10 patched/unpatched OpenSSH images (50 image–CVE labels), distro-aware matching gave 2/40 false positives vs 10/40 for version-only matching, with 0 false negatives (95% intervals overlap); detects exposed AI infrastructure (Ollama, Docker API) with plain-language fixes.
