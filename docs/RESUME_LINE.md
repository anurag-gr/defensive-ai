# Resume line

Architect-approved wording (2026-11-27). The numbers come from [results/timing.json](../results/timing.json) (1.3 s, 28.1 MiB) and [results/corpus.json](../results/corpus.json) (50 labels, 2/40 vs 10/40, 0 false negatives, overlapping 95% intervals). This file is the approved text and is not auto-rendered.

Built an offline host-security CLI (Python, ~1.3 s, 28.1 MiB): on a preregistered set of 10 patched/unpatched OpenSSH images (50 image–CVE labels), distro-aware matching gave 2/40 false positives vs 10/40 for version-only matching, with 0 false negatives (95% intervals overlap); detects exposed AI infrastructure (Ollama, Docker API) with plain-language fixes.
