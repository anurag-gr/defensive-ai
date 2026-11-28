# results/

Every number in the top-level README comes from a JSON file here, and every JSON file is built from raw output
in `raw/` (Rule 3: no number without a file behind it).

```
make results          # = python3 scripts/build_results.py && python3 scripts/render_readme.py
make reproduce        # results + both checks
make check-results    # CI: fails if a JSON file or a README block no longer matches its source
```

| File | Built from | What |
|---|---|---|
| `timing.json` | `raw/timing/time_run{1,2,3}.txt` (`/usr/bin/time -v`), `scan_run*.json`, `listening_tcp_sockets.txt`, `measured_at.txt` | defensive-ai wall time, peak RSS, and what it reported for the demo target |
| `machine.json` | `raw/machine_specs.txt` (`lscpu`, `free -b`, `uname -a`, `/etc/os-release`, `python3 --version`) | the machine the timings were taken on |
| `comparison.json` | `raw/comparison-ubuntu-target/*` (defensive-ai, nmap, nuclei, Trivy, Grype, Lynis output plus `/usr/bin/time -v`, `target.txt`, `data_versions.txt`; written by `scripts/compare_tools.sh`) | the current comparison table (Ubuntu 22.04 demo target, one time window); commands and caveats in [../COMPARISON.md](../COMPARISON.md) |
| `comparison_alpine_archive.json` | `raw/comparison/*` plus `raw/timing-alpine-target/*` | the earlier comparison on the Alpine target (archive) |
| `corpus.json` | `raw/corpus/<image>/` (`A_version_only.json`, `B_distro_aware.json`, `C_trivy.json.gz`, `target.txt`), `raw/corpus/preflight.txt`, `../corpus/ground_truth.json`; written by `scripts/corpus_scan.sh` | preregistered H5 corpus result: per-pair calls, FP/FN with 95% Wilson intervals on both label sets, H5 verdict |
| `h5b.json` | `raw/h5b/<image>/` (`A_version_only.json`, `B_distro_aware.json`, `C_trivy.json.gz`, `target.txt`), `raw/h5b/preflight.txt`, `raw/h5b/finished_at.txt`, `../corpus/h5b/ground_truth.json`; written by `scripts/h5b_scan.sh` | preregistered H5b corpus result: per-pair calls, FP/FN with 95% Wilson intervals on both label sets, H5b verdict |
| `laptop.json` | `raw/laptop/` (`setup.txt`, `scan.json`, `scan.txt`; written by `scripts/laptop_scan.sh`) | laptop-like setup with an exposed Ollama |

Notes on the raw files:

- In `raw/timing/time_run*.txt` the "Command being timed" path was shortened from the box's checkout path to `.`;
  nothing else was edited.
- `raw/h5b/` holds the 62-image H5b scan (A/B/Trivy per image, preflight, finished_at). Built only when `raw/h5b/finished_at.txt` exists, so CI `--check` still passes on commits without the raw run.
- `raw/demo-gif/` holds the recorded `./demo.sh` asciinema cast, the rendered GIF notes, and the recording command (`NOTES.txt`).
- `raw/ai-infra/` holds the live trigger/clean container runs for the MCP, Open WebUI and OpenClaw checks (`NOTES.txt` explains fixtures-in-CI vs live-on-the-box).
- `raw/playbook-fix/` holds the playbook fix-cycle demo output (dry-run diffs, apply, re-scan, rollback) when present.
- `raw/comparison/` and `raw/comparison-ubuntu-target/` files are unedited and still contain the box's tool paths (for example `/workspace/dai-tools`).
  Trivy and Grype JSON are gzipped.
- `raw/comparison/defensive-ai-earlier_time_run*.txt` is the defensive-ai row of the original comparison run
  (before the evidence-grading and rule changes), which COMPARISON.md quotes. The README's defensive-ai row uses the
  re-measured `timing.json` instead. `raw/timing/` is the current demo target; `raw/timing-alpine-target/` the earlier one.
- A value with no raw file is written as **TBD**, never estimated.
