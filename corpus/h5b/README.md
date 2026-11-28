# H5b corpus

Larger labeled `openssh-server` corpus for the H5b preregistration
(`PREREGISTRATION.md` section committed as `59bc635`, 2026-11-27T20:12:52-05:00 America/New_York).

- 62 official point-in-time amd64 versions (Ubuntu focal/jammy/noble Release, Security, or Updates;
  Debian bookworm and trixie point releases; plus the two existing bullseye images). 5 CVEs, 310 labels.
- The original ten H5 images are reused under the same names. New Ubuntu packages come from Launchpad
  librarian; new Debian packages from snapshot.debian.org. No Ubuntu Pro / ESM, no Proposed-only versions.
- Manifest: [`versions.json`](versions.json). Labels: [`ground_truth.json`](ground_truth.json).
- Build: `python3 scripts/h5b_build.py all`. Scan: `scripts/h5b_scan.sh`. Results:
  `python3 scripts/build_results.py` writes [`../../results/h5b.json`](../../results/h5b.json).
- Docker tags cannot contain `+`; `versions.json` records `docker_tag` with `+` replaced by `_`. Labels keep the preregistered names.
