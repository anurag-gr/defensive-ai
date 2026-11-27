# Labeled corpus (Week 2)

Ten Docker images: five distro releases × two openssh-server versions. Each image runs only `sshd`, with password and
keyboard-interactive logins off and no keys installed, so nobody can log in.

| Release | `current` (security-updated on 2026-11-27) | `vulnerable` (older official package) |
|---|---|---|
| ubuntu:20.04 (focal) | 1:8.2p1-4ubuntu0.13 | 1:8.2p1-4 (focal release pocket) |
| ubuntu:22.04 (jammy) | 1:8.9p1-3ubuntu0.18 | 1:8.9p1-3 (jammy release pocket) |
| ubuntu:24.04 (noble) | 1:9.6p1-3ubuntu13.20 | 1:9.6p1-3ubuntu13 (noble release pocket) |
| debian:11 (bullseye) | 1:8.4p1-5+deb11u7 (snapshot.debian.org, debian-archive) | 1:8.4p1-5 (snapshot.debian.org, 2021-08-15) |
| debian:12 (bookworm) | 1:9.2p1-2+deb12u10 | 1:9.2p1-2 (snapshot.debian.org, 2023-06-11) |

- Base images are pinned by digest. Packages come from official archives only. Every `.deb` fetched by URL has its
  sha256 checked in the Dockerfile.
- Exact versions, origins, URLs and hashes: [`versions.json`](versions.json). What each built image actually contains
  (`dpkg-query`, `sshd -t`): [`../results/raw/corpus/installed_versions.txt`](../results/raw/corpus/installed_versions.txt).
- Ground truth: [`ground_truth.json`](ground_truth.json). There is one label per (image, CVE) for the 5 preregistered
  CVEs, giving 50 labels: 10 affected and 40 not affected. Each label carries the tracker's status, the fixed version
  and its source URL (Debian Security Tracker or Ubuntu CVE tracker). The labeling rule is spelled out in each label's
  `basis` field.
- `label_source`: `tracker` (44 labels: 10 affected, 34 not affected) when the label comes from the tracker's own
  status or fixed version for that release; `derived` (6 labels, all not affected) when the tracker has no row for the
  release and the label follows a stated rule (`derived_rule`): Ubuntu 22.04/24.04 × CVE-2018-15473 ("upstream fixed
  in 7.8; release ships 8.9p1/9.6p1") and Debian 11 × CVE-2018-15473 (fixed in unstable 1:7.7p1-4, bullseye ships
  1:8.4p1). Results report false positives/negatives for all labels and for tracker-only labels
  ([PREREGISTRATION.md](../PREREGISTRATION.md)).
- The Debian Security Tracker JSON downloaded 2026-11-27 (sha256 in `ground_truth.json` and
  `src/defensive_ai/data/LOCK.json`) has rows for bookworm, trixie, forky and sid, and **none for bullseye**.
- `debian-11-*`: bullseye-security has moved off deb.debian.org; on 2026-11-27 its index still listed packages its
  pool returned 404 for. So openssh (and `ucf`) come from snapshot.debian.org.
- `current` versions will be superseded over time. Ubuntu keeps old versions in its archive; for Debian, the
  `current` Dockerfiles may need snapshot.debian.org later.

Build: `for d in corpus/*/; do docker build -t dai-corpus:$(basename $d) $d; done`

These images were built on 2026-11-27 but **not scanned** with the distro-aware method. That happens in Week 3,
after the preregistration is committed.
