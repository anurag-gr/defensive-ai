# Preregistration: distro-aware vs version-only CVE matching (H5)

Written and committed **2026-11-27 (America/New_York)**, before any scan of the labeled corpus with either method.
The commit that adds this file is recorded in the Week 2 report; results (Week 3) must cite it. Any change after
that commit is a deviation and goes in the "Deviations" section of the results with its reason, never into this file
silently.

## Hypothesis

**H5:** on the labeled corpus, distro-aware matching has fewer false positives than version-only matching, with
non-overlapping 95% intervals, and no more false negatives. Report regardless, including Trivy's numbers.

H1–H4 are out of scope for this document.

## CVEs (fixed list of 5)

| CVE | Upstream range used by version-only (NVD) | Why it is in the set |
|---|---|---|
| CVE-2024-6387 | 8.5p1 ≤ v < 9.8, and v < 4.4 (Qualys advisory bounds) | regreSSHion: critical unauthenticated RCE, and jammy, noble and bookworm all ship an in-range upstream version that the distros patched without changing it, the textbook backport false positive. |
| CVE-2018-15473 | v < 7.8 | Username enumeration fixed upstream in 7.8; every corpus release ships ≥ 8.2p1, so it tests that neither method flags a CVE that is out of range everywhere (and it carries the 6 derived labels). |
| CVE-2023-48795 | v < 9.6 | Terrapin: every corpus release is in the upstream range and every one backported a fix, so it separates patched (`current`) from unpatched (`vulnerable`) images on the same upstream version. |
| CVE-2021-41617 | 6.2 ≤ v < 8.8 | In range on focal (8.2p1) and bullseye (8.4p1), which backported fixes, and out of range on jammy, noble and bookworm, so it tests both directions. |
| CVE-2025-26466 | 9.5p1 ≤ v < 9.9p2 | Recent DoS that only noble (9.6p1) is in range for and patched; Ubuntu and Debian mark the older releases "not affected", so it tests snapshot freshness. |

## Corpus and labels

- 10 images built from the committed Dockerfiles in [`corpus/`](corpus/): ubuntu 20.04, 22.04, 24.04, debian 11, 12,
  each with a `current` and a `vulnerable` openssh-server ([`corpus/versions.json`](corpus/versions.json),
  sha256 `dd8ef0fa8059cb5211c6a3771c6da18b8acc4f77a9f41d8d77bb2a00b7751b75`).
- Unit of analysis: one (image, CVE) pair, so 10 × 5 = 50 pairs.
- Labels: [`corpus/ground_truth.json`](corpus/ground_truth.json), sha256
  `979add4961d2c925f23bbcc1237c8ffb485957c120e6e94995a19e40122de295`. Each label is `affected` or `not_affected`
  with `label_source` = `tracker` or `derived`.
- **Two label sets, both reported:**
  - **all labels:** n = 50 (10 affected, 40 not affected)
  - **tracker-only labels:** n = 44 (10 affected, 34 not affected); this drops the 6 `derived` labels, all
    CVE-2018-15473 (ubuntu 22.04 ×2, ubuntu 24.04 ×2, debian 11 ×2)

## Methods compared

All three run on the same 10 images, with each image's sshd published on a loopback port and nothing else changed.

| | Method | Exact invocation | Pinned inputs |
|---|---|---|---|
| A | **version-only** | `defensive-ai scan --version-only --no-vulnhunter --json <file>` | rules `src/defensive_ai/data/local_vulns.json` version 2026.11.27d, sha256 `9b241af1faf2d62947ca0f3436abc9d7683e9d2fe0dd1b0b350ffeb37e4ddba9` |
| B | **distro-aware** | `defensive-ai scan --no-vulnhunter --json <file>` (reads the installed package with `docker exec <container> dpkg-query -W`, compares it against the offline snapshot) | same rules, plus the snapshots in [`src/defensive_ai/data/LOCK.json`](src/defensive_ai/data/LOCK.json): ubuntu `cb31b8d9ed81156b038905ddc42be64285cb2be38debd7d1617a1c30fdff6ab5` (bundled, downloaded 2026-11-27T14:03:58-05:00), debian `1d73ae4e7c3b944e226deed6b80ae95ce22456d319e68be70bfbbd4074cbdf2a` (not in git, downloaded 2026-11-27T14:04:37-05:00 from tracker JSON sha256 `4f9cae25829dee5366e35b94a3d429e84583bd3ce75a27acaab4e07215d0a820`) |
| C | **Trivy** (reported, not part of the H5 decision) | `trivy image --scanners vuln --format json dai-corpus:<image>` | Trivy 0.76.2; vulnerability DB downloaded once before the first image, and its `UpdatedAt` / `DownloadedAt` recorded; the same DB for all 10 images (`--skip-db-update` after the first) |

Method code: the commit that adds this file (scanner, `verified.py`, `distro_data.py`, `debversion.py` unchanged after it
for the corpus run).

**Per-pair call (affected or not):**
- A: affected if the JSON report has a finding with `cve` = the CVE on that image's port; otherwise not affected.
- B: if there is a `verified_package` finding for the CVE on that port, then affected when its severity is not `OK`
  and not affected when it is `OK`. If there is no `verified_package` finding (the snapshot has no entry for that
  release and CVE, or the package can't be read), B uses its `banner_only` result, exactly as the tool does for a
  user. How many of B's 50 calls fell back this way is reported.
- C: affected if any `openssh-*` package result in Trivy's JSON lists the CVE (`VulnerabilityID` or an alias),
  whatever its `Status`; otherwise not affected. The breakdown by `Status` is reported too.

## Metrics and analysis

For each method and each label set:

- **FP** = calls of "affected" where the label is `not_affected`. **FP rate** = FP / (number of `not_affected` labels).
- **FN** = calls of "not affected" where the label is `affected`. **FN rate** = FN / (number of `affected` labels).
- Every rate is reported as count / n, the proportion, and a **95% Wilson score interval** (z = 1.959964):
  centre = (p + z²/2n) / (1 + z²/n), half-width = z·sqrt(p(1−p)/n + z²/4n²) / (1 + z²/n).
- Also reported: the per-pair table (image, CVE, label, label_source, A/B/C call) and B's fallback count.

## Decision rule (thresholds)

On a given label set, H5 is **supported** only if both of these hold:
1. the upper bound of B's FP-rate Wilson interval is **below** the lower bound of A's FP-rate Wilson interval
   (intervals do not overlap and B < A), **and**
2. B's FN count ≤ A's FN count.

Otherwise H5 is **not supported** on that label set. It is judged separately on all labels and on tracker-only
labels, and both verdicts are reported. The headline says "supported" only if it holds on both; if they differ,
the headline says so. Trivy's FP/FN with intervals are reported next to A and B either way, but Trivy does not enter
the decision.

## Procedure (Week 3)

1. Confirm `git rev-parse HEAD` descends from this file's commit and that the rules file and both snapshot sha256s
   match the values above (the Debian snapshot is the copy saved on 2026-11-27, not a fresh download).
2. For each image: `docker run -d --network bridge -p 127.0.0.1:<port>:22 dai-corpus:<image>`, wait until sshd
   answers with its greeting, run A, then B, then remove the container. Run C on the image.
3. Save every raw JSON under `results/raw/corpus/` and build `results/corpus.json` with a script (Rule 3 pipeline);
   README numbers come only from that file.
4. Nothing is excluded after the fact. If a scan fails 3 times in a row for an image, its pairs are reported as
   missing (n shrinks, and this is stated); they are not imputed.

## Known before scanning (disclosed, not results)

- The Debian Security Tracker JSON downloaded on 2026-11-27 has rows for bookworm, trixie, forky and sid, and
  **none for bullseye**. So B has no snapshot entry for the debian-11 images and falls back to `banner_only` there.
- Canonical's CVE OVAL leaves out some (release, CVE) pairs; B treats a missing entry as "no verdict" (fallback),
  never as "not affected".
- The label set has only 10 `affected` labels, so FN-rate intervals will be wide.

## Addenda (appended 2026-11-27, after commit 7a021f3 and before any corpus scan; the text above is unchanged)

- **Erratum (2026-11-27):** the CVE-2023-48795 reason above says it "separates patched (`current`) from unpatched
  (`vulnerable`) images on the same upstream version". That does not hold for noble: the noble release pocket
  (`1:9.6p1-3ubuntu13`) already contains the fix (`1:9.6p1-3ubuntu1`), so both noble images are labeled
  `not_affected`. Labels, metrics and the decision rule are unaffected.
- **Decision-rule clarification from the architect (2026-11-27):** H5 is reported as **supported** only if it holds
  on BOTH label sets (all labels and tracker-only labels); otherwise it is reported as **inconclusive**, with both
  per-set results shown. This replaces "not supported" in the headline wording above.
- **Label sets (2026-11-27):** the Debian 11 × CVE-2018-15473 labels stay `derived` (architect). Counts verified from
  `corpus/ground_truth.json`: all labels n = 50 (10 affected, 40 not affected); tracker-only n = 44 (10 affected,
  34 not affected). The architect's note gave 46 for all labels; the file has 50, and 50 is used.
- **Debian 12 tracker-JSON labels (2026-11-27):** each now records `tracker_json_sha256` and `tracker_json_field`
  (e.g. `["openssh"]["CVE-2018-15473"]["releases"]["bookworm"]["fixed_version"]`).
