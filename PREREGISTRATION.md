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

# H5b (2026-11-27, America/New_York): same hypothesis on a larger corpus

Written and committed **2026-11-27 (America/New_York)**, as a new section of this file. The H5 text
above is unchanged. This section was committed and pushed **before** any new H5b image was built or
scanned. The commit SHA and time are recorded in the H5b results (`results/h5b.json`). Any later
change to the plan is a deviation and is appended as a dated addendum; the text of this section is
not edited silently.

## Hypothesis

**H5b:** on the larger labeled corpus defined below, distro-aware matching has fewer false positives
than version-only matching, with non-overlapping 95% intervals, and no more false negatives. Report
regardless, including Trivy's numbers.

This is the same claim as H5, evaluated on a larger corpus of the same package and the same CVEs.
H1–H4 and the original H5 analysis remain out of scope for this section; H5's result
(`results/corpus.json`, inconclusive) is not reused as an H5b result.

## CVEs (same fixed list of 5)

The CVE set is the same five as H5, with no change and no added CVE: CVE-2024-6387, CVE-2018-15473,
CVE-2023-48795, CVE-2021-41617, CVE-2025-26466. H5b tests the same hypothesis on more point-in-time
versions of `openssh-server`, not a different vulnerability set, so expanding or shrinking the list
is not justified.

Upstream version-only ranges, and the reason each CVE is in the set, are unchanged from the H5
table above.

## Corpus selection rule (image list fixed in advance)

The unit of analysis is one (image, CVE) pair. The corpus is a point-in-time census of official
`openssh-server` amd64 versions, not a convenience sample and not padded to a count.

**Inclusion (frozen before any H5b build or scan):**

- Every distinct official amd64 `openssh-server` version that reached the **Release** (final shipped
  LTS/stable pocket), **Security**, or **Updates** pocket — not Proposed-only, not a mid-devel
  Release version superseded before the LTS shipped, and not Ubuntu Pro / ESM (paid, and out of
  scope under ZERO-EXTRA-SPEND) — on the releases the **locked** method already covers:
  Ubuntu focal, jammy and noble, and Debian bookworm and trixie.
- Plus the two already-built Debian bullseye images from the H5 corpus, kept under the same names
  for continuity. The locked Debian snapshot has no bullseye rows (disclosed in H5). Further
  bullseye versions would not be judged by method B from the snapshot and are not added.

**Fetch sources (free only):**

- Ubuntu: Launchpad primary archive file URLs,
  `https://launchpad.net/ubuntu/+archive/primary/+files/openssh-{server,client,sftp-server}_<version-without-epoch>_amd64.deb`,
  which redirect to `launchpadlibrarian.net`. Live `archive.ubuntu.com` / `security.ubuntu.com` still
  publish only the release-pocket and current security `.deb`s (the six Ubuntu versions already in
  H5); superseded official SRUs 404 there. `snapshot.ubuntu.com` exists but only after 2023-03-01
  and is retained on a limited window, so it is not the fetch source. Launchpad librarian is free
  and, on 2026-11-27, returned HTTP 200 for all three packages of every included Ubuntu version
  (44 versions × 3 packages, 0 missing).
- Debian bookworm and trixie: `snapshot.debian.org` (mr binary API, amd64 files). On 2026-11-27
  every included version had amd64 `openssh-server`, `openssh-client` and `openssh-sftp-server`
  (16 versions × 3 packages, 0 missing). The two bullseye images keep the snapshot URLs and sha256
  already pinned in [`corpus/versions.json`](corpus/versions.json).

**Excluded (not padding, not inventing packages):**

- Proposed-only noble versions: `1:9.6p1-3ubuntu13.6`, `13.10`, `13.17`.
- SRU numbers that never reached Security/Updates (no official package): focal `ubuntu0.6`; jammy
  `ubuntu0.2`, `0.8`, `0.9`, `0.12`; and any other hole in the numbering.
- Testing / sid versions in the trixie lineage (`1:10.0p1-1` through `1:10.0p1-6`, and
  `1:10.0p1-8`), and backports.
- Releases the locked method does not cover (other Ubuntu series, additional bullseye versions).
  Adding those would either require a method change or make B fall back to `banner_only`, which
  would inflate n without testing distro-aware matching.

**Frozen image list (62 images).** The original ten H5 images are kept under their existing names.
New images are named for the installed version (trixie endpoints use version names, except the
current point release, which is also `debian-13-current`).

| Image | Release | `openssh-server` | Fetch |
|---|---|---|---|
| ubuntu-20.04-vulnerable | focal 20.04 | 1:8.2p1-4 | Launchpad (also still on archive.ubuntu.com) |
| ubuntu-20.04-8.2p1-4ubuntu0.1 | focal 20.04 | 1:8.2p1-4ubuntu0.1 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.2 | focal 20.04 | 1:8.2p1-4ubuntu0.2 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.3 | focal 20.04 | 1:8.2p1-4ubuntu0.3 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.4 | focal 20.04 | 1:8.2p1-4ubuntu0.4 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.5 | focal 20.04 | 1:8.2p1-4ubuntu0.5 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.7 | focal 20.04 | 1:8.2p1-4ubuntu0.7 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.8 | focal 20.04 | 1:8.2p1-4ubuntu0.8 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.9 | focal 20.04 | 1:8.2p1-4ubuntu0.9 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.10 | focal 20.04 | 1:8.2p1-4ubuntu0.10 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.11 | focal 20.04 | 1:8.2p1-4ubuntu0.11 | Launchpad |
| ubuntu-20.04-8.2p1-4ubuntu0.12 | focal 20.04 | 1:8.2p1-4ubuntu0.12 | Launchpad |
| ubuntu-20.04-current | focal 20.04 | 1:8.2p1-4ubuntu0.13 | Launchpad (also still on archive.ubuntu.com) |
| ubuntu-22.04-vulnerable | jammy 22.04 | 1:8.9p1-3 | Launchpad (also still on archive.ubuntu.com) |
| ubuntu-22.04-8.9p1-3ubuntu0.1 | jammy 22.04 | 1:8.9p1-3ubuntu0.1 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.3 | jammy 22.04 | 1:8.9p1-3ubuntu0.3 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.4 | jammy 22.04 | 1:8.9p1-3ubuntu0.4 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.5 | jammy 22.04 | 1:8.9p1-3ubuntu0.5 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.6 | jammy 22.04 | 1:8.9p1-3ubuntu0.6 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.7 | jammy 22.04 | 1:8.9p1-3ubuntu0.7 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.10 | jammy 22.04 | 1:8.9p1-3ubuntu0.10 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.11 | jammy 22.04 | 1:8.9p1-3ubuntu0.11 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.13 | jammy 22.04 | 1:8.9p1-3ubuntu0.13 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.14 | jammy 22.04 | 1:8.9p1-3ubuntu0.14 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.15 | jammy 22.04 | 1:8.9p1-3ubuntu0.15 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.16 | jammy 22.04 | 1:8.9p1-3ubuntu0.16 | Launchpad |
| ubuntu-22.04-8.9p1-3ubuntu0.17 | jammy 22.04 | 1:8.9p1-3ubuntu0.17 | Launchpad |
| ubuntu-22.04-current | jammy 22.04 | 1:8.9p1-3ubuntu0.18 | Launchpad (also still on archive.ubuntu.com) |
| ubuntu-24.04-vulnerable | noble 24.04 | 1:9.6p1-3ubuntu13 | Launchpad (also still on archive.ubuntu.com) |
| ubuntu-24.04-9.6p1-3ubuntu13.3 | noble 24.04 | 1:9.6p1-3ubuntu13.3 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.4 | noble 24.04 | 1:9.6p1-3ubuntu13.4 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.5 | noble 24.04 | 1:9.6p1-3ubuntu13.5 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.7 | noble 24.04 | 1:9.6p1-3ubuntu13.7 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.8 | noble 24.04 | 1:9.6p1-3ubuntu13.8 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.9 | noble 24.04 | 1:9.6p1-3ubuntu13.9 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.11 | noble 24.04 | 1:9.6p1-3ubuntu13.11 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.12 | noble 24.04 | 1:9.6p1-3ubuntu13.12 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.13 | noble 24.04 | 1:9.6p1-3ubuntu13.13 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.14 | noble 24.04 | 1:9.6p1-3ubuntu13.14 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.15 | noble 24.04 | 1:9.6p1-3ubuntu13.15 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.16 | noble 24.04 | 1:9.6p1-3ubuntu13.16 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.18 | noble 24.04 | 1:9.6p1-3ubuntu13.18 | Launchpad |
| ubuntu-24.04-9.6p1-3ubuntu13.19 | noble 24.04 | 1:9.6p1-3ubuntu13.19 | Launchpad |
| ubuntu-24.04-current | noble 24.04 | 1:9.6p1-3ubuntu13.20 | Launchpad (also still on archive.ubuntu.com) |
| debian-11-vulnerable | bullseye 11 | 1:8.4p1-5 | snapshot.debian.org (existing H5 pin) |
| debian-11-current | bullseye 11 | 1:8.4p1-5+deb11u7 | snapshot.debian.org (existing H5 pin) |
| debian-12-vulnerable | bookworm 12 | 1:9.2p1-2 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u1 | bookworm 12 | 1:9.2p1-2+deb12u1 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u2 | bookworm 12 | 1:9.2p1-2+deb12u2 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u3 | bookworm 12 | 1:9.2p1-2+deb12u3 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u4 | bookworm 12 | 1:9.2p1-2+deb12u4 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u5 | bookworm 12 | 1:9.2p1-2+deb12u5 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u6 | bookworm 12 | 1:9.2p1-2+deb12u6 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u7 | bookworm 12 | 1:9.2p1-2+deb12u7 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u8 | bookworm 12 | 1:9.2p1-2+deb12u8 | snapshot.debian.org |
| debian-12-9.2p1-2+deb12u9 | bookworm 12 | 1:9.2p1-2+deb12u9 | snapshot.debian.org |
| debian-12-current | bookworm 12 | 1:9.2p1-2+deb12u10 | snapshot.debian.org |
| debian-13-10.0p1-7 | trixie 13 | 1:10.0p1-7 | snapshot.debian.org |
| debian-13-10.0p1-7+deb13u1 | trixie 13 | 1:10.0p1-7+deb13u1 | snapshot.debian.org |
| debian-13-10.0p1-7+deb13u2 | trixie 13 | 1:10.0p1-7+deb13u2 | snapshot.debian.org |
| debian-13-10.0p1-7+deb13u3 | trixie 13 | 1:10.0p1-7+deb13u3 | snapshot.debian.org |
| debian-13-current | trixie 13 | 1:10.0p1-7+deb13u4 | snapshot.debian.org |

**Planned n:** 62 images × 5 CVEs = **310** image–CVE labels, which meets the target of 150+ from
free sources. If a listed `.deb` later fails to fetch, that image is dropped, n shrinks, the reason
is recorded as a dated addendum, and labels are not replaced with a substitute version.

## Label sources

Same rule as H5. Each label is `affected` or `not_affected` with `label_source` = `tracker` or
`derived`.

- **Ubuntu (focal, jammy, noble):** the Ubuntu CVE tracker page for that CVE
  (`https://ubuntu.com/security/CVE-…`), first `openssh` source-package row, as already read for H5
  on 2026-11-27. `not-affected` / `Not affected` → `not_affected`. `Fixed` / `released` with a
  fixed version → `affected` if the installed version is older (dpkg ordering), otherwise
  `not_affected`.
- **Debian bookworm and trixie:** the locked Debian snapshot already used for H5
  (sha256 `1d73ae4e7c3b944e226deed6b80ae95ce22456d319e68be70bfbbd4074cbdf2a`, from tracker JSON
  sha256 `4f9cae25829dee5366e35b94a3d429e84583bd3ce75a27acaab4e07215d0a820`, not a fresh download).
  Tracker `not_affected`, or a fixed version older than the release, → `not_affected`. Otherwise
  compare the installed version to the snapshot's fixed version (dpkg ordering).
- **Debian bullseye:** the existing ten H5 labels in [`corpus/ground_truth.json`](corpus/ground_truth.json)
  are kept (those labels used the Debian tracker page / stated derived rule, because the locked
  snapshot has no bullseye rows).
- **Derived** (same stated rules as H5, all `not_affected`): jammy and noble × CVE-2018-15473 (no
  tracker row; upstream fixed in 7.8; the release ships 8.9p1 / 9.6p1) and debian-11 ×
  CVE-2018-15473 (no bullseye row; fixed in unstable `1:7.7p1-4`, before bullseye's version).

Applying that rule to the frozen list, with the tracker data already used for H5 (disclosed here as
the planned label counts, not as a scan result):

- **all labels:** n = 310 (43 affected, 267 not affected); 33 of the not-affected labels are `derived`
  (jammy 15 + noble 16 + debian-11 2, all CVE-2018-15473).
- **tracker-only labels:** n = 277 (43 affected, 234 not affected).

## Methods compared

The same three methods, the same invocations, and the same pinned inputs as H5, run on every image
in the frozen list (the original ten may be reused; new images are built only after this commit).
Each image's sshd is published on a loopback port and nothing else is changed.

| | Method | Exact invocation | Pinned inputs |
|---|---|---|---|
| A | **version-only** | `defensive-ai scan --version-only --no-vulnhunter --json <file>` | rules `src/defensive_ai/data/local_vulns.json` version 2026.11.27d, sha256 `9b241af1faf2d62947ca0f3436abc9d7683e9d2fe0dd1b0b350ffeb37e4ddba9` |
| B | **distro-aware** | `defensive-ai scan --no-vulnhunter --json <file>` (reads the installed package with `docker exec <container> dpkg-query -W`, compares it against the offline snapshot) | same rules, plus the snapshots in [`src/defensive_ai/data/LOCK.json`](src/defensive_ai/data/LOCK.json): ubuntu `cb31b8d9ed81156b038905ddc42be64285cb2be38debd7d1617a1c30fdff6ab5` (bundled), debian `1d73ae4e7c3b944e226deed6b80ae95ce22456d319e68be70bfbbd4074cbdf2a` (not in git; the 2026-11-27 copy, not a fresh download) from tracker JSON sha256 `4f9cae25829dee5366e35b94a3d429e84583bd3ce75a27acaab4e07215d0a820` |
| C | **Trivy** (reported, not part of the H5b decision) | `trivy image --scanners vuln --format json dai-corpus:<image>` | Trivy is installed from its free GitHub release if it is not already present; version recorded at scan time. The vulnerability DB is downloaded once before the first image and its `UpdatedAt` / `DownloadedAt` recorded; the same DB is used for every image (`--skip-db-update` after the first) |

Per-pair calls (affected or not) are the same as in H5 (A: finding with that `cve` on the image's
port; B: `verified_package` unless there is no snapshot entry, in which case B uses its
`banner_only` result; C: any `openssh-*` package result listing the CVE, whatever its `Status`).
B's fallback count and Trivy's `Status` breakdown are reported.

The locked method is not expanded to other Ubuntu or Debian releases for this run (that would be a
method change).

## Metrics and analysis

For each method and each label set, the same metrics as H5:

- **FP** = calls of "affected" where the label is `not_affected`. **FP rate** = FP / (number of
  `not_affected` labels).
- **FN** = calls of "not affected" where the label is `affected`. **FN rate** = FN / (number of
  `affected` labels).
- Every rate is reported as count / n, the proportion, and a **95% Wilson score interval**
  (z = 1.959964): centre = (p + z²/2n) / (1 + z²/n), half-width = z·sqrt(p(1−p)/n + z²/4n²) /
  (1 + z²/n).
- Also reported: the per-pair table (image, CVE, label, label_source, A/B/C call) and B's fallback
  count.

## Decision rule (thresholds)

On a given label set, H5b holds only if both of these are true:

1. the upper bound of B's FP-rate Wilson interval is **below** the lower bound of A's FP-rate
   Wilson interval (intervals do not overlap and B < A), **and**
2. B's FN count ≤ A's FN count.

H5b is reported as **supported** only if it holds on **all labels AND tracker-only labels**.
Otherwise the headline is **inconclusive**, and both per-set results are shown. Trivy's FP/FN with
intervals are reported next to A and B either way, but Trivy does not enter the decision.

## Procedure

1. Confirm `git rev-parse HEAD` descends from this section's commit, and that the rules file and
   both snapshot sha256s match the values above (the Debian snapshot is the copy saved on
   2026-11-27, not a fresh download).
2. Build any not-yet-built image on the frozen list from the free sources above. Base images are
   official `ubuntu` / `debian` amd64 images. Record each `.deb` sha256 at fetch time.
3. For each image: `docker run -d --network bridge -p 127.0.0.1:<port>:22 dai-corpus:<image>`, wait
   until sshd answers with its greeting, run A, then B, then remove the container. Run C on the
   image.
4. Save every raw JSON under `results/raw/h5b/` and build `results/h5b.json` with the results
   scripts (Rule 3 pipeline); README numbers, when later updated, come only from that file.
5. Nothing is excluded after the fact. If a scan fails 3 times in a row for an image, its pairs are
   reported as missing (n shrinks, and this is stated); they are not imputed. If a planned image
   cannot be built from the free sources, it is omitted with a dated addendum and is not replaced.

## Power note (not a result)

This is a power calculation from the H5 observed FP rates, not an H5b result.

In H5, on all labels, A was 10/40 = 0.25 (Wilson 95% 0.1419–0.4019) and B was 2/40 = 0.05
(0.0138–0.1650); the intervals overlapped. On tracker-only labels, A was 10/34 ≈ 0.2941
(0.1683–0.4617) and B was 2/34 ≈ 0.0588 (0.0163–0.1909); those intervals also overlapped.

If those rates persisted, the same Wilson intervals would already be non-overlapping at
n_not_affected ≈ 46 (all-labels, expected 12/46 vs 2/46) and ≈ 40 (tracker-only, expected 12/40 vs
2/40). The planned H5b counts (n_not_affected = 267 all-labels, 234 tracker-only) are well above
those thresholds, so the planned n **could** make the observed H5 difference non-overlapping if the
rates stay similar. If the rates change on the larger corpus, the intervals may still overlap. FN
power remains limited by the number of affected labels (planned 43).

## Known before scanning (disclosed, not results)

- The locked Debian snapshot has no bullseye rows, so B falls back to `banner_only` on the two
  debian-11 images, as in H5.
- Canonical's CVE OVAL leaves out some (release, CVE) pairs; B treats a missing entry as "no
  verdict" (fallback), never as "not affected". The tool's release allow-list is unchanged
  (focal, jammy, noble; bullseye, bookworm, trixie).
- Noble × CVE-2023-48795: the noble release pocket already contains the fix, so every noble image
  is labeled `not_affected` for that CVE (H5 erratum, still true on the larger list).
- Trixie: the locked snapshot's fixed versions for all five CVEs are older than `1:10.0p1-7`, so
  every trixie image is planned `not_affected` for all five CVEs.

## H5b addenda (appended 2026-11-27, America/New_York, after commit 59bc635)

- **Docker image tags (2026-11-27):** Docker tags cannot contain `+` (invalid reference format). The frozen image names in the list above are unchanged and are the names used in labels and in `results/h5b.json`. For the 12 names that contain `+`, the local image is tagged `dai-corpus:<name with + replaced by _>`. No planned image was added or dropped.
- **Build outcome (2026-11-27):** all 62 planned images were built or reused from free sources (Launchpad librarian and snapshot.debian.org). n remains 310 (43 affected, 267 not affected); tracker-only n remains 277. No labels were padded or substituted.
