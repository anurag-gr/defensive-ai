# Offline distro security snapshots

| File | Source | License | Built |
|---|---|---|---|
| `ubuntu-oval.json` | Canonical's CVE OVAL for focal, jammy and noble (`https://security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2`), filtered to source package `openssh` | **CC BY-SA 4.0**, Copyright (C) Canonical Ltd. (https://security-metadata.canonical.com/oval/LICENSE). This file is an adapted extract and is shared under the same license. | `downloaded_at` and per-file `sha256` are inside the file and in [`../LOCK.json`](../LOCK.json) |

Not shipped: Debian Security Tracker data. Debian states no license for it, so the repo does not redistribute it.
Run `defensive-ai update-data --distro debian` to download it into your own data directory
(`~/.local/share/defensive-ai/distro/`). Scans use the newer (by `downloaded_at`) of that copy and the one in this folder.

Attribution: see [NOTICE](../../../../NOTICE).

Refresh (maintainers): `defensive-ai update-data --distro ubuntu --out src/defensive_ai/data/distro --lock src/defensive_ai/data/LOCK.json`;
for Debian, `defensive-ai update-data --distro debian --lock src/defensive_ai/data/LOCK.json` records only the date and sha256. This is the only command
that uses the network; scans never do.
