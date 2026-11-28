# Offline data snapshots

| File | Source | License | In git? |
|---|---|---|---|
| `distro/ubuntu-oval.json` | Canonical CVE OVAL (focal, jammy, noble), source package `openssh` | CC BY-SA 4.0 | yes — see [distro/README.md](distro/README.md) |
| Debian tracker snapshot | https://security-tracker.debian.org/tracker/data/json | no license stated by the source | **no** — `update-data --distro debian` |
| `kev.json` | [CISA KEV catalog JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | **U.S. government public domain / [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)**. Not an endorsement by CISA or DHS; no use of the CISA logo or DHS seal. Compact extract: `dates_added` for every catalog CVE, plus details for this ruleset's CVEs. | yes |
| EPSS snapshot | [FIRST EPSS daily CSV](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) ([Get the Data](https://www.first.org/epss/data), [FAQ](https://www.first.org/epss/faq), [Terms](https://www.first.org/about/policies/terms)) | Published freely; attribution requested. Redistribution in this repo is **not clearly allowed** (see NOTICE and `kev_epss.py`). | **no** — `update-data --set epss` writes `~/.local/share/defensive-ai/feeds/epss.json` |

[`LOCK.json`](LOCK.json) records, for every snapshot, the download date, the sha256 of the snapshot file, and
`sources[].sha256` of the **full official file**. Scans never fetch. `defensive-ai update-data` is the only
command that uses the network.

Refresh (maintainers):

```bash
defensive-ai update-data --set kev --out src/defensive_ai/data --lock src/defensive_ai/data/LOCK.json
defensive-ai update-data --set epss --lock src/defensive_ai/data/LOCK.json
```
