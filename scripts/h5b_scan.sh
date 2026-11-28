#!/usr/bin/env bash
# H5b corpus scan, per PREREGISTRATION.md H5b procedure. Writes results/raw/h5b/<image>/.
# Run only after the H5b preregistration commit (59bc635) and after scripts/h5b_build.py.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$REPO"
export DOCKER_HOST="${DOCKER_HOST:-tcp://127.0.0.1:2375}"
export PATH="${HOME}/.local/bin:${PATH}"
DAI="${DAI:-.venv/bin/defensive-ai}"
TRIVY="${TRIVY:-trivy}"
OUT=results/raw/h5b
PORT=2401
mkdir -p "$OUT"

python3 - <<'PY'
import hashlib, os, subprocess, sys
from pathlib import Path
ROOT = Path(".").resolve()
OUT = ROOT / "results" / "raw" / "h5b"
PREREG = "59bc635a9a08e2d41219b5f41295c59da34359ac"
RULES = ROOT / "src/defensive_ai/data/local_vulns.json"
UBUNTU = ROOT / "src/defensive_ai/data/distro/ubuntu-oval.json"
DEBIAN = Path.home() / ".local/share/defensive-ai/distro/debian-tracker.json"
head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
anc = subprocess.run(["git", "merge-base", "--is-ancestor", PREREG, "HEAD"]).returncode == 0
rules = hashlib.sha256(RULES.read_bytes()).hexdigest()
ubuntu = hashlib.sha256(UBUNTU.read_bytes()).hexdigest()
debian = hashlib.sha256(DEBIAN.read_bytes()).hexdigest()
want_rules = "9b241af1faf2d62947ca0f3436abc9d7683e9d2fe0dd1b0b350ffeb37e4ddba9"
want_ubuntu = "cb31b8d9ed81156b038905ddc42be64285cb2be38debd7d1617a1c30fdff6ab5"
want_debian = "1d73ae4e7c3b944e226deed6b80ae95ce22456d319e68be70bfbbd4074cbdf2a"
want_raw = "4f9cae25829dee5366e35b94a3d429e84583bd3ce75a27acaab4e07215d0a820"
lock = __import__("json").loads((ROOT / "src/defensive_ai/data/LOCK.json").read_text())
raw = lock["snapshots"]["debian"]["sources"][0]["sha256"]
lines = [
    f"verified_at: {__import__('datetime').datetime.now().astimezone().isoformat(timespec='seconds')}",
    f"HEAD: {head}",
    f"descends_from_prereg_59bc635: {'yes' if anc else 'NO'}",
    f"rules_sha256: {rules}",
    f"ubuntu_snapshot_sha256: {ubuntu}",
    f"debian_locked_copy_sha256: {debian}",
    f"debian_raw_tracker_sha256: {raw}",
    f"debian_snapshot_in_use_sha256: {debian}",
    f"user_data_dir_file: debian-tracker.json",
    f"ground_truth: corpus/h5b/ground_truth.json",
    f"trivy: {subprocess.check_output(['trivy','--version'], text=True).splitlines()[0]}",
    f"docker_server: {subprocess.check_output(['docker','version','--format','{{.Server.Version}}'], text=True).strip()}",
]
(OUT / "preflight.txt").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
bad = []
if not anc: bad.append("HEAD does not descend from 59bc635")
if rules != want_rules: bad.append(f"rules sha {rules} != {want_rules}")
if ubuntu != want_ubuntu: bad.append(f"ubuntu sha {ubuntu} != {want_ubuntu}")
if debian != want_debian: bad.append(f"debian sha {debian} != {want_debian}")
if raw != want_raw: bad.append(f"raw tracker sha {raw} != {want_raw}")
if bad:
    print("PREFLIGHT FAIL:", *bad, sep="\n  ", file=sys.stderr)
    sys.exit(1)
print("preflight ok")
PY

"$TRIVY" --version > "$OUT/trivy_version.txt"
# Record DB metadata from a dry inventory (no image scan, no db update)
"$TRIVY" version > "$OUT/trivy_full_version.txt"
date -Iseconds > "$OUT/started_at.txt"

mapfile -t IMAGES < <(python3 -c 'import json; print("\n".join(i["image"] for i in json.load(open("corpus/h5b/versions.json"))["images"]))')

scan_one() {
  local img="$1" port="$2"
  local d="$OUT/$img"
  mkdir -p "$d"
  local name="dai-h5b-scan"
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --quiet --name "$name" -p "127.0.0.1:${port}:22" "dai-corpus:$(echo "$img" | tr + _)" >/dev/null
  local ready=0 i
  for i in $(seq 1 60); do
    python3 - "$port" <<'PY' && { ready=1; break; } || sleep 1
import socket, sys
try:
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2); s.settimeout(2)
    sys.exit(0 if s.recv(64).startswith(b"SSH-") else 1)
except OSError:
    sys.exit(1)
PY
  done
  if [ "$ready" != 1 ]; then
    docker logs "$name" > "$d/container.log" 2>&1 || true
    docker rm -f "$name" >/dev/null 2>&1 || true
    return 1
  fi
  {
    echo "image: dai-corpus:$(echo "$img" | tr + _)"
    echo "image_id: $(docker image inspect -f '{{.Id}}' "dai-corpus:$(echo "$img" | tr + _)")"
    echo "port: $port"
    echo "greeting: $(python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$port),3); print(s.recv(64).decode().strip())")"
    echo "installed: $(docker exec "$name" dpkg-query -W -f '${Package}=${Version} ' openssh-server openssh-client)"
    echo "started_at: $(date -Iseconds)"
  } > "$d/target.txt"
  "$DAI" --no-color scan --no-vulnhunter --version-only --json "$d/A_version_only.json" > "$d/A_version_only.txt"
  "$DAI" --no-color scan --no-vulnhunter --json "$d/B_distro_aware.json" > "$d/B_distro_aware.txt"
  docker rm -f "$name" >/dev/null
  "$TRIVY" image --skip-db-update --scanners vuln -q --format json -o "$d/C_trivy.json" "dai-corpus:$(echo "$img" | tr + _)"
  gzip -nf "$d/C_trivy.json"
  return 0
}

n=${#IMAGES[@]}
idx=0
for img in "${IMAGES[@]}"; do
  idx=$((idx + 1))
  tries=0
  until scan_one "$img" "$PORT"; do
    tries=$((tries + 1))
    echo "$img scan attempt $tries failed" >&2
    if [ "$tries" -ge 3 ]; then
      echo "MISSING after 3 failures: $img" | tee -a "$OUT/missing.txt"
      break
    fi
    sleep 2
  done
  echo "$img done ($idx/$n, port $PORT)"
  PORT=$((PORT + 1))
done
date -Iseconds > "$OUT/finished_at.txt"
echo "h5b scan finished"
