#!/usr/bin/env bash
# Comparison run (COMPARISON.md): six free/local tools against the demo target, one time window.
# Writes raw files to results/raw/comparison-ubuntu-target/. Tool paths can be overridden with env vars.
# Network use: nmap's vulners script queries vulners.com (free, no account); nothing else downloads during the run
# (Trivy/Grype DBs and nuclei templates must already be present; their versions are recorded).
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$REPO"
DAI="${DAI:-.venv/bin/defensive-ai}"; TRIVY="${TRIVY:-trivy}"; GRYPE="${GRYPE:-grype}"; NUCLEI="${NUCLEI:-nuclei}"
LYNIS_DIR="${LYNIS_DIR:-}"; IMAGE="dai-demo-target:ubuntu-22.04-openssh-8.9p1-3"; NAME="dai-vuln-target"
OUT=results/raw/comparison-ubuntu-target; mkdir -p "$OUT"; T="/usr/bin/time -v -o"
docker build -q -t "$IMAGE" corpus/ubuntu-22.04-vulnerable >/dev/null
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --quiet --name "$NAME" -p 127.0.0.1:2222:22 "$IMAGE" >/dev/null
trap 'docker rm -f dai-vuln-target >/dev/null 2>&1 || true' EXIT
for i in $(seq 1 60); do python3 -c "import socket,sys; s=socket.create_connection(('127.0.0.1',2222),2); s.settimeout(2); sys.exit(0 if s.recv(64).startswith(b'SSH-') else 1)" 2>/dev/null && break; sleep 1; done
{ echo "image: $IMAGE (built from corpus/ubuntu-22.04-vulnerable)"; echo "image_id: $(docker image inspect -f '{{.Id}}' "$IMAGE")";
  echo "greeting: $(python3 -c "import socket; s=socket.create_connection(('127.0.0.1',2222),3); print(s.recv(64).decode().strip())")";
  echo "installed: $(docker exec "$NAME" dpkg-query -W -f '${Package}=${Version}' openssh-server)"; echo "started_at: $(date -Iseconds)"; } > "$OUT/target.txt"
{ "$TRIVY" --version; echo; "$GRYPE" db status; echo; echo "nuclei-templates: $(python3 -c "import json,os; print(json.load(open(os.path.expanduser('~/.config/nuclei/.templates-config.json')))['nuclei-templates-version'])")"; nmap --version | head -1; } > "$OUT/data_versions.txt" 2>&1
for i in 1 2 3; do $T "$OUT/defensive-ai_time_run$i.txt" "$DAI" --no-color scan --json "$OUT/defensive-ai_run$i.json" > "$OUT/defensive-ai_run$i.txt"; done
for i in 1 2 3; do $T "$OUT/nmap_time_run$i.txt" nmap -sV --script vulners -p 2222 127.0.0.1 > "$OUT/nmap_run$i.txt"; done
for i in 1 2 3; do $T "$OUT/trivy_time_run$i.txt" "$TRIVY" image --skip-db-update --scanners vuln -q --format json -o "$OUT/trivy_run$i.json" "$IMAGE"; done
for i in 1 2 3; do $T "$OUT/grype_time_run$i.txt" "$GRYPE" "docker:$IMAGE" -o json --file "$OUT/grype_run$i.json" 2> "$OUT/grype_err_run$i.txt"; done
gzip -nf "$OUT"/trivy_run*.json "$OUT"/grype_run*.json; rm -f "$OUT"/trivy_run[23].json.gz "$OUT"/grype_run[23].json.gz
if [ -n "$LYNIS_DIR" ]; then
  (cd "$LYNIS_DIR" && sudo -n $T "$REPO/$OUT/lynis_time_run1.txt" ./lynis audit system --quick --no-colors > "$REPO/$OUT/lynis_run1.txt" 2>&1 || true)
  sudo -n cat /var/log/lynis-report.dat > "$OUT/lynis-report_run1.dat"; sudo -n chown "$(id -u)" "$OUT/lynis_time_run1.txt"
fi
$T "$OUT/nuclei_time_run1.txt" "$NUCLEI" -u 127.0.0.1:2222 -no-color -silent -disable-update-check > "$OUT/nuclei_run1.txt" 2> "$OUT/nuclei_err_run1.txt" || true
echo "finished_at: $(date -Iseconds)" >> "$OUT/target.txt"
