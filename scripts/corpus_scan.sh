#!/usr/bin/env bash
# Week 3 corpus scan, per PREREGISTRATION.md "Procedure". Writes raw files to results/raw/corpus/<image>/.
# Needs: dai-corpus:<image> images built from corpus/*/Dockerfile, a local Docker daemon, .venv with defensive-ai,
# trivy with its DB already downloaded (the run uses --skip-db-update so every image sees the same DB).
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$REPO"
DAI="${DAI:-.venv/bin/defensive-ai}"; TRIVY="${TRIVY:-trivy}"
OUT=results/raw/corpus; PORT=2301
"$TRIVY" --version > "$OUT/trivy_version.txt"
for dir in corpus/*/; do
  img=$(basename "$dir"); d="$OUT/$img"; mkdir -p "$d"; name="dai-corpus-scan"
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --quiet --name "$name" -p "127.0.0.1:${PORT}:22" "dai-corpus:$img" >/dev/null
  trap 'docker rm -f dai-corpus-scan >/dev/null 2>&1 || true' EXIT
  for i in $(seq 1 60); do
    python3 - "$PORT" <<'PY' && break || sleep 1
import socket, sys
try:
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2); s.settimeout(2)
    sys.exit(0 if s.recv(64).startswith(b"SSH-") else 1)
except OSError:
    sys.exit(1)
PY
  done
  { echo "image: dai-corpus:$img"; echo "image_id: $(docker image inspect -f '{{.Id}}' "dai-corpus:$img")";
    echo "port: $PORT"; echo "greeting: $(python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$PORT),3); print(s.recv(64).decode().strip())")";
    echo "installed: $(docker exec "$name" dpkg-query -W -f '${Package}=${Version} ' openssh-server openssh-client)";
    echo "started_at: $(date -Iseconds)"; } > "$d/target.txt"
  "$DAI" --no-color scan --no-vulnhunter --version-only --json "$d/A_version_only.json" > "$d/A_version_only.txt"
  "$DAI" --no-color scan --no-vulnhunter --json "$d/B_distro_aware.json" > "$d/B_distro_aware.txt"
  docker rm -f "$name" >/dev/null
  "$TRIVY" image --skip-db-update --scanners vuln -q --format json -o "$d/C_trivy.json" "dai-corpus:$img"
  gzip -nf "$d/C_trivy.json"
  echo "$img done (port $PORT)"
  PORT=$((PORT + 1))
done
date -Iseconds > "$OUT/finished_at.txt"
