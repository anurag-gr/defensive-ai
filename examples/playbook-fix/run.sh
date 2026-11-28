#!/usr/bin/env bash
# Demo the playbook fix cycle INSIDE a container only (never on the host).
# Run: ./run.sh  (or bash run.sh). Needs Linux + Docker.
# Rewrites dry-run.txt, apply.txt, after-scan.txt, rollback.txt,
# verify-fail.txt, summary.txt here, and copies them to results/raw/playbook-fix/.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
RAW="$REPO/results/raw/playbook-fix"
NAME="dai-playbook-fix"
IMAGE="dai-playbook-fix:ubuntu-22.04"
UBUNTU_DIGEST="ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

die() { printf '\nERROR: %s\n' "$*" >&2; exit 2; }

command -v docker >/dev/null 2>&1 || die "docker CLI not found."
docker info >/dev/null 2>&1 || die "Docker daemon not reachable (set DOCKER_HOST if it is TCP)."
command -v cc >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1 || die "a C compiler is needed to build the ollama stand-in."

# Refuse to run apply on the host. This script only docker exec's into $NAME.
if [ "${DAI_PLAYBOOK_FIX_ON_HOST:-}" = "1" ]; then
  die "refusing to apply on the host (DAI_PLAYBOOK_FIX_ON_HOST=1)."
fi

CC="${CC:-}"
if [ -z "$CC" ]; then
  if command -v cc >/dev/null 2>&1; then CC=cc
  else CC=gcc
  fi
fi
echo "==> compiling ollama stand-in"
"$CC" -O2 -o "$HERE/ollama-bind" "$HERE/ollama-bind.c"

echo "==> building $IMAGE from already-local $UBUNTU_DIGEST (apt only at build time)"
docker build --network=default -t "$IMAGE" -f "$HERE/Dockerfile" "$HERE"

cleanup
echo "==> starting $NAME (--network none, 0 published ports)"
docker run -d --quiet --name "$NAME" --network none "$IMAGE" >/dev/null

# Install the package into the container without pip/network: copy src and a wrapper.
docker exec "$NAME" mkdir -p /opt/defensive-ai
docker cp "$REPO/src" "$NAME:/opt/defensive-ai/src"
docker exec "$NAME" sh -c 'printf "%s\n" "#!/bin/sh" "export PYTHONPATH=/opt/defensive-ai/src" "exec python3 -m defensive_ai \"\$@\"" > /usr/local/bin/defensive-ai && chmod 0755 /usr/local/bin/defensive-ai'

wait_listen() {
  local port="$1" hex
  hex="$(printf ':%04X ' "$port")"
  for _ in $(seq 1 30); do
    if docker exec "$NAME" sh -c "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null" | awk '$4=="0A"' | grep -q "$hex"; then
      return 0
    fi
    sleep 1
  done
  docker logs "$NAME" 2>&1 | tail -30 >&2
  die "container never listened on port $port"
}
wait_listen 22
wait_listen 6379
wait_listen 11434

DAI=(defensive-ai --no-color --no-airgap-guard)

echo "==> dry-run (no changes)"
docker exec "$NAME" "${DAI[@]}" fix --no-banners --no-vulnhunter | tee "$HERE/dry-run.txt"

echo "==> apply (backup, write, re-scan, rollback if verify fails)"
docker exec "$NAME" "${DAI[@]}" fix --apply --no-banners --no-vulnhunter | tee "$HERE/apply.txt"

echo "==> post-apply scan"
docker exec "$NAME" "${DAI[@]}" scan --no-banners --no-vulnhunter | tee "$HERE/after-scan.txt"

echo "==> verify-fail + automatic rollback on a temp tree (live services untouched)"
docker cp "$HERE/demo_verify_fail.py" "$NAME:/tmp/demo_verify_fail.py"
docker exec -e PYTHONPATH=/opt/defensive-ai/src "$NAME" python3 /tmp/demo_verify_fail.py | tee "$HERE/verify-fail.txt"

echo "==> manual rollback of the live apply"
docker exec "$NAME" "${DAI[@]}" rollback | tee "$HERE/rollback.txt"

echo "==> scan after manual rollback (findings should return)"
docker exec "$NAME" "${DAI[@]}" scan --no-banners --no-vulnhunter | tee "$HERE/after-rollback-scan.txt"

# Image identity + notes
IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE")"
BASE_ID="$(docker image inspect --format '{{.Id}}' ubuntu:22.04)"
{
  echo "Playbook-fix demo (America/New_York)."
  echo
  echo "The apply cycle ran ONLY inside the demo container $NAME."
  echo "The container used --network none (0 published ports)."
  echo "The host was never changed; --allow-host-apply was not passed."
  echo
  echo "Base image: $UBUNTU_DIGEST"
  echo "  Id: $BASE_ID"
  echo "Demo image: $IMAGE"
  echo "  Id: $IMAGE_ID"
  echo "No new images were pulled (ubuntu:22.04 was already local; apt packages"
  echo "were installed at image-build time from Ubuntu archives, which are free)."
  echo
  echo "Services in the container (children of PID 1, not PID 1):"
  echo "- sshd with PermitRootLogin yes, PasswordAuthentication yes, X11Forwarding yes, MaxAuthTries 6"
  echo "  in /etc/ssh/sshd_config (drop-in 90-defensive-ai.conf is what apply writes)"
  echo "- redis-server with bind 0.0.0.0 in /etc/redis/redis.conf"
  echo "- /usr/local/bin/ollama (ollama-bind.c) with OLLAMA_HOST=0.0.0.0:11434"
  echo
  echo "Commands:"
  echo "- defensive-ai fix              (dry-run, unified diffs)"
  echo "- defensive-ai fix --apply      (backup, apply, re-scan, auto-rollback on verify fail)"
  echo "- demo_verify_fail.py           (forced verify failure; byte-identical restore)"
  echo "- defensive-ai rollback         (manual restore of the live apply backup)"
  echo
  echo "Ran: $(date '+%Y-%m-%dT%H:%M:%S%z')"
} | tee "$HERE/NOTES.txt" "$HERE/summary.txt"

mkdir -p "$RAW"
cp -f "$HERE/dry-run.txt" "$HERE/apply.txt" "$HERE/after-scan.txt" \
     "$HERE/verify-fail.txt" "$HERE/rollback.txt" "$HERE/after-rollback-scan.txt" \
     "$HERE/NOTES.txt" "$HERE/summary.txt" "$RAW/"
echo
echo "Wrote examples/playbook-fix/*.txt and results/raw/playbook-fix/"
