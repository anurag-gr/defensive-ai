#!/usr/bin/env bash
# "Laptop-like" setup (SPEC 04 Week 3): an Ubuntu 22.04 machine with security-updated OpenSSH and a stock Ollama
# (no model pulled) that listens on every interface, as the official image does by default (OLLAMA_HOST=0.0.0.0).
# Isolation: both containers share ONE network namespace created with --network none (only loopback inside),
# so nothing is reachable from the box network or anywhere else. They also share one PID namespace, so a single
# snapshot sees both processes. The scanner reads a snapshot of /proc/net, process names/environments and the
# sshd config (examples/before-after/lib.sh) with `defensive-ai scan --root <snapshot> --no-banners`.
# Raw files: results/raw/laptop/.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$REPO"
source examples/before-after/lib.sh
DAI="${DAI:-$REPO/.venv/bin/defensive-ai}"
OUT="$REPO/results/raw/laptop"; mkdir -p "$OUT"
SSH_IMAGE="dai-corpus:ubuntu-22.04-current"
OLLAMA_IMAGE="ollama/ollama@sha256:1cabd20e1762a7a8444bf4a7110b346d923cd77ab6c97c984434140638c913ec"
ba_require
docker build -q -t "$SSH_IMAGE" corpus/ubuntu-22.04-current >/dev/null
ba_start dai-laptop-host "$SSH_IMAGE"
BA_CONTAINERS+=(dai-laptop-ollama)
docker rm -f dai-laptop-ollama >/dev/null 2>&1 || true
docker run -d --quiet --name dai-laptop-ollama --network container:dai-laptop-host --pid container:dai-laptop-host \
  "$OLLAMA_IMAGE" >/dev/null
ba_wait_listen dai-laptop-host 22
ba_wait_listen dai-laptop-host 11434
{ echo "ssh_image: $SSH_IMAGE ($(docker image inspect -f '{{.Id}}' "$SSH_IMAGE"))";
  echo "ollama_image: $OLLAMA_IMAGE"; echo "ollama_models: $(docker exec dai-laptop-ollama ollama list 2>/dev/null | tail -n +2 | wc -l)";
  echo "network: $(docker inspect -f '{{.HostConfig.NetworkMode}}' dai-laptop-host) (ollama shares it: $(docker inspect -f '{{.HostConfig.NetworkMode}}' dai-laptop-ollama))";
  echo "published_ports: $(docker port dai-laptop-host | wc -l)";
  echo "openssh_server: $(docker exec dai-laptop-host dpkg-query -W -f '${Version}' openssh-server)";
  echo "listening_tcp: $(docker exec dai-laptop-host sh -c 'cat /proc/net/tcp /proc/net/tcp6' | awk '$4=="0A"{print $2}' | tr '\n' ' ')";
  echo "scanned_at: $(date -Iseconds)"; } > "$OUT/setup.txt"
ba_snapshot dai-laptop-host "$BA_WORK/laptop"
ba_scan "$BA_WORK/laptop" "$OUT/scan.txt" || true
cp "$BA_WORK/laptop/scan.json" "$OUT/scan.json"
cat "$OUT/setup.txt"
