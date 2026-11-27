#!/usr/bin/env bash
# Before/after: Ollama listening on every interface vs bound to 127.0.0.1.
# Run: ./run.sh  (or bash run.sh). Needs Linux + Docker. Rewrites before.txt, after.txt, summary.txt here.
# The official ollama/ollama image is large (about 3.4 GB compressed for amd64 on 2026-11-27, Docker Hub).
# Its image config sets OLLAMA_HOST=0.0.0.0:11434; AFTER overrides it with 127.0.0.1:11434.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/ollama-exposed"
IMAGE="ollama/ollama@sha256:1cabd20e1762a7a8444bf4a7110b346d923cd77ab6c97c984434140638c913ec"
ba_require; ba_find_dai

for phase in before after; do
  if [ "$phase" = before ]; then env_args=(); desc="image default OLLAMA_HOST=0.0.0.0:11434"
  else env_args=(-e OLLAMA_HOST=127.0.0.1:11434); desc="OLLAMA_HOST=127.0.0.1:11434"; fi
  echo "==> $phase: ollama serve with $desc (isolated: --network none)"
  ba_start "dai-ba-ollama-$phase" "${env_args[@]}" "$IMAGE"
  ba_wait_listen "dai-ba-ollama-$phase" 11434
  ba_snapshot "dai-ba-ollama-$phase" "$BA_WORK/$phase"
  ba_scan "$BA_WORK/$phase" "$HERE/$phase.txt"
  docker rm -f "dai-ba-ollama-$phase" >/dev/null
done
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
