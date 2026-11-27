#!/usr/bin/env bash
# Before/after: Redis listening on every interface vs bound to 127.0.0.1.
# Run: ./run.sh  (or bash run.sh). Needs Linux + Docker. Rewrites before.txt, after.txt, summary.txt here.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/redis-exposed"
IMAGE="redis:7.4-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"
ba_require; ba_find_dai

for phase in before after; do
  if [ "$phase" = before ]; then bind="0.0.0.0"; else bind="127.0.0.1"; fi
  echo "==> $phase: redis-server --bind $bind (isolated: --network none)"
  ba_start "dai-ba-redis-$phase" "$IMAGE" redis-server --bind "$bind"
  ba_wait_listen "dai-ba-redis-$phase" 6379
  ba_snapshot "dai-ba-redis-$phase" "$BA_WORK/$phase"
  ba_scan "$BA_WORK/$phase" "$HERE/$phase.txt"
  docker rm -f "dai-ba-redis-$phase" >/dev/null
done
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
