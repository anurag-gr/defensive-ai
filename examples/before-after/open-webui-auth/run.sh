#!/usr/bin/env bash
# Before/after: Open WebUI with WEBUI_AUTH=False vs WEBUI_AUTH=True (official env var:
# https://docs.openwebui.com/reference/env-configuration/#webui_auth).
# Stand-in process: a tiny listen stub with the same WEBUI_AUTH / PORT environment
# the official app would have. Isolated: --network none. Not run in CI; pytest
# fixtures in tests/test_ai_infra.py cover the same logic.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/open-webui-auth"
IMAGE="ubuntu:22.04"
ba_require; ba_find_dai
cc -O2 -o "$BA_WORK/listen-stub" "$BA_DIR/listen-stub.c" || ba_die "gcc failed to build listen-stub"
chmod 755 "$BA_WORK/listen-stub"

for phase in before after; do
  if [ "$phase" = before ]; then auth=False; desc="WEBUI_AUTH=False"
  else auth=True; desc="WEBUI_AUTH=True"; fi
  echo "==> $phase: Open WebUI stand-in with $desc on 0.0.0.0:8080 (isolated: --network none)"
  ba_start "dai-ba-webui-$phase" "$IMAGE" sleep infinity
  docker cp "$BA_WORK/listen-stub" "dai-ba-webui-$phase:/listen-stub"
  docker exec "dai-ba-webui-$phase" chmod 755 /listen-stub
  docker exec -d -e WEBUI_AUTH="$auth" -e PORT=8080 "dai-ba-webui-$phase" /listen-stub 0.0.0.0 8080
  ba_wait_listen "dai-ba-webui-$phase" 8080
  ba_snapshot "dai-ba-webui-$phase" "$BA_WORK/$phase"
  ba_scan "$BA_WORK/$phase" "$HERE/$phase.txt"
  docker rm -f "dai-ba-webui-$phase" >/dev/null
done
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
