#!/usr/bin/env bash
# Before/after: OpenClaw gateway bound to lan with auth mode none vs loopback with
# token auth. Official docs: https://docs.openclaw.ai/gateway/security/network-exposure
# and https://docs.openclaw.ai/gateway/config-gateway (port default 18789).
# Stand-in process + the official config path ~/.openclaw/openclaw.json.
# Isolated: --network none. Not run in CI; pytest fixtures cover the same logic.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/openclaw-gateway"
IMAGE="ubuntu:22.04"
ba_require; ba_find_dai
cc -O2 -o "$BA_WORK/listen-stub" "$BA_DIR/listen-stub.c" || ba_die "gcc failed to build listen-stub"
chmod 755 "$BA_WORK/listen-stub"
cp "$BA_WORK/listen-stub" "$BA_WORK/openclaw"
# argv/comm will be "openclaw" after we copy it under that name

for phase in before after; do
  if [ "$phase" = before ]; then
    cfg="$HERE/openclaw.json.before"; bind=0.0.0.0
    desc="gateway.bind=lan, auth.mode=none"
  else
    cfg="$HERE/openclaw.json.after"; bind=127.0.0.1
    desc="gateway.bind=loopback, auth.mode=token"
  fi
  echo "==> $phase: OpenClaw stand-in with $desc (isolated: --network none)"
  ba_start "dai-ba-openclaw-$phase" "$IMAGE" sleep infinity
  docker exec "dai-ba-openclaw-$phase" mkdir -p /root/.openclaw /usr/local/bin
  docker cp "$BA_WORK/openclaw" "dai-ba-openclaw-$phase:/usr/local/bin/openclaw"
  docker exec "dai-ba-openclaw-$phase" chmod 755 /usr/local/bin/openclaw
  docker cp "$cfg" "dai-ba-openclaw-$phase:/root/.openclaw/openclaw.json"
  docker exec -d "dai-ba-openclaw-$phase" /usr/local/bin/openclaw "$bind" 18789
  ba_wait_listen "dai-ba-openclaw-$phase" 18789
  ba_snapshot "dai-ba-openclaw-$phase" "$BA_WORK/$phase"
  ba_scan "$BA_WORK/$phase" "$HERE/$phase.txt"
  docker rm -f "dai-ba-openclaw-$phase" >/dev/null
done
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
