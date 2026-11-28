#!/usr/bin/env bash
# Before/after: MCP HTTP/SSE (FastMCP env) bound to every interface vs 127.0.0.1.
# Stand-in process: a tiny listen stub with the same FASTMCP_* environment the
# official FastMCP server would have (https://gofastmcp.com/docs/more/settings).
# Isolated: --network none. Not run in CI (no workflow change); pytest fixtures
# in tests/test_ai_infra.py cover the same logic.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/mcp-http-sse"
IMAGE="ubuntu:22.04"
ba_require; ba_find_dai
cc -O2 -o "$BA_WORK/listen-stub" "$BA_DIR/listen-stub.c" || ba_die "gcc failed to build listen-stub"
chmod 755 "$BA_WORK/listen-stub"

for phase in before after; do
  if [ "$phase" = before ]; then
    bind=0.0.0.0; host=0.0.0.0; desc="FASTMCP_TRANSPORT=sse FASTMCP_HOST=0.0.0.0"
  else
    bind=127.0.0.1; host=127.0.0.1; desc="FASTMCP_TRANSPORT=sse FASTMCP_HOST=127.0.0.1"
  fi
  echo "==> $phase: MCP SSE stub with $desc (isolated: --network none)"
  ba_start "dai-ba-mcp-$phase" "$IMAGE" sleep infinity
  docker cp "$BA_WORK/listen-stub" "dai-ba-mcp-$phase:/listen-stub"
  docker exec "dai-ba-mcp-$phase" chmod 755 /listen-stub
  docker exec -d -e FASTMCP_TRANSPORT=sse -e FASTMCP_HOST="$host" -e FASTMCP_PORT=8000 \
    "dai-ba-mcp-$phase" /listen-stub "$bind" 8000
  ba_wait_listen "dai-ba-mcp-$phase" 8000
  ba_snapshot "dai-ba-mcp-$phase" "$BA_WORK/$phase"
  ba_scan "$BA_WORK/$phase" "$HERE/$phase.txt"
  docker rm -f "dai-ba-mcp-$phase" >/dev/null
done
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
