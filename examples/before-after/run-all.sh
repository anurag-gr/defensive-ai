#!/usr/bin/env bash
# Run every before/after example in turn. Needs Linux + Docker.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
rc=0
for c in ssh-config docker-api redis-exposed ollama-exposed mcp-http-sse open-webui-auth openclaw-gateway; do
  printf '\n######## %s ########\n' "$c"
  bash "$c/run.sh" || rc=1
done
exit $rc
