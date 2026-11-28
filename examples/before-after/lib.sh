#!/usr/bin/env bash
# Shared helpers for the before/after examples. Sourced by each case's run.sh; not run directly.
#
# How a case works:
#   1. start a pinned container with the "before" setting, on --network none (nothing can reach it)
#   2. snapshot what defensive-ai reads on a real machine: /proc/net/{tcp,tcp6,udp,udp6}, process names and
#      environments (/proc/<pid>/comm, environ) and the SSH server config, copied out of the container with `docker exec cat` into a temp folder
#   3. run `defensive-ai scan --root <that folder> --no-banners` (read-only, offline)
#   4. repeat with the "after" setting, then print what disappeared
# The containers are removed on exit (trap), even on error or Ctrl-C.
set -euo pipefail

BA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$BA_DIR/../.." && pwd)"
BA_WORK="$(mktemp -d)"
BA_CONTAINERS=()

ba_cleanup() {
  for c in "${BA_CONTAINERS[@]:-}"; do [ -n "$c" ] && docker rm -f "$c" >/dev/null 2>&1 || true; done
  rm -rf "$BA_WORK"
}
trap ba_cleanup EXIT

ba_die() { printf '\nERROR: %s\n' "$*" >&2; exit 2; }

ba_require() {
  command -v docker >/dev/null 2>&1 || ba_die "docker CLI not found."
  docker info >/dev/null 2>&1 || ba_die "Docker daemon not reachable (set DOCKER_HOST if it is TCP)."
  command -v python3 >/dev/null 2>&1 || ba_die "python3 not found."
}

ba_find_dai() {
  if command -v defensive-ai >/dev/null 2>&1; then DAI="$(command -v defensive-ai)"
  elif [ -x "$REPO/.venv/bin/defensive-ai" ]; then DAI="$REPO/.venv/bin/defensive-ai"
  else
    echo "Installing defensive-ai into $REPO/.venv (pip install -e .)" >&2
    python3 -m venv "$REPO/.venv" && "$REPO/.venv/bin/pip" install -q -e "$REPO"
    DAI="$REPO/.venv/bin/defensive-ai"
  fi
}

# ba_start NAME DOCKER_RUN_ARGS... : start a container and remember it for cleanup
ba_start() {
  local name="$1"; shift
  docker rm -f "$name" >/dev/null 2>&1 || true
  BA_CONTAINERS+=("$name")
  docker run -d --quiet --name "$name" --network none "$@" >/dev/null
}

# ba_start_with_file NAME LOCAL_FILE CONTAINER_PATH DOCKER_RUN_ARGS... : like ba_start, but copies a file in
# before the container starts (`docker cp`, which also works when the Docker daemon is on another machine/VM,
# unlike a bind mount)
ba_start_with_file() {
  local name="$1" src="$2" dst="$3"; shift 3
  docker rm -f "$name" >/dev/null 2>&1 || true
  BA_CONTAINERS+=("$name")
  docker create --quiet --name "$name" --network none "$@" >/dev/null
  docker cp "$src" "$name:$dst"
  docker start "$name" >/dev/null
}

# ba_wait_listen NAME PORT : wait until the container has a TCP socket listening on PORT
ba_wait_listen() {
  local name="$1" hex; hex="$(printf ':%04X ' "$2")"
  for _ in $(seq 1 60); do
    if docker exec "$name" cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4=="0A"' | grep -q "$hex"; then return 0; fi
    sleep 1
  done
  docker logs "$name" 2>&1 | tail -20 >&2
  ba_die "$name never listened on port $2"
}

# ba_snapshot NAME DEST : copy what the scanner reads into DEST (no private keys are copied)
ba_snapshot() {
  local name="$1" dest="$2"
  mkdir -p "$dest/proc/net" "$dest/etc/ssh/sshd_config.d"
  for f in tcp tcp6 udp udp6; do docker exec "$name" cat "/proc/net/$f" > "$dest/proc/net/$f" 2>/dev/null || rm -f "$dest/proc/net/$f"; done
  # process names + environments (the Ollama check reads OLLAMA_HOST from an `ollama` process); demo containers only
  for pid in $(docker exec "$name" sh -c 'cd /proc && ls -d [0-9]*' 2>/dev/null || true); do
    mkdir -p "$dest/proc/$pid"
    docker exec "$name" cat "/proc/$pid/comm" > "$dest/proc/$pid/comm" 2>/dev/null || true
    docker exec "$name" cat "/proc/$pid/environ" > "$dest/proc/$pid/environ" 2>/dev/null || true
    docker exec "$name" cat "/proc/$pid/cmdline" > "$dest/proc/$pid/cmdline" 2>/dev/null || true
  done
  # AI-infra config files the checks read (OpenClaw, FastMCP); missing paths are skipped
  for f in /root/.openclaw/openclaw.json /etc/openclaw/openclaw.json /etc/openclaw.json \
           /fastmcp.json /etc/fastmcp.json; do
    if docker exec "$name" sh -c "test -r $f" 2>/dev/null; then
      mkdir -p "$dest/$(dirname "${f#/}")"
      docker exec "$name" cat "$f" > "$dest/$f"
    fi
  done
  for f in $(docker exec "$name" sh -c 'ls /home/*/.openclaw/openclaw.json 2>/dev/null' || true); do
    mkdir -p "$dest/$(dirname "${f#/}")"
    docker exec "$name" cat "$f" > "$dest/$f"
  done
  docker exec "$name" cat /etc/ssh/sshd_config > "$dest/etc/ssh/sshd_config" 2>/dev/null || rm -f "$dest/etc/ssh/sshd_config"
  for f in $(docker exec "$name" sh -c 'ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null' || true); do
    docker exec "$name" cat "$f" > "$dest/etc/ssh/sshd_config.d/$(basename "$f")"
  done
}

# ba_scan SNAPSHOT OUT_TXT : run the read-only scan on a snapshot; saves plain text + JSON
ba_scan() {
  local snap="$1" out="$2" rc=0
  "$DAI" --no-color scan --root "$snap" --no-banners --no-vulnhunter --json "$snap/scan.json" > "$snap/scan.txt" || rc=$?
  # drop the temp-folder path line so the saved output has no machine-specific paths
  grep -v '^Report saved: ' "$snap/scan.txt" > "$out"
  return $rc
}

# ba_diff BEFORE_JSON AFTER_JSON : plain-English summary of what changed
ba_diff() {
  python3 - "$1" "$2" <<'PY'
import json, sys
b = {f["id"]: f for f in json.load(open(sys.argv[1]))["findings"]}
a = {f["id"]: f for f in json.load(open(sys.argv[2]))["findings"]}
gone = [b[i] for i in b if i not in a]
new = [a[i] for i in a if i not in b]
same = [b[i] for i in b if i in a]
print("Caught in BEFORE, gone in AFTER:")
for f in gone or []:
    print(f"  [{f['severity']}] {f['title']}")
    print(f"      why: {f['why_it_matters']}")
    print(f"      fix: {f['what_to_do']}")
if not gone:
    print("  (nothing)")
if new:
    print("New in AFTER:")
    for f in new:
        print(f"  [{f['severity']}] {f['title']}")
if same:
    print("Unchanged (present in both, not part of this example):")
    for f in same:
        print(f"  [{f['severity']}] {f['title']}")
sys.exit(0 if gone and not new else 1)
PY
}
