#!/usr/bin/env bash
# defensive-ai one-command demo: start a deliberately outdated SSH server, scan, summarize, clean up.
# Run: ./demo.sh   or   bash demo.sh   (both work)
#
# Requirements:
#   - Linux (defensive-ai reads listening sockets from /proc/net/*)
#   - Docker (a reachable daemon; `docker info` must work, honours DOCKER_HOST if you set it)
#   - python3 >= 3.10 with venv; pip needs internet once to install PyYAML if no venv exists yet
#   - internet once to build the target image (ubuntu:22.04 base + an Ubuntu archive package)
#   - free local port 2222 (override with DAI_DEMO_PORT=NNNN)
#
# What it does (no user input):
#   1. checks Docker, removes any old `dai-vuln-target` container
#   2. builds corpus/ubuntu-22.04-vulnerable (ubuntu:22.04 pinned by digest, with Ubuntu's own
#      openssh-server 1:8.9p1-3 from the jammy release pocket, which predates the CVE-2024-6387
#      "regreSSHion" fix 1:8.9p1-3ubuntu0.10) and starts it published on 127.0.0.1 only.
#      Password login is off and no keys are installed, so nobody can log in.
#   3. waits until the SSH greeting is served (not just until Docker's proxy opens the port)
#   4. uses `defensive-ai` from PATH, else ./.venv, else creates ./.venv and `pip install`s this repo
#   5. runs `defensive-ai --no-color scan` (read-only, safe preview) and prints a short summary:
#      the target's finding, its evidence grade, the plain-language explanation and the suggested fix.
#      The greeting alone would only give WARNING (banner_only). Here the scanner also runs
#      `docker exec dai-vuln-target dpkg-query -W openssh-server` (local daemon only, read-only) and
#      compares the installed version with the bundled offline Ubuntu security snapshot
#      (src/defensive_ai/data/distro/ubuntu-oval.json), so CRITICAL is earned as verified_package.
#   6. stops and removes the container on exit (trap), even on error or Ctrl-C
#
# Exit code: `defensive-ai scan` exits 0 unless --fail-on is given (see cli.py `_exit`), so findings
# do not stop this script. Its exit code is still captured explicitly (`|| scan_rc=$?`)
# so `set -e` can never skip the summary. demo.sh exits 0 if the target's CVE-2024-6387 finding
# was reported as verified_package, 1 if it was not, 2 on setup errors.
# Note: the scan covers the WHOLE machine, so other services already running on it show up too;
# the summary separates the demo target's finding from everything else.
set -euo pipefail

NAME="dai-vuln-target"
IMAGE="dai-demo-target:ubuntu-22.04-openssh-8.9p1-3"
TARGET_DIR="corpus/ubuntu-22.04-vulnerable"
PORT="${DAI_DEMO_PORT:-2222}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
STARTED=0

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 2; }

cleanup() {
  if [ "$STARTED" = 1 ]; then
    say "Cleaning up: removing container $NAME"
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

say "Checking Docker"
command -v docker >/dev/null 2>&1 || die "docker CLI not found. Install Docker first."
docker info >/dev/null 2>&1 || die "Docker daemon not reachable (is it running? set DOCKER_HOST if it is remote/TCP)."
[ "$(uname -s)" = "Linux" ] || die "This demo needs Linux (defensive-ai reads /proc/net)."
command -v python3 >/dev/null 2>&1 || die "python3 not found."

say "Removing any old $NAME container"
docker rm -f "$NAME" >/dev/null 2>&1 || true
if python3 - "$PORT" <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(0.5)
sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
PY
then die "Port $PORT is already in use on 127.0.0.1. Re-run with DAI_DEMO_PORT=<free port>."; fi

say "Building the deliberately outdated SSH server ($TARGET_DIR -> $IMAGE)"
docker build -q -t "$IMAGE" "$REPO/$TARGET_DIR" >/dev/null || die "docker build failed (needs internet once)."

say "Starting it on 127.0.0.1:$PORT"
STARTED=1
docker run -d --quiet --name "$NAME" -p "127.0.0.1:${PORT}:22" "$IMAGE" >/dev/null

say "Waiting for the SSH greeting on 127.0.0.1:$PORT (up to 90 s)"
BANNER=""
for _ in $(seq 1 90); do
  BANNER="$(python3 - "$PORT" <<'PY' || true
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1) as s:
        s.settimeout(1); print(s.recv(256).decode("utf-8", "replace").strip())
except OSError:
    pass
PY
)"
  case "$BANNER" in SSH-*) break ;; esac
  sleep 1
done
case "$BANNER" in SSH-*) echo "Target is up and says: $BANNER" ;; *) die "Target never served an SSH greeting." ;; esac

say "Finding defensive-ai"
if command -v defensive-ai >/dev/null 2>&1; then
  DAI="$(command -v defensive-ai)"
elif [ -x "$REPO/.venv/bin/defensive-ai" ]; then
  DAI="$REPO/.venv/bin/defensive-ai"
else
  echo "Not installed; creating $REPO/.venv and installing this repo (pip install -e .)"
  python3 -m venv "$REPO/.venv"
  "$REPO/.venv/bin/pip" install -q -e "$REPO"
  DAI="$REPO/.venv/bin/defensive-ai"
fi
echo "Using: $DAI ($("$DAI" --version))"

say "Running: defensive-ai --no-color scan"
scan_rc=0
"$DAI" --no-color scan --json "$WORK/scan.json" || scan_rc=$?
echo "(defensive-ai scan exit code: $scan_rc)"
[ -s "$WORK/scan.json" ] || die "scan produced no JSON report."

say "Summary"
python3 - "$WORK/scan.json" "$PORT" <<'PY'
import json, sys, collections, textwrap
d = json.load(open(sys.argv[1])); port = sys.argv[2]
f = d.get("findings", [])
order = ["CRITICAL", "ACTION NEEDED", "WARNING", "OK"]
c = collections.Counter(x["severity"] for x in f)
print(f"defensive-ai reported {len(f)} finding(s) on this machine: " +
      ", ".join(f"{c[s]} {s}" for s in order if c[s]))
tgt = [x for x in f if (x.get("details") or {}).get("port") in (int(port), port) or x["id"].endswith("-" + port)]
if tgt:
    for x in tgt:
        print(f"Demo target (port {port}): [{x['severity']}] {x['title']}")
        rs = (x.get("details") or {}).get("rule_severity")
        print(f"  {'evidence:':<16}{x.get('evidence_grade')}" +
              (f" (rule severity {rs}, capped at {x['severity']}: version match only)" if rs and rs != x["severity"] else ""))
        if x.get("evidence_grade") == "verified_package":
            dd = x.get("details") or {}
            print(f"  {'package:':<16}{x['package_name']} {x['installed_version']} (read with: {dd.get('read_with')})")
            print(f"  {'distro data:':<16}{dd.get('distro')} {dd.get('release')} fixed it in {x['fixed_version']} ({x['source_url']})")
            print(f"  {'':<16}offline snapshot {dd.get('snapshot_file')}, downloaded {dd.get('snapshot_downloaded_at')}, "
                  f"sha256 {(x.get('data_snapshot_sha256') or '')[:12]}...")
        for label, text in (("plain language", x["why_it_matters"]), ("suggested fix", x["what_to_do"])):
            print(textwrap.fill(text, width=100, initial_indent=f"  {label + ':':<16}", subsequent_indent=" " * 18))
else:
    print(f"Demo target (port {port}): NOT detected")
other = [x for x in f if x not in tgt]
if other:
    print("Other findings on this machine (not from the demo target):")
    for x in other:
        print(f"  [{x['severity']}] {x['title']}")
sys.exit(0 if any(x["id"].startswith("CVE-2024-6387") and x.get("evidence_grade") == "verified_package"
                  for x in tgt) else 1)
PY
