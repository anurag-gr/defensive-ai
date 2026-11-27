#!/usr/bin/env bash
# Before/after: Docker API on unencrypted TCP 2375 vs Docker on its local socket only.
# Run: ./run.sh  (or bash run.sh). Needs Linux + Docker. Rewrites before.txt, after.txt, summary.txt here.
# Uses the official docker:dind image, which needs --privileged to run a Docker daemon inside a container.
# It runs with --network none, so the exposed API in BEFORE can't be reached by anything.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/docker-api"
IMAGE="docker:27-dind@sha256:aa3df78ecf320f5fafdce71c659f1629e96e9de0968305fe1de670e0ca9176ce"
ba_require; ba_find_dai

echo "==> before: dockerd -H tcp://0.0.0.0:2375 --tls=false (isolated: --network none)"
ba_start dai-ba-docker-before --privileged -e DOCKER_TLS_CERTDIR= "$IMAGE" dockerd -H tcp://0.0.0.0:2375 --tls=false
ba_wait_listen dai-ba-docker-before 2375
ba_snapshot dai-ba-docker-before "$BA_WORK/before"
ba_scan "$BA_WORK/before" "$HERE/before.txt"
docker rm -f dai-ba-docker-before >/dev/null

echo "==> after: dockerd -H unix:///var/run/docker.sock (no TCP listener)"
ba_start dai-ba-docker-after --privileged -e DOCKER_TLS_CERTDIR= "$IMAGE" dockerd -H unix:///var/run/docker.sock
for _ in $(seq 1 60); do docker exec dai-ba-docker-after docker version >/dev/null 2>&1 && break; sleep 1; done
docker exec dai-ba-docker-after docker version >/dev/null 2>&1 || ba_die "inner dockerd did not start"
ba_snapshot dai-ba-docker-after "$BA_WORK/after"
ba_scan "$BA_WORK/after" "$HERE/after.txt"
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
