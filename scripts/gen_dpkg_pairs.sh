#!/usr/bin/env bash
# Regenerate tests/fixtures/dpkg_compare_pairs.txt: run dpkg --compare-versions on every pair in a debian:12
# container (no network) and record -1/0/1. Usage: scripts/gen_dpkg_pairs.sh PAIRS.txt > out.txt
# PAIRS.txt has one "A B" pair per line. Needs Docker. Files are copied in with docker cp (works with remote daemons).
set -euo pipefail
pairs=${1:?pairs file}
img="debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75"
c=$(docker create --network none "$img" sh -c 'while read a b; do
  if dpkg --compare-versions "$a" lt "$b"; then r=-1; elif dpkg --compare-versions "$a" eq "$b"; then r=0; else r=1; fi
  echo "$a $b $r"; done < /tmp/pairs.txt')
trap 'docker rm -f "$c" >/dev/null' EXIT
docker cp "$pairs" "$c:/tmp/pairs.txt"
docker start -a "$c"
