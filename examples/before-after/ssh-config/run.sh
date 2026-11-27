#!/usr/bin/env bash
# Before/after: risky vs hardened SSH server config, checked by defensive-ai.
# Run: ./run.sh  (or bash run.sh). Needs Linux + Docker. Rewrites before.txt, after.txt, summary.txt here.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
HERE="$BA_DIR/ssh-config"
# Same pinned image as demo.sh (Alpine 3.20, OpenSSH 9.7p1). Only its config is changed here; the image's
# own sshd (/usr/sbin/sshd.pam) starts with the copied-in file; `sshd -t` must accept it first, so the config is real and valid.
IMAGE="linuxserver/openssh-server:version-9.7_p1-r3@sha256:f643c0c4e8fde5d9726e3ae8ab8e93a6f8547a6b41cc68d401d473019f234015"
ba_require; ba_find_dai

for phase in before after; do
  echo "==> $phase: starting sshd with sshd_config.$phase (isolated: --network none)"
  ba_start_with_file "dai-ba-ssh-$phase" "$HERE/sshd_config.$phase" /etc/ssh/sshd_config --entrypoint sh "$IMAGE" \
    -c '/usr/bin/ssh-keygen -A >/dev/null && /usr/sbin/sshd.pam -t && exec /usr/sbin/sshd.pam -D -e'
  ba_wait_listen "dai-ba-ssh-$phase" 22
  ba_snapshot "dai-ba-ssh-$phase" "$BA_WORK/$phase"
  ba_scan "$BA_WORK/$phase" "$HERE/$phase.txt"
  docker rm -f "dai-ba-ssh-$phase" >/dev/null
done
echo
ba_diff "$BA_WORK/before/scan.json" "$BA_WORK/after/scan.json" | tee "$HERE/summary.txt"
