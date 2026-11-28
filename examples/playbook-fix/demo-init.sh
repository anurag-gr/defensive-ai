#!/bin/sh
# PID 1 for the playbook-fix demo: start sshd, redis, and the ollama stand-in
# with the image's insecure binds, then sleep. Services are children, not PID 1,
# so apply can restart ollama without killing the container.
set -e
if [ ! -f /etc/ssh/ssh_host_ed25519_key ] && [ ! -f /etc/ssh/ssh_host_rsa_key ]; then
  ssh-keygen -A >/dev/null
fi
/usr/sbin/sshd
redis-server /etc/redis/redis.conf
export OLLAMA_HOST="${OLLAMA_HOST:-0.0.0.0:11434}"
/usr/local/bin/ollama &
exec sleep infinity
