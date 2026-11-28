# Playbook-fix demo image. Built from the already-local ubuntu:22.04 digest.
# apt runs only at build time (free Ubuntu packages). The running container
# uses --network none. Never applied on the host.
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
ENV DEBIAN_FRONTEND=noninteractive
# Prevent package postinst from trying to start services during the build.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-yaml openssh-server redis-server ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/ssh/sshd_config.d /run/sshd /var/run/redis /var/log/redis \
    && chown redis:redis /var/run/redis /var/log/redis \
    && rm -f /usr/sbin/policy-rc.d
COPY ollama-bind /usr/local/bin/ollama
COPY demo-init.sh /usr/local/bin/demo-init.sh
RUN chmod 0755 /usr/local/bin/ollama /usr/local/bin/demo-init.sh
# Risky starting config: SSH settings in the main file (so the 90-defensive-ai
# drop-in is read first by the scanner and will clear them). Redis bound to
# every interface. Ollama unit sets OLLAMA_HOST=0.0.0.0:11434.
RUN printf '%s\n' \
        'PermitRootLogin yes' \
        'PasswordAuthentication yes' \
        'X11Forwarding yes' \
        'MaxAuthTries 6' \
        >> /etc/ssh/sshd_config \
    && sed -i 's/^#\?bind .*/bind 0.0.0.0/' /etc/redis/redis.conf \
    && sed -i 's/^#\?protected-mode .*/protected-mode no/' /etc/redis/redis.conf \
    && sed -i 's/^#\?daemonize .*/daemonize yes/' /etc/redis/redis.conf \
    && mkdir -p /etc/systemd/system/ollama.service.d \
    && printf '%s\n' '[Service]' 'Environment=OLLAMA_HOST=0.0.0.0:11434' \
        > /etc/systemd/system/ollama.service.d/10-open.conf
ENTRYPOINT ["/usr/local/bin/demo-init.sh"]
