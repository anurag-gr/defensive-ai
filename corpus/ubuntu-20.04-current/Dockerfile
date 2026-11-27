# Labeled corpus image: ubuntu-20.04 (focal), openssh-server 1:8.2p1-4ubuntu0.13 (current).
# Build: docker build -t dai-corpus:ubuntu-20.04-current corpus/ubuntu-20.04-current
FROM ubuntu@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server=1:8.2p1-4ubuntu0.13 openssh-client=1:8.2p1-4ubuntu0.13 openssh-sftp-server=1:8.2p1-4ubuntu0.13 \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /run/sshd /etc/ssh/sshd_config.d \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/00-corpus.conf \
 && apt-mark hold openssh-server openssh-client openssh-sftp-server >/dev/null \
 && dpkg-query -W -f='${Package} ${Version}\n' openssh-server openssh-client openssh-sftp-server
EXPOSE 22
# Nobody can log in: password and keyboard-interactive logins are off and no keys are installed.
CMD ["/usr/sbin/sshd", "-D", "-e"]
