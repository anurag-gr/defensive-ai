# Labeled corpus image: ubuntu-24.04 (noble), openssh-server 1:9.6p1-3ubuntu13.20 (current).
# Build: docker build -t dai-corpus:ubuntu-24.04-current corpus/ubuntu-24.04-current
FROM ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server=1:9.6p1-3ubuntu13.20 openssh-client=1:9.6p1-3ubuntu13.20 openssh-sftp-server=1:9.6p1-3ubuntu13.20 \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /run/sshd /etc/ssh/sshd_config.d \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/00-corpus.conf \
 && apt-mark hold openssh-server openssh-client openssh-sftp-server >/dev/null \
 && dpkg-query -W -f='${Package} ${Version}\n' openssh-server openssh-client openssh-sftp-server
EXPOSE 22
# Nobody can log in: password and keyboard-interactive logins are off and no keys are installed.
CMD ["/usr/sbin/sshd", "-D", "-e"]
