# Labeled corpus image: debian-12 (bookworm), openssh-server 1:9.2p1-2 (vulnerable).
# Build: docker build -t dai-corpus:debian-12-vulnerable corpus/debian-12-vulnerable
FROM debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75
ENV DEBIAN_FRONTEND=noninteractive
ADD https://snapshot.debian.org/archive/debian/20230611T000000Z/pool/main/o/openssh/openssh-server_9.2p1-2_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian/20230611T000000Z/pool/main/o/openssh/openssh-client_9.2p1-2_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian/20230611T000000Z/pool/main/o/openssh/openssh-sftp-server_9.2p1-2_amd64.deb /tmp/debs/
RUN cd /tmp/debs && printf '%s  %s\n' \
    20683093fdca3a7ba991f86225f4536995d3abdf900bbd720fd80167db1ddfe4 openssh-server_9.2p1-2_amd64.deb \
    4ef0c0739c3028c75b5f8463c31cd7ff9ce79b9587abd4969fc6979d78c4edd4 openssh-client_9.2p1-2_amd64.deb \
    778aa59441ff2396b95e7b204c8f1cd1598ff142ac2efbff7137088e4ad8f3df openssh-sftp-server_9.2p1-2_amd64.deb \
  | sha256sum -c - \
 && apt-get update && apt-get install -y --no-install-recommends ./*.deb \
 && rm -rf /tmp/debs /var/lib/apt/lists/*
RUN mkdir -p /run/sshd /etc/ssh/sshd_config.d \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/00-corpus.conf \
 && apt-mark hold openssh-server openssh-client openssh-sftp-server >/dev/null \
 && dpkg-query -W -f='${Package} ${Version}\n' openssh-server openssh-client openssh-sftp-server
EXPOSE 22
# Nobody can log in: password and keyboard-interactive logins are off and no keys are installed.
CMD ["/usr/sbin/sshd", "-D", "-e"]
