# Labeled corpus image: debian-11 (bullseye), openssh-server 1:8.4p1-5+deb11u7 (current).
# Build: docker build -t dai-corpus:debian-11-current corpus/debian-11-current
FROM debian@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9
ENV DEBIAN_FRONTEND=noninteractive
# bullseye-security moved to archive.debian.org (deb.debian.org's index still listed packages its pool no
# longer served on 2026-11-27: 404). openssh and ucf therefore come from snapshot.debian.org over https, sha256-checked.
ADD https://snapshot.debian.org/archive/debian-archive/20261126T000000Z/debian-security/pool/updates/main/o/openssh/openssh-server_8.4p1-5+deb11u7_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian-archive/20261126T000000Z/debian-security/pool/updates/main/o/openssh/openssh-client_8.4p1-5+deb11u7_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian-archive/20261126T000000Z/debian-security/pool/updates/main/o/openssh/openssh-sftp-server_8.4p1-5+deb11u7_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian-archive/20261126T000000Z/debian-security/pool/updates/main/u/ucf/ucf_3.0043+deb11u2_all.deb /tmp/debs/
RUN cd /tmp/debs && printf '%s  %s\n' \
    d9263a4e92f52e9627db19d06f7bbeaefab6f7e0f5317a74904778747a6f33c1 openssh-server_8.4p1-5+deb11u7_amd64.deb \
    2fe216d687d19ba5dff33ce986d7c766028cced3efe8a0745ccaee25b0971590 openssh-client_8.4p1-5+deb11u7_amd64.deb \
    c05974235765c60ac34f8f37e3c85f7befd96185ff134c39a86798cffb55a742 openssh-sftp-server_8.4p1-5+deb11u7_amd64.deb \
    565bfefc94827598d237320136254a9a5d7e5ca595268553742a13561b468f67 ucf_3.0043+deb11u2_all.deb \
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
