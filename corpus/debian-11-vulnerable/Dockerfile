# Labeled corpus image: debian-11 (bullseye), openssh-server 1:8.4p1-5 (vulnerable).
# Build: docker build -t dai-corpus:debian-11-vulnerable corpus/debian-11-vulnerable
FROM debian@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9
ENV DEBIAN_FRONTEND=noninteractive
# bullseye-security moved to archive.debian.org (deb.debian.org's index still listed packages its pool no
# longer served on 2026-11-27: 404). openssh and ucf therefore come from snapshot.debian.org over https, sha256-checked.
ADD https://snapshot.debian.org/archive/debian/20210815T000000Z/pool/main/o/openssh/openssh-server_8.4p1-5_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian/20210815T000000Z/pool/main/o/openssh/openssh-client_8.4p1-5_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian/20210815T000000Z/pool/main/o/openssh/openssh-sftp-server_8.4p1-5_amd64.deb /tmp/debs/
ADD https://snapshot.debian.org/archive/debian-archive/20261126T000000Z/debian-security/pool/updates/main/u/ucf/ucf_3.0043+deb11u2_all.deb /tmp/debs/
RUN cd /tmp/debs && printf '%s  %s\n' \
    e4ee1a780b7bb1a5598a6e2bb53d825cf52f19b4b8d2d9d1ef857a50d13153a2 openssh-server_8.4p1-5_amd64.deb \
    5305403ffbb3dfafb3d455e4d23027cf4b1a44595cfa7ae0e760374445fd0493 openssh-client_8.4p1-5_amd64.deb \
    12fcd38d826a2d4ec21d868037bd4d9f1f8119c25cab6d7d49b67b55cdabdd2f openssh-sftp-server_8.4p1-5_amd64.deb \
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
