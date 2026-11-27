import socket
import threading

from defensive_ai import scanner
from defensive_ai.common import version_cmp, version_in_ranges


def ids(findings):
    return {f.id for f in findings}


def test_reads_listeners_from_proc(fake_root):
    ls = scanner.read_proc_listeners(str(fake_root / "proc"))
    got = {(l.proto, l.address, l.port) for l in ls}
    assert ("tcp", "0.0.0.0", 23) in got
    assert ("tcp", "127.0.0.1", 6379) in got
    assert ("tcp", "::", 22) in got
    assert ("udp", "0.0.0.0", 161) in got
    assert all(l.port != 4444 for l in ls)  # ESTABLISHED, not listening


def test_port_rules(fake_root):
    f = scanner.check_ports(scanner.read_proc_listeners(str(fake_root / "proc")))
    by = {x.id: x for x in f}
    assert by["PORT-TCP-23"].severity == "CRITICAL"
    assert by["PORT-TCP-2375"].severity == "CRITICAL"
    assert by["PORT-TCP-22"].severity == "WARNING"
    assert "PORT-TCP-6379" not in by  # loopback-only Redis is fine
    assert "tcp/8443" in by["PORT-OTHER"].details["ports"]
    assert by["PORT-TCP-23"].action == {"type": "close_port", "port": 23, "proto": "tcp"}


def test_sshd_rules(fake_root):
    f = {x.id: x for x in scanner.check_sshd(str(fake_root))}
    assert f["SSHD-PERMITROOTLOGIN"].severity == "CRITICAL"
    assert "SSHD-PASSWORDAUTHENTICATION" in f  # unset -> default allows passwords
    assert "SSHD-MAXAUTHTRIES" in f
    assert "SSHD-PERMITEMPTYPASSWORDS" not in f


def test_sshd_dropin_overrides(fake_root):
    d = fake_root / "etc/ssh/sshd_config.d"
    d.mkdir()
    (d / "10-hard.conf").write_text("PermitRootLogin no\nPasswordAuthentication no\n")
    f = ids(scanner.check_sshd(str(fake_root)))
    assert "SSHD-PERMITROOTLOGIN" not in f and "SSHD-PASSWORDAUTHENTICATION" not in f


def test_permissions(fake_root):
    f = {x.id: x for x in scanner.check_permissions(str(fake_root))}
    assert f["PERM-/etc/shadow"].severity == "CRITICAL"
    assert "PERM-/etc/passwd" not in f
    assert "KEY-/home/alice/.ssh/id_ed25519" in f
    assert not any(i.endswith(".pub") for i in f)
    assert "AUTHKEYS-/home/alice/.ssh/authorized_keys" in f


def test_firewall(fake_root):
    assert ids(scanner.check_firewall(str(fake_root), is_root=False)) == {"FIREWALL-OFF"}
    (fake_root / "etc/ufw").mkdir()
    (fake_root / "etc/ufw/ufw.conf").write_text("ENABLED=yes\n")
    assert scanner.check_firewall(str(fake_root), is_root=False) == []


def test_version_logic():
    assert version_cmp("8.9p1", "9.8p1") < 0
    assert version_cmp("1.9.5", "1.9.5p2") < 0
    assert version_cmp("9.8p1", "9.8p1") == 0
    assert version_in_ranges("8.9p1", [{"min": "8.5p1", "max_exclusive": "9.8p1"}])
    assert not version_in_ranges("9.9p1", [{"min": "8.5p1", "max_exclusive": "9.8p1"}])


def test_banner_rules_with_fake_banners():
    ls = [scanner.Listener("tcp", "0.0.0.0", 22), scanner.Listener("tcp", "0.0.0.0", 21)]
    banners = {22: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", 21: "220 (vsFTPd 2.3.4)"}
    f = ids(scanner.check_banners(ls, banners.get))
    assert {"CVE-2024-6387-22", "CVE-2011-2523-21"} <= f
    assert not scanner.check_banners(ls, {22: "SSH-2.0-OpenSSH_10.0p2"}.get)


def test_real_banner_grab_on_loopback():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        c.sendall(b"SSH-2.0-OpenSSH_8.6p1\r\n")
        c.close()

    threading.Thread(target=serve, daemon=True).start()
    assert scanner.grab_banner(port).startswith("SSH-2.0-OpenSSH_8.6p1")
    srv.close()
    assert scanner.grab_banner(80, host="8.8.8.8") == ""  # never reaches off-box


def test_component_rules_with_fake_runner():
    class P:
        stdout = "Sudo version 1.8.31\n"
        stderr = ""
    f = scanner.check_components(runner=lambda *a, **k: P(), which=lambda c: c == "sudo")
    assert ids(f) == {"CVE-2021-3156"}


def test_full_scan_is_offline_and_sorted(fake_root):
    r = scanner.scan(root=str(fake_root), use_vulnhunter=False, grab_banners=False)
    assert r.engine == "local"
    assert r.overall == "CRITICAL"
    order = ["CRITICAL", "ACTION NEEDED", "WARNING", "OK"]
    ranks = [order.index(f.severity) for f in r.findings]
    assert ranks == sorted(ranks)
