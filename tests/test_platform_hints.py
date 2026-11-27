"""Fix text must follow evidence: container -> rebuild image, distro banner -> that package manager, else generic."""
import json

from defensive_ai import platform_hints as ph
from defensive_ai import scanner
from defensive_ai.common import version_in_ranges, local_vulns
from defensive_ai.mitigate import commands_for, run_actions


def _rule(rid):
    return next(r for r in local_vulns()["banner_rules"] if r["id"] == rid)


# ---- CVE-2018-15473 range (NVD: "OpenSSH through 7.7", versionEndIncluding 7.7) -------------------

def test_cve_2018_15473_covers_through_7_7():
    rng = _rule("CVE-2018-15473")["affected"]
    for v in ("7.7", "7.7p1", "7.6p1", "6.6.1p1", "5.3"):
        assert version_in_ranges(v, rng), v
    for v in ("7.8", "7.8p1", "7.9p1", "9.7"):
        assert not version_in_ranges(v, rng), v


def test_openssh_7_7_banner_is_flagged():
    ls = [scanner.Listener("tcp", "127.0.0.1", 2223)]
    f = {x.id: x for x in scanner.check_banners(ls, {2223: "SSH-2.0-OpenSSH_7.7"}.get)}
    assert "CVE-2018-15473-2223" in f
    assert "CVE-2024-6387-2223" not in f  # 7.7 is between the two regreSSHion ranges


def test_openssh_9_7_still_flags_regresshion_only():
    ls = [scanner.Listener("tcp", "127.0.0.1", 2222)]
    got = {x.id for x in scanner.check_banners(ls, {2222: "SSH-2.0-OpenSSH_9.7"}.get)}
    assert got == {"CVE-2024-6387-2222", "CVE-2025-26466-2222"}  # 9.7 is in both NVD ranges


# ---- evidence parsing -------------------------------------------------------------------------

def test_distro_from_banner():
    assert ph.distro_from_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")["manager"] == "apt"
    assert ph.distro_from_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")["distro"] == "Ubuntu"
    assert ph.distro_from_banner("SSH-2.0-OpenSSH_9.7") is None  # Alpine/upstream builds carry no tag


def test_os_release(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text('ID=alpine\nPRETTY_NAME="Alpine Linux v3.20"\n')
    assert ph.distro_from_os_release(str(tmp_path))["manager"] == "apk"
    (tmp_path / "etc/os-release").write_text('ID=linuxmint\nID_LIKE="ubuntu debian"\n')
    assert ph.distro_from_os_release(str(tmp_path))["manager"] == "apt"
    (tmp_path / "etc/os-release").write_text('ID=arch\n')
    assert ph.distro_from_os_release(str(tmp_path)) is None


def test_docker_proxy_cmdline(tmp_path):
    p = tmp_path / "proc/4242"
    p.mkdir(parents=True)
    argv = ["/usr/bin/docker-proxy", "-proto", "tcp", "-host-ip", "127.0.0.1", "-host-port", "2222",
            "-container-ip", "172.17.0.2", "-container-port", "2222"]
    (p / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (tmp_path / "proc/1").mkdir()
    (tmp_path / "proc/1/cmdline").write_bytes(b"/sbin/init\0")
    got = ph.docker_proxy_ports(str(tmp_path / "proc"))
    assert got == {2222: {"source": "docker-proxy", "container_ip": "172.17.0.2", "container_port": "2222"}}


class _P:
    def __init__(self, out, rc=0):
        self.stdout, self.stderr, self.returncode = out, "", rc


def test_docker_ps_parsing_and_local_only():
    line = json.dumps({"Names": "dai-vuln-target", "Image": "linuxserver/openssh-server:version-9.7_p1-r3",
                       "Ports": "127.0.0.1:2222->2222/tcp, 0.0.0.0:8080->80/tcp, :::8080->80/tcp"})
    calls = []

    def runner(cmd, **kw):
        calls.append(kw["env"]["DOCKER_HOST"])
        return _P(line + "\n")

    got = ph.docker_ps_ports(runner, which=lambda c: True, env={})
    assert got[2222]["container"] == "dai-vuln-target" and got[8080]["container_port"] == "80"
    assert calls == ["unix:///var/run/docker.sock"]  # pinned to the local socket, not a remote context
    assert ph.docker_ps_ports(runner, which=lambda c: True, env={"DOCKER_HOST": "tcp://127.0.0.1:2375"})
    # a remote daemon is never contacted
    assert ph.docker_ps_ports(runner, which=lambda c: True, env={"DOCKER_HOST": "tcp://203.0.113.9:2375"}) == {}
    assert ph.docker_ps_ports(runner, which=lambda c: True, env={"DOCKER_HOST": "ssh://user@host"}) == {}
    assert ph.docker_ps_ports(runner, which=lambda c: False, env={}) == {}
    assert ph.docker_ps_ports(lambda *a, **k: _P("", 1), which=lambda c: True, env={}) == {}


# ---- fix text and commands --------------------------------------------------------------------

CONTAINERS = {2222: {"source": "docker ps", "container": "dai-vuln-target",
                     "image": "linuxserver/openssh-server:version-9.7_p1-r3", "container_port": "2222"}}


def test_container_fix_never_says_apt():
    ls = [scanner.Listener("tcp", "127.0.0.1", 2222)]
    f = scanner.check_banners(ls, {2222: "SSH-2.0-OpenSSH_9.7"}.get, containers_fn=lambda: CONTAINERS)[0]
    assert "apt" not in f.what_to_do and "rebuild or pull a patched image" in f.what_to_do
    assert "dai-vuln-target" in f.what_to_do
    assert f.action["platform"]["kind"] == "container"
    rec = run_actions([dict(f.action)], backend="iptables", is_root=False)[0]
    assert not any("apt" in c for c in rec["commands"])
    assert "dai-vuln-target" in rec["explain"]


def test_container_wins_over_distro_banner():
    plan = ph.fix_plan("OpenSSH", port=2222, banner="SSH-2.0-OpenSSH_9.2p1 Debian-2", containers=CONTAINERS)
    assert plan["kind"] == "container" and plan["command"] is None


def test_debian_banner_gets_apt_with_real_package_name():
    ls = [scanner.Listener("tcp", "0.0.0.0", 22)]
    f = scanner.check_banners(ls, {22: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2"}.get, containers_fn=lambda: {})[0]
    assert "apt-get install --only-upgrade openssh-server" in f.what_to_do
    assert commands_for(f.action, "iptables") == [["apt-get", "install", "--only-upgrade", "openssh-server"]]


def test_no_evidence_gives_generic_text():
    ls = [scanner.Listener("tcp", "127.0.0.1", 2222)]
    f = scanner.check_banners(ls, {2222: "SSH-2.0-OpenSSH_9.7"}.get, containers_fn=lambda: {})[0]
    assert f.action["platform"]["kind"] == "unknown"
    assert "apt" not in f.what_to_do and "patched image" in f.what_to_do
    cmds = commands_for(f.action, "iptables")
    assert cmds[0][0].startswith("#")  # a hint for a person, not a command to run


def test_container_lookup_only_runs_when_a_rule_matches():
    calls = []
    ls = [scanner.Listener("tcp", "127.0.0.1", 2222)]
    scanner.check_banners(ls, {2222: "SSH-2.0-OpenSSH_10.0p2"}.get, containers_fn=lambda: calls.append(1) or {})
    assert calls == []


def test_component_fix_uses_os_release(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text("ID=alpine\n")

    f = scanner.check_components(runner=lambda *a, **k: _P("Sudo version 1.8.31\n"), which=lambda c: c == "sudo",
                                 root=str(tmp_path))[0]
    assert "apk upgrade sudo" in f.what_to_do and "apt" not in f.what_to_do


def test_legacy_action_without_platform_is_generic():
    cmds = commands_for({"type": "update_package", "package": "OpenSSH"}, "iptables")
    assert "apt-get" not in " ".join(cmds[0])


def test_cve_2024_6387_bounds_match_qualys():
    # https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt
    rng = _rule("CVE-2024-6387")["affected"]
    for v in ("8.5p1", "8.9p1", "9.6p1", "9.7", "9.7p1", "4.3p2", "3.9p1"):
        assert version_in_ranges(v, rng), v
    for v in ("9.8", "9.8p1", "9.9p1", "10.0p2", "8.4p1", "7.7", "7.7p1", "4.4", "4.4p1", "6.6.1p1"):
        assert not version_in_ranges(v, rng), v


def test_new_openssh_rule_ranges_match_nvd():
    # NVD cpe ranges: CVE-2023-48795 < 9.6; CVE-2021-41617 6.2 to < 8.8; CVE-2025-26466 9.5p1 through 9.9p1
    cases = {"CVE-2023-48795": (("9.5p1", "8.9p1", "7.7"), ("9.6", "9.6p1", "9.9p1")),
             "CVE-2021-41617": (("6.2", "8.2p1", "8.7p1"), ("6.1p1", "8.8", "8.9p1")),
             "CVE-2025-26466": (("9.5p1", "9.6p1", "9.9p1"), ("9.5", "9.4p1", "9.9p2", "10.0p2"))}
    for cve, (inside, outside) in cases.items():
        rng = _rule(cve)["affected"]
        assert all(version_in_ranges(v, rng) for v in inside), cve
        assert not any(version_in_ranges(v, rng) for v in outside), cve
