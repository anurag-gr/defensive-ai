import os
from pathlib import Path

import pytest

HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _line(i, addr_hex, port, state):
    return f"   {i}: {addr_hex}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1{i} 1\n"


@pytest.fixture
def fake_root(tmp_path: Path) -> Path:
    """A fake filesystem with risky settings, used instead of the real machine."""
    root = tmp_path / "root"
    (root / "proc/net").mkdir(parents=True)
    tcp = HDR + _line(0, "00000000", 23, "0A") + _line(1, "0100007F", 6379, "0A") + _line(2, "00000000", 2375, "0A") \
        + _line(3, "00000000", 8443, "0A") + _line(4, "00000000", 4444, "01")
    (root / "proc/net/tcp").write_text(tcp)
    (root / "proc/net/tcp6").write_text(HDR + "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0 0 0 0 0 1 1\n")
    (root / "proc/net/udp").write_text(HDR + _line(0, "00000000", 161, "07"))
    (root / "etc/ssh").mkdir(parents=True)
    (root / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\nX11Forwarding yes\nMaxAuthTries 6\n")
    (root / "etc/shadow").write_text("root:*:1::::::\n")
    os.chmod(root / "etc/shadow", 0o644)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    os.chmod(root / "etc/passwd", 0o644)
    (root / "home/alice/.ssh").mkdir(parents=True)
    (root / "home/alice/.ssh/id_ed25519").write_text("PRIVATE")
    os.chmod(root / "home/alice/.ssh/id_ed25519", 0o644)
    (root / "home/alice/.ssh/id_ed25519.pub").write_text("PUBLIC")
    (root / "home/alice/.ssh/authorized_keys").write_text("ssh-ed25519 AAA")
    os.chmod(root / "home/alice/.ssh/authorized_keys", 0o666)
    return root


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ("VULNHUNTER_URL", "VULNHUNTER_CMD", "VULNHUNTER_RESULTS_DIR", "DEFENSIVE_AI_PLAYBOOKS", "DEFENSIVE_AI_ALLOWLIST"):
        monkeypatch.delenv(k, raising=False)


VH_README = """# VulnHunter Results

**Findings Summary**: 1 High+, 1 High

| ID | Title | CWE | Severity | Exploit Test | Status |
|----|-------|-----|----------|--------------|--------|
| VULN-001 | SQL injection in /login | CWE-89 | High+ | PASS | Confirmed |
| [VULN-002](poc/VULN-002_path.md) | Path traversal in /files | CWE-22 | High | PASS | Confirmed |
"""


@pytest.fixture
def vh_results(tmp_path: Path) -> Path:
    d = tmp_path / "svc_VULNHUNT_RESULTS_20261123"
    d.mkdir()
    (d / "README.md").write_text(VH_README)
    return d
