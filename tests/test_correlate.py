from defensive_ai.agent import simulated_signals
from defensive_ai.correlate import correlate, signals_from_auth_log


def test_multi_vector_correlation_and_priority():
    inc = correlate(simulated_signals())
    assert len(inc) == 2
    top, low = inc
    assert top["id"] == "INC-001" and top["severity"] == "CRITICAL" and top["multi_vector"]
    assert {"T1046", "T1110", "T1078", "T1003", "T1071", "T1041"} <= set(top["techniques"])
    assert top["attackers"] == ["198.51.100.23"]
    assert top["c2_destinations"] == ["203.0.113.50"]
    assert top["compromised_users"] == ["backup"]
    assert "Exfiltration" in top["tactics"]
    assert low["severity"] == "WARNING" and low["attackers"] == ["198.51.100.77"]


def test_time_window_splits_unrelated_activity():
    s = [{"type": "port_scan", "src": "10.0.0.9", "target": "10.0.0.1", "time": "2026-11-23T10:00:00Z"},
         {"type": "ssh_failed_login", "src": "10.0.0.9", "target": "10.0.0.1", "time": "2026-11-23T15:00:00Z"}]
    assert len(correlate(s, window_minutes=30)) == 2
    assert len(correlate(s, window_minutes=600)) == 1


AUTH = "\n".join(
    [f"2026-11-23T18:00:{i:02d}.000000-05:00 box sshd[1]: Failed password for root from 198.51.100.5 port 22 ssh2" for i in range(8)]
    + ["2026-11-23T18:01:00.000000-05:00 box sshd[1]: Accepted password for root from 198.51.100.5 port 22 ssh2"]
    + [f"Nov 23 18:02:{i:02d} box sshd[2]: Invalid user u{i} from 198.51.100.6 port 22" for i in range(6)]
    + ["Nov 23 18:03:00 box sshd[3]: Failed password for bob from 192.168.1.4 port 22 ssh2"])


def test_auth_log_parsing():
    sig = signals_from_auth_log(AUTH, host="box", year=2026)
    types = {(s["type"], s["src"]) for s in sig}
    assert ("ssh_failed_login", "198.51.100.5") in types
    assert ("login_success_after_failures", "198.51.100.5") in types
    assert ("password_spray", "198.51.100.6") in types
    assert not any(s["src"] == "192.168.1.4" for s in sig)  # one failure is normal
