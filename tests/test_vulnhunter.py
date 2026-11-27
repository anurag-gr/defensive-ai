import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from defensive_ai import scanner
from defensive_ai.scanner import VulnHunterConnector, parse_vulnhunt_readme


def test_parse_readme_table(vh_results):
    rows = parse_vulnhunt_readme((vh_results / "README.md").read_text())
    assert [r["id"] for r in rows] == ["VULN-001", "VULN-002"]
    assert rows[0]["cwe"] == "CWE-89" and rows[0]["severity"] == "High+"


def test_results_dir_import(vh_results):
    st = VulnHunterConnector(results_dir=str(vh_results)).run()
    assert st.available and st.mode == "results-dir"
    sev = {f.id: f.severity for f in st.findings}
    # code_pattern findings are capped at WARNING; VulnHunter's own severity is kept as rule_severity
    assert sev == {"VULN-001": "WARNING", "VULN-002": "WARNING"}
    assert {f.id: f.details.get("rule_severity") for f in st.findings} == {"VULN-001": "CRITICAL",
                                                                            "VULN-002": "ACTION NEEDED"}
    assert all(f.source == "vulnhunter" for f in st.findings)


def test_autodetect_results_in_target(vh_results):
    st = VulnHunterConnector().run(target=str(vh_results.parent))
    assert st.available and len(st.findings) == 2


def test_bridge_url_on_loopback():
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = json.dumps({"findings": [{"id": "VULN-009", "title": "SSRF", "cwe": "CWE-918",
                                            "severity": "Medium", "target": body["target"]}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        st = VulnHunterConnector(url=f"http://127.0.0.1:{srv.server_port}").run("/src")
    finally:
        srv.shutdown()
    assert st.mode == "bridge-url" and st.findings[0].severity == "WARNING"


def test_remote_url_refused_and_falls_back():
    st = VulnHunterConnector(url="https://vulnhunter.example.com").run()
    assert not st.available and "built-in scanner" in st.message


def test_unreachable_bridge_falls_back():
    st = VulnHunterConnector(url="http://127.0.0.1:9", timeout=1).run()
    assert not st.available


def test_command_mode(tmp_path):
    script = tmp_path / "vh.py"
    script.write_text("import json,sys; print(json.dumps({'findings':[{'id':'VULN-1','title':'XSS','severity':'Low'}]}))")
    st = VulnHunterConnector(cmd=f"{sys.executable} {script}").run(".")
    assert st.mode == "command" and st.findings[0].severity == "OK"


def test_scan_merges_vulnhunter_and_local(fake_root, vh_results):
    r = scanner.scan(root=str(fake_root), grab_banners=False, connector=VulnHunterConnector(results_dir=str(vh_results)))
    assert r.engine == "vulnhunter+local"
    srcs = {f.source for f in r.findings}
    assert srcs == {"local", "vulnhunter"}


def test_scan_without_vulnhunter_uses_local(fake_root):
    r = scanner.scan(root=str(fake_root), grab_banners=False)
    assert r.engine == "local" and "built-in" in r.engine_message
