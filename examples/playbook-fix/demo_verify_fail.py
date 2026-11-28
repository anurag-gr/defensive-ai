"""Demo helper: apply a Redis bind fix with a forced verify failure, then
prove rollback restored a byte-identical original. Runs against a temp tree
inside the demo container (does not touch the live services).
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from defensive_ai.mitigate import run_actions


def main() -> int:
    original = b"bind 0.0.0.0\n# keep this comment exactly\nport 6379\n"
    with tempfile.TemporaryDirectory(prefix="dai-verify-fail-") as td:
        root = Path(td)
        conf = root / "etc/redis/redis.conf"
        conf.parent.mkdir(parents=True)
        conf.write_bytes(original)
        before = conf.read_bytes()
        assert before == original

        def always_present(_root, _ids):
            return [{"id": "REDIS-BIND-OPEN", "severity": "CRITICAL"}]

        report = {}
        res = run_actions(
            [{"type": "bind_loopback", "service": "redis", "path": "/etc/redis/redis.conf",
              "finding_ids": ["REDIS-BIND-OPEN"]}],
            apply=True, is_root=True, root=str(root), backend="ufw",
            verify_fn=always_present, verify_report=report)
        after = conf.read_bytes()
        print("status:", res[0]["status"])
        print("rolled_back:", report.get("rolled_back"))
        print("original_sha256_length:", len(original), "bytes")
        print("restored_byte_identical:", after == original)
        if after != original:
            print("MISMATCH: rollback did not restore the original file", file=sys.stderr)
            return 1
        print("ok: verify failed, rollback restored a byte-identical original")
        return 0


if __name__ == "__main__":
    # root apply on a temp tree is not the live host
    sys.exit(main())
