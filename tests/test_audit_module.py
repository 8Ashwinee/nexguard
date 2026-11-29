import json

from nexguard import db
from nexguard.modules import audit


def test_audit_collect_and_summary(env):
    s_idle = audit.summary()
    assert s_idle["status"] == "idle" and s_idle["slug"] == "audit"

    sample = {
        "score": 68,
        "grade": "C",
        "ts": "2026-11-30 01:00:00",
        "findings": [
            {"severity": "high", "title": "f1"},
            {"severity": "low", "title": "f2"},
        ],
    }
    db.set_setting("audit.last", json.dumps(sample))
    data = audit.collect()
    assert data["counts"] == {"high": 1, "low": 1}
    s_warn = audit.summary()
    assert s_warn["status"] == "warn" and "68" in s_warn["headline"]
