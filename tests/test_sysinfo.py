from nexguard import sysinfo


def test_human_bytes_and_uptime():
    assert sysinfo.human_bytes(512) == "512 B"
    assert sysinfo.human_bytes(1536) == "1.5 KB"
    assert sysinfo.human_bytes(2 * 1024**3) == "2.0 GB"
    assert sysinfo.human_uptime(3660) == "1 sa 1 dk"
    assert sysinfo.human_uptime(90060) == "1 g 1 sa 1 dk"


def test_snapshot_returns_expected_fields(monkeypatch):
    monkeypatch.setattr(sysinfo, "_meminfo", lambda: {"MemTotal": 4096, "MemAvailable": 1024})
    snap = sysinfo.snapshot()
    assert snap["mem_total"] == 4096
    assert snap["mem_used"] == 3072
    assert snap["cpus"] >= 1
    assert len(snap["load"]) == 3
    assert snap["disk_total"] >= snap["disk_used"] >= 0
