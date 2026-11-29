import os
from collections import namedtuple
from pathlib import Path

import pytest

from nexguard import sysinfo

DiskUsage = namedtuple("DiskUsage", "total used free")


@pytest.fixture()
def fake_proc(monkeypatch):
    """Patch Path.read_text for /proc files only; everything else is untouched."""
    files = {}
    orig = Path.read_text

    def fake_read_text(self, *a, **kw):
        if str(self) in files:
            return files[str(self)]
        return orig(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", fake_read_text)
    monkeypatch.setattr(sysinfo.shutil, "disk_usage", lambda _p: DiskUsage(10_000, 2_500, 7_500))
    monkeypatch.setattr(os, "getloadavg", lambda: (1.0, 2.0, 3.0))
    monkeypatch.setattr(os, "cpu_count", lambda: 8)
    monkeypatch.setattr(sysinfo.platform, "node", lambda: "host")
    monkeypatch.setattr(sysinfo.platform, "release", lambda: "6.1")
    return files


def test_meminfo_parses_kb_to_bytes(fake_proc):
    fake_proc["/proc/meminfo"] = (
        "MemTotal:       16384 kB\n"
        "MemFree:         1024 kB\n"
        "MemAvailable:    8192 kB\n"
        "HugePages_Total:       0\n"
    )
    mem = sysinfo._meminfo()
    assert mem["MemTotal"] == 16384 * 1024
    assert mem["MemAvailable"] == 8192 * 1024
    assert mem["HugePages_Total"] == 0  # no unit suffix still parses


def test_meminfo_malformed_line_raises(fake_proc):
    fake_proc["/proc/meminfo"] = "MemTotal:\n"
    with pytest.raises(IndexError):
        sysinfo._meminfo()


def test_snapshot_uses_proc_values(fake_proc):
    fake_proc["/proc/meminfo"] = "MemTotal: 4096 kB\nMemAvailable: 1024 kB\n"
    fake_proc["/proc/uptime"] = "90061.99 5.00\n"
    snap = sysinfo.snapshot()
    assert snap["mem_total"] == 4096 * 1024
    assert snap["mem_used"] == 3072 * 1024
    assert snap["uptime_seconds"] == 90061
    assert snap["load"] == (1.0, 2.0, 3.0)
    assert snap["cpus"] == 8
    assert (snap["disk_total"], snap["disk_used"]) == (10_000, 2_500)
    assert (snap["hostname"], snap["kernel"]) == ("host", "6.1")


def test_snapshot_missing_memory_keys_default_to_zero(fake_proc):
    fake_proc["/proc/meminfo"] = "Buffers: 1 kB\n"
    fake_proc["/proc/uptime"] = "1.0 1.0\n"
    snap = sysinfo.snapshot()
    assert snap["mem_total"] == 0 and snap["mem_used"] == 0


def test_snapshot_cpu_count_none_falls_back_to_one(fake_proc, monkeypatch):
    fake_proc["/proc/meminfo"] = "MemTotal: 1 kB\nMemAvailable: 1 kB\n"
    fake_proc["/proc/uptime"] = "1.0 1.0\n"
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    assert sysinfo.snapshot()["cpus"] == 1


def test_snapshot_rounds_load(fake_proc, monkeypatch):
    fake_proc["/proc/meminfo"] = "MemTotal: 1 kB\nMemAvailable: 1 kB\n"
    fake_proc["/proc/uptime"] = "1.0 1.0\n"
    monkeypatch.setattr(os, "getloadavg", lambda: (0.004, 0.126, 12.3456))
    assert sysinfo.snapshot()["load"] == (0.0, 0.13, 12.35)


@pytest.mark.parametrize(("n", "expected"), [
    (0, "0 B"), (1, "1 B"), (1023, "1023 B"), (1024, "1.0 KB"),
    (1024 ** 2 - 1, "1024.0 KB"), (1024 ** 3, "1.0 GB"),
    (1024 ** 4, "1.0 TB"), (5000 * 1024 ** 4, "5000.0 TB"),
])
def test_human_bytes_boundaries(n, expected):
    assert sysinfo.human_bytes(n) == expected


@pytest.mark.parametrize(("secs", "expected"), [
    (0, "0 sa 0 dk"), (59, "0 sa 0 dk"), (60, "0 sa 1 dk"), (3599, "0 sa 59 dk"),
    (86399, "23 sa 59 dk"), (86400, "1 g 0 sa 0 dk"), (90061, "1 g 1 sa 1 dk"),
    (400 * 86400, "400 g 0 sa 0 dk"),
])
def test_human_uptime_boundaries(secs, expected):
    assert sysinfo.human_uptime(secs) == expected
