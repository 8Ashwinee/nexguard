import json
import os
import urllib.error
from collections import namedtuple
from pathlib import Path

import pytest
from markupsafe import Markup

from nexguard import charts, db, notify, sysinfo

VALID_TOKEN = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123"


# --- notify ------------------------------------------------------------------

@pytest.mark.parametrize(
    ("token", "chat", "hook"),
    [
        ("", "", ""),
        (VALID_TOKEN, "-100987654321", ""),
        (VALID_TOKEN, "@nexguard_alerts", "https://hooks.example.invalid/abc"),
        ("", "", "http://127.0.0.1:9000/hook"),
    ],
)
def test_notify_validate_accepts_valid_inputs(token, chat, hook):
    assert notify.validate(token, chat, hook) is None


@pytest.mark.parametrize(
    ("token", "chat", "hook"),
    [
        ("short:token", "42", ""),
        ("abcde:ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123", "42", ""),
        (VALID_TOKEN, "not_a_chat", ""),
        (VALID_TOKEN, "@ab", ""),
        ("", "", "ftp://example.invalid/hook"),
        ("", "", "javascript:alert(1)"),
        ("", "", "https://bad url/hook"),
    ],
)
def test_notify_validate_rejects_invalid_inputs(token, chat, hook):
    err = notify.validate(token, chat, hook)
    assert isinstance(err, str) and len(err) > 0


def test_notify_status_partial_and_complete(env):
    assert notify.status() == {"telegram": False, "webhook": False, "any": False}

    db.set_setting("notify.telegram_token", VALID_TOKEN)
    assert notify.status() == {"telegram": False, "webhook": False, "any": False}

    db.set_setting("notify.webhook_url", "https://hooks.example.invalid/x")
    assert notify.status() == {"telegram": False, "webhook": True, "any": True}

    db.set_setting("notify.telegram_chat", "-10012345")
    assert notify.status() == {"telegram": True, "webhook": True, "any": True}


def test_notify_send_offline_dispatch_and_partial_failure(env, monkeypatch):
    # Unconfigured -> empty results, no network calls
    called = []
    monkeypatch.setattr(notify, "_post", lambda url, payload: called.append((url, payload)))
    assert notify.send("no-op") == []
    assert called == []

    db.set_setting("notify.telegram_token", VALID_TOKEN)
    db.set_setting("notify.telegram_chat", "-10012345")
    db.set_setting("notify.webhook_url", "https://hooks.example.invalid/hook")

    # Both channels succeed
    res = notify.send("saldırı uyarısı")
    assert res == [("telegram", True, ""), ("webhook", True, "")]
    assert called == [
        (f"https://api.telegram.org/bot{VALID_TOKEN}/sendMessage",
         {"chat_id": "-10012345", "text": "saldırı uyarısı"}),
        ("https://hooks.example.invalid/hook",
         {"text": "saldırı uyarısı", "content": "saldırı uyarısı", "source": "nexguard"}),
    ]

    # Partial failure: webhook HTTP error does not suppress telegram success
    def partial_fail(url, _payload):
        if "hooks.example.invalid" in url:
            raise urllib.error.HTTPError(url, 502, "Bad Gateway", {}, None)

    monkeypatch.setattr(notify, "_post", partial_fail)
    assert notify.send("ikinci") == [("telegram", True, ""), ("webhook", False, "HTTP 502")]


def test_notify_post_builds_json_request_offline(monkeypatch):
    seen = {}

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def read(self, n=-1):
            seen["read_limit"] = n
            return b'{"ok":true}'

    def fake_urlopen(req, timeout=None):
        seen["url"] = req.full_url
        seen["timeout"] = timeout
        seen["content_type"] = req.headers.get("Content-type")
        seen["body"] = json.loads(req.data.decode())
        return FakeResp()

    monkeypatch.setattr(notify.urllib.request, "urlopen", fake_urlopen)
    notify._post("https://hooks.example.invalid/ingest", {"text": "merhaba"})

    assert seen == {
        "url": "https://hooks.example.invalid/ingest",
        "timeout": 10,
        "content_type": "application/json",
        "body": {"text": "merhaba"},
        "read_limit": 1024,
    }


# --- charts ------------------------------------------------------------------

@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (-5, 1.0),
        (0, 1.0),
        (0.4, 1.0),
        (1.2, 2.0),
        (2.3, 2.5),
        (4.8, 5.0),
        (7.5, 10.0),
        (1250, 2000.0),
    ],
)
def test_charts_nice_max(raw, expected):
    assert charts._nice_max(raw) == expected


@pytest.mark.parametrize(
    ("val", "expected"),
    [
        (0, "0"),
        (3.46, "3.5"),
        (5.0, "5"),
        (42.7, "43"),
        (1000, "1k"),
        (1550, "1.6k"),
        (2_000_000, "2M"),
        (2_500_000, "2.5M"),
    ],
)
def test_charts_fmt(val, expected):
    assert charts._fmt(val) == expected


def test_line_chart_empty_zero_and_escaping():
    for few in ([], [42.0]):
        out = charts.line_chart(few)
        assert isinstance(out, Markup)
        assert 'class="chart-empty"' in out

    # All-zero series stays safe (no ZeroDivisionError) and escapes unit
    zero_svg = charts.line_chart([0.0, 0.0, 0.0], unit="<script>xss</script>", step_seconds=10)
    assert "<script>" not in zero_svg
    assert "&lt;script&gt;xss&lt;/script&gt;" in zero_svg
    assert "-20 sn" in zero_svg and "şimdi" in zero_svg
    assert 'style="' not in zero_svg


def test_line_chart_thresholds_and_spark_mode():
    # Threshold within 3*peak stretches ymax and appears; huge threshold (>3*peak & >ymax) is omitted
    svg = charts.line_chart([10, 20, 30], unit="pps", warn=40, attack=500, step_seconds=30)
    assert "-1 dk" in svg
    assert 'class="thr uyarı"' in svg and "uyarı eşiği" in svg
    assert 'class="thr saldırı"' not in svg
    assert "30 pps" in svg

    spark = charts.line_chart([10, 20, 30], warn=25, spark=True)
    assert 'class="chart spark"' in spark
    assert 'class="thr uyarı"' in spark
    assert "uyarı eşiği" not in spark
    assert 'class="grid"' not in spark
    assert 'class="dot' not in spark


def test_donut_clamps_bounds_and_escapes_text():
    low = charts.donut(-20, center="<A>", sub="alt & üst", state="warn", size=96)
    assert isinstance(low, Markup)
    assert 'width="96" height="96"' in low
    assert 'class="donut warn"' in low
    assert 'stroke-dasharray="0.0 ' in low
    assert "&lt;A&gt;" in low and "alt &amp; üst" in low
    assert 'class="ds"' in low

    high = charts.donut(180, center="100%")
    full_c = round(2 * 3.14159265 * 52, 1)
    assert f'stroke-dasharray="{full_c} {full_c}"' in high
    assert 'class="ds"' not in high


def test_bars_empty_zero_and_escaping():
    assert charts.bars([]) == Markup("")

    zero_bars = charts.bars([("A & B", 0, "c1"), ("C", 0, 'x"bad')])
    assert isinstance(zero_bars, Markup)
    assert "A &amp; B" in zero_bars
    assert 'class="bf x&#34;bad"' in zero_bars
    assert 'width="3.0"' in zero_bars
    assert 'style="' not in zero_bars


# --- sysinfo -----------------------------------------------------------------

@pytest.mark.parametrize(
    ("num", "expected"),
    [
        (0, "0 B"),
        (512, "512 B"),
        (1536, "1.5 KB"),
        (5 * 1024 * 1024, "5.0 MB"),
        (3 * 1024 ** 3, "3.0 GB"),
        (2 * 1024 ** 4, "2.0 TB"),
    ],
)
def test_sysinfo_human_bytes(num, expected):
    assert sysinfo.human_bytes(num) == expected


def test_sysinfo_human_uptime():
    assert sysinfo.human_uptime(3 * 3600 + 5 * 60 + 40) == "3 sa 5 dk"
    assert sysinfo.human_uptime(2 * 86400 + 4 * 3600 + 1 * 60) == "2 g 4 sa 1 dk"


def test_sysinfo_snapshot_offline(monkeypatch):
    orig_read_text = Path.read_text

    def fake_read_text(self, *args, **kwargs):
        if str(self) == "/proc/meminfo":
            return "MemTotal:        2048 kB\nMemAvailable:     512 kB\n"
        if str(self) == "/proc/uptime":
            return "3661.75 1200.00\n"
        return orig_read_text(self, *args, **kwargs)

    DiskUsage = namedtuple("DiskUsage", "total used free")
    monkeypatch.setattr(Path, "read_text", fake_read_text)
    monkeypatch.setattr(sysinfo.shutil, "disk_usage", lambda _p: DiskUsage(1000, 400, 600))
    monkeypatch.setattr(os, "getloadavg", lambda: (0.123, 0.456, 0.789))
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    monkeypatch.setattr(sysinfo.platform, "node", lambda: "nex-node")
    monkeypatch.setattr(sysinfo.platform, "release", lambda: "6.8.0-test")

    snap = sysinfo.snapshot()
    assert snap == {
        "hostname": "nex-node",
        "kernel": "6.8.0-test",
        "uptime_seconds": 3661,
        "load": (0.12, 0.46, 0.79),
        "cpus": 1,
        "mem_total": 2048 * 1024,
        "mem_used": 1536 * 1024,
        "disk_total": 1000,
        "disk_used": 400,
    }
