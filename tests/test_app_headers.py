from nexguard import app as app_mod


def test_group_events_merges_consecutive_digits():
    rows = [
        {"ts": "2026-11-30 01:00:00", "module": "tuzak", "level": "warning", "message": "10 deneme"},
        {"ts": "2026-11-30 01:01:00", "module": "tuzak", "level": "warning", "message": "25 deneme"},
        {"ts": "2026-11-30 01:02:00", "module": "ddos", "level": "info", "message": "normal"},
    ]
    grouped = app_mod.group_events(rows, limit=8)
    assert len(grouped) == 2
    assert grouped[0]["count"] == 2 and grouped[1]["count"] == 1


def test_security_headers_and_unauthenticated_redirect(env):
    client, _ = env
    login = client.get("/login")
    assert login.status_code == 200
    assert login.headers["X-Frame-Options"] == "DENY"
    assert login.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in login.headers["Content-Security-Policy"]

    root = client.get("/")
    assert root.status_code in (302, 303, 307)
    assert "/login" in root.headers["location"]
