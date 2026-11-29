from nexguard import db


def test_settings_crud_and_events(env):
    assert db.get_setting("missing.key") is None
    assert db.get_setting("missing.key", "fallback") == "fallback"

    db.set_setting("site.name", "web-01")
    assert db.get_setting("site.name") == "web-01"
    db.set_setting("site.name", "web-02")
    assert db.get_setting("site.name") == "web-02"

    db.delete_setting("site.name")
    assert db.get_setting("site.name") is None

    db.log_event("audit", "info", "baseline ok")
    with db.session() as conn:
        row = conn.execute(
            "SELECT module, level, message FROM events WHERE module = ?", ("audit",)
        ).fetchone()
    assert tuple(row) == ("audit", "info", "baseline ok")
