import sqlite3
import stat

import pytest

from nexguard import config, db


@pytest.fixture()
def dbenv(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "data" / "t.db")
    return tmp_path


def _tables():
    with db.session() as conn:
        return {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def test_connect_creates_private_data_dir_and_enables_pragmas(dbenv):
    conn = db.connect()
    try:
        assert (dbenv / "data").is_dir()
        assert stat.S_IMODE((dbenv / "data").stat().st_mode) == 0o700
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.row_factory is sqlite3.Row
    finally:
        conn.close()


def test_init_creates_schema_and_is_idempotent(dbenv):
    db.init()
    assert {"users", "events", "attacks", "settings"} <= _tables()
    db.set_setting("k", "v")
    db.init()  # must not drop data
    assert db.get_setting("k") == "v"


def test_settings_crud(dbenv):
    db.init()
    assert db.get_setting("missing") is None
    assert db.get_setting("missing", "dflt") == "dflt"
    db.set_setting("a", "1")
    assert db.get_setting("a") == "1"
    db.set_setting("a", "2")  # upsert overwrites
    assert db.get_setting("a") == "2"
    with db.session() as conn:
        assert conn.execute("SELECT COUNT(*) FROM settings WHERE key='a'").fetchone()[0] == 1
    db.delete_setting("a")
    assert db.get_setting("a") is None
    db.delete_setting("a")  # deleting an absent key is a no-op


def test_setting_values_are_parameterised(dbenv):
    db.init()
    evil = "x'); DROP TABLE settings;--"
    db.set_setting(evil, evil)
    assert db.get_setting(evil) == evil
    assert "settings" in _tables()


def test_log_event_stores_row_with_timestamp(dbenv):
    db.init()
    db.log_event("audit", "info", "tamam")
    db.log_event("ddos", "warn", "yüksek")
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY id").fetchall()
    assert [(r["module"], r["level"], r["message"]) for r in rows] == [
        ("audit", "info", "tamam"), ("ddos", "warn", "yüksek")]
    assert all(r["ts"] for r in rows)


def test_attacks_defaults(dbenv):
    db.init()
    with db.session() as conn:
        conn.execute("INSERT INTO attacks (started) VALUES ('2026-01-01 00:00:00')")
        row = conn.execute("SELECT * FROM attacks").fetchone()
    assert row["ended"] is None and row["summary"] is None
    assert row["peak_level"] == 1
    assert row["peak_pps"] == 0 and row["peak_mbps"] == 0 and row["peak_syn"] == 0


def test_users_unique_username_enforced(dbenv):
    db.init()
    with db.session() as conn:
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('a', 'h')")
    with pytest.raises(sqlite3.IntegrityError):
        with db.session() as conn:
            conn.execute("INSERT INTO users (username, password_hash) VALUES ('a', 'h2')")


def test_events_not_null_constraints(dbenv):
    db.init()
    with pytest.raises(sqlite3.IntegrityError):
        with db.session() as conn:
            conn.execute("INSERT INTO events (module, level) VALUES ('m', 'l')")


def test_session_commits_on_success_and_closes_connection(dbenv):
    db.init()
    with db.session() as conn:
        conn.execute("INSERT INTO settings VALUES ('c', '1')")
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")  # closed
    assert db.get_setting("c") == "1"


def test_session_does_not_commit_on_error(dbenv):
    db.init()
    with pytest.raises(RuntimeError):
        with db.session() as conn:
            conn.execute("INSERT INTO settings VALUES ('boom', '1')")
            raise RuntimeError("fail")
    assert db.get_setting("boom") is None
