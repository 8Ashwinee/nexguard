import base64
import stat
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest

from nexguard import config, db, security
from tests.conftest import csrf_from, do_login


@pytest.mark.parametrize("short_pw", ["", "a", "a" * (security.MIN_PASSWORD_LEN - 1)])
def test_hash_password_rejects_short_passwords(short_pw):
    with pytest.raises(ValueError, match=str(security.MIN_PASSWORD_LEN)):
        security.hash_password(short_pw)


def test_hash_and_verify_password_exact_boundary_and_salting():
    pw = "a" * security.MIN_PASSWORD_LEN
    h1 = security.hash_password(pw)
    h2 = security.hash_password(pw)
    assert h1.startswith("$argon2")
    assert h1 != h2
    assert security.verify_password(h1, pw) is True
    assert security.verify_password(h2, pw) is True
    assert security.verify_password(h1, pw + "x") is False


def test_hash_and_verify_unicode_password():
    pw = "parola-güçlü-çığüşö"
    hashed = security.hash_password(pw)
    assert security.verify_password(hashed, pw) is True
    assert security.verify_password(hashed, "parola-guclu-cigusO") is False


def test_verify_password_handles_none_and_malformed_hashes():
    assert security.verify_password(None, "nexguard-dummy") is False
    assert security.verify_password(None, "arbitrary-password") is False
    assert security.verify_password("not-a-valid-argon2-hash", "arbitrary-password") is False
    assert security.verify_password("$2b$12$invalidprefixhash", "arbitrary-password") is False


def test_totp_secret_and_uri_generation():
    s1 = security.new_totp_secret()
    s2 = security.new_totp_secret()
    assert s1 != s2
    assert len(s1) >= 16
    base64.b32decode(s1)

    uri = security.totp_uri(s1, "alice@example.com")
    parsed = urlparse(uri)
    params = parse_qs(parsed.query)
    assert parsed.scheme == "otpauth"
    assert parsed.netloc == "totp"
    assert "NexGuard" in parsed.path
    assert "alice" in parsed.path
    assert params["secret"] == [s1]
    assert params["issuer"] == ["NexGuard"]


def test_verify_totp_whitespace_and_window_bounds(monkeypatch):
    fixed_ts = 1_700_000_010.0  # aligned cleanly inside a 30s slot
    monkeypatch.setattr("pyotp.totp.time.time", lambda: fixed_ts)

    secret = security.new_totp_secret()
    totp = pyotp.TOTP(secret)
    current = totp.at(fixed_ts)

    assert security.verify_totp(secret, current) is True
    assert security.verify_totp(secret, f"  {current[:3]} {current[3:]} \n") is True
    assert security.verify_totp(secret, totp.at(fixed_ts - 30)) is True
    assert security.verify_totp(secret, totp.at(fixed_ts + 30)) is True
    assert security.verify_totp(secret, totp.at(fixed_ts - 90)) is False
    assert security.verify_totp(secret, totp.at(fixed_ts + 90)) is False
    assert security.verify_totp(secret, "") is False
    assert security.verify_totp(secret, "abcdef") is False


def test_csrf_token_generation_and_comparison():
    t1 = security.new_csrf_token()
    t2 = security.new_csrf_token()
    assert t1 != t2
    assert len(t1) >= 32
    assert security.check_csrf(t1, t1) is True
    assert security.check_csrf(t1, t2) is False
    assert security.check_csrf(t1, t1[:-1] + ("A" if t1[-1] != "A" else "B")) is False


@pytest.mark.parametrize(
    ("expected", "given"),
    [
        (None, None),
        (None, "tok"),
        ("tok", None),
        ("", ""),
        ("", "tok"),
        ("tok", ""),
    ],
)
def test_check_csrf_rejects_empty_or_none(expected, given):
    assert security.check_csrf(expected, given) is False


def test_login_limiter_blocks_isolated_keys_and_resets():
    limiter = security.LoginLimiter(max_fails=3, window=60)

    assert limiter.blocked("10.0.0.1", now=100.0) is False
    limiter.fail("10.0.0.1", now=100.0)
    limiter.fail("10.0.0.1", now=110.0)
    assert limiter.blocked("10.0.0.1", now=110.0) is False

    limiter.fail("10.0.0.1", now=120.0)
    assert limiter.blocked("10.0.0.1", now=120.0) is True
    assert limiter.blocked("10.0.0.2", now=120.0) is False

    limiter.reset("10.0.0.1")
    assert limiter.blocked("10.0.0.1", now=120.0) is False
    limiter.reset("never-seen")


def test_login_limiter_sliding_window_expiry():
    limiter = security.LoginLimiter(max_fails=3, window=60)

    limiter.fail("10.0.0.1", now=100.0)
    limiter.fail("10.0.0.1", now=100.0)
    limiter.fail("10.0.0.1", now=140.0)
    assert limiter.blocked("10.0.0.1", now=160.0) is True  # 160 - 100 == 60 (not > 60)

    assert limiter.blocked("10.0.0.1", now=160.1) is False  # two oldest pruned, one at 140 remains
    limiter.fail("10.0.0.1", now=165.0)
    assert limiter.blocked("10.0.0.1", now=165.0) is False
    limiter.fail("10.0.0.1", now=170.0)
    assert limiter.blocked("10.0.0.1", now=170.0) is True


def test_get_secret_key_permissions_and_persistence(tmp_path, monkeypatch):
    data_dir = tmp_path / "secdata"
    secret_file = data_dir / "secret.key"
    monkeypatch.setattr(config, "DATA_DIR", data_dir)
    monkeypatch.setattr(config, "SECRET_FILE", secret_file)

    first = config.get_secret_key()
    assert len(first) >= 48
    assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600
    assert config.get_secret_key() == first

    secret_file.write_text(f"  {first}\n")
    assert config.get_secret_key() == first


def test_db_session_commits_and_does_not_commit_on_error(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "s.db")
    db.init()

    with db.session() as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", ("ok", "1"))
    assert db.get_setting("ok") == "1"

    with pytest.raises(RuntimeError):
        with db.session() as conn:
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", ("rolled_back", "1"))
            raise RuntimeError("boom")
    assert db.get_setting("rolled_back") is None


def test_login_rotates_csrf_and_rejects_tampered_session_cookie(env):
    client, _ = env
    pre_csrf = csrf_from(client, "/login")
    res = do_login(client)
    assert res.status_code == 303

    post_csrf = csrf_from(client, "/")
    assert post_csrf != pre_csrf

    client.cookies.set("session", "tampered.invalid.cookie")
    assert client.get("/").status_code == 303
    assert client.get("/api/live").status_code == 401
