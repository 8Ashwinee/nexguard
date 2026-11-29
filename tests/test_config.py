import importlib
import os
import stat

import pytest

from nexguard import config


@pytest.fixture()
def reload_config(monkeypatch):
    """Reload nexguard.config under a controlled environment; restore afterwards."""
    def _reload(**env):
        for k in ("NEXGUARD_DATA", "NEXGUARD_HOST", "NEXGUARD_PORT"):
            monkeypatch.delenv(k, raising=False)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        return importlib.reload(config)
    yield _reload
    monkeypatch.undo()
    importlib.reload(config)


def test_defaults(reload_config, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(config.Path, "home", classmethod(lambda cls: tmp_path))
    cfg = reload_config()
    assert cfg.DATA_DIR == tmp_path / ".local" / "share" / "nexguard"
    assert cfg.DB_PATH == cfg.DATA_DIR / "nexguard.db"
    assert cfg.SECRET_FILE == cfg.DATA_DIR / "secret.key"
    assert cfg.HOST == "127.0.0.1"
    assert cfg.PORT == 8787


def test_env_overrides(reload_config, tmp_path):
    cfg = reload_config(NEXGUARD_DATA=str(tmp_path / "d"), NEXGUARD_HOST="0.0.0.0", NEXGUARD_PORT="9001")
    assert cfg.DATA_DIR == tmp_path / "d"
    assert cfg.DB_PATH == tmp_path / "d" / "nexguard.db"
    assert cfg.SECRET_FILE == tmp_path / "d" / "secret.key"
    assert cfg.HOST == "0.0.0.0"
    assert cfg.PORT == 9001 and isinstance(cfg.PORT, int)


def test_non_numeric_port_fails_loudly(reload_config):
    with pytest.raises(ValueError):
        reload_config(NEXGUARD_PORT="not-a-port")


def test_constants_are_sane():
    assert config.LOGIN_MAX_FAILS > 0
    assert config.LOGIN_WINDOW_SECONDS == 300
    assert config.SESSION_MAX_AGE == 8 * 3600


def test_get_secret_key_generates_and_persists(tmp_path, monkeypatch):
    data = tmp_path / "nested" / "data"
    monkeypatch.setattr(config, "DATA_DIR", data)
    monkeypatch.setattr(config, "SECRET_FILE", data / "secret.key")
    key = config.get_secret_key()
    assert len(key) >= 48
    assert (data / "secret.key").read_text() == key
    assert stat.S_IMODE(os.stat(data / "secret.key").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(data).st_mode) == 0o700
    # second call returns the same key, does not regenerate
    assert config.get_secret_key() == key


def test_get_secret_key_strips_whitespace_from_existing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "SECRET_FILE", tmp_path / "secret.key")
    (tmp_path / "secret.key").write_text("  abc123\n")
    assert config.get_secret_key() == "abc123"


def test_generated_keys_are_unique(tmp_path, monkeypatch):
    keys = set()
    for i in range(3):
        d = tmp_path / str(i)
        monkeypatch.setattr(config, "DATA_DIR", d)
        monkeypatch.setattr(config, "SECRET_FILE", d / "secret.key")
        keys.add(config.get_secret_key())
    assert len(keys) == 3
