from nexguard import config


def test_get_secret_key_creates_and_reuses_file(tmp_path, monkeypatch):
    data_dir = tmp_path / "ng-data"
    secret_file = data_dir / "secret.key"
    monkeypatch.setattr(config, "DATA_DIR", data_dir)
    monkeypatch.setattr(config, "SECRET_FILE", secret_file)

    first = config.get_secret_key()
    assert len(first) >= 32
    assert secret_file.exists()
    assert (secret_file.stat().st_mode & 0o777) == 0o600
    assert config.get_secret_key() == first
