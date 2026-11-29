from nexguard.modules import ddos, harita


def test_harita_world_and_summary(env, monkeypatch):
    world = harita._world()
    assert isinstance(world, dict) and world

    monkeypatch.setattr(ddos.monitor, "history", [])
    data = harita.collect()
    assert isinstance(data, dict) and "live" in data
    sm = harita.summary()
    assert sm["slug"] == "harita"
