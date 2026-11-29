from nexguard import db, upstream


def test_saturation_should_alert_and_compose(env):
    assert upstream.saturation(500.0) is None
    db.set_setting("prov.link_mbps", "1000")
    db.set_setting("prov.ip", "198.51.100.10")
    assert upstream.saturation(800.0) == 0.8
    assert "dolu" in upstream.should_alert(850.0, None)
    assert upstream.should_alert(100.0, {"spoof": {"verdict": ""}}) == ""
    reason = upstream.should_alert(100.0, {"spoof": {"verdict": "sahte kaynak"}})
    assert "sahte kaynak" in reason

    subj, body = upstream.compose("hat %90 dolu", 900.0, 120000.0, {"proto": {}})
    assert "198.51.100.10" in body and "900" in body and subj
