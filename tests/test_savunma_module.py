from nexguard import db
from tests.conftest import csrf_from, do_login


def test_savunma_auto_validation_and_persistence(env):
    client, _ = env
    do_login(client)
    tok = csrf_from(client, "/m/savunma")

    r_bad = client.post("/m/savunma/auto", data={"csrf": tok, "src_pps": "abc", "allow": ""})
    assert r_bad.status_code == 303
    assert db.get_setting("defense.src_pps") is None

    r_ok = client.post(
        "/m/savunma/auto",
        data={"csrf": tok, "autoblock": "on", "src_pps": "5000", "allow": "1.1.1.1/32"},
    )
    assert r_ok.status_code == 303
    assert db.get_setting("defense.autoblock") == "1"
    assert db.get_setting("defense.src_pps") == "5000"
