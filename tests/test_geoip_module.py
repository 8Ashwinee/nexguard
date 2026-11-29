from nexguard.modules import geoip
from tests.conftest import csrf_from, do_login


def test_geoip_collect_and_invalid_lookup(env):
    data = geoip.collect()
    assert "geo" in data and "installed" in data
    assert geoip.summary()["slug"] == "geoip"

    client, _ = env
    do_login(client)
    tok = csrf_from(client, "/m/geoip")
    r = client.post("/m/geoip/lookup", data={"csrf": tok, "ip": "not_an_ip"})
    assert r.status_code == 303
