from nexguard import fleet


def test_api_token_lifecycle(env):
    assert not fleet.api_status()["enabled"]
    token = fleet.new_api_token()
    assert token.startswith(fleet.TOKEN_PREFIX)
    assert fleet.api_status()["enabled"]
    assert fleet.check_api_token(f"Bearer {token}")
    assert not fleet.check_api_token("Bearer wrong-token")
    fleet.revoke_api_token()
    assert not fleet.check_api_token(f"Bearer {token}")


def test_add_and_remove_server(env):
    err = fleet.add_server("node-1", "http://127.0.0.1:9001/", "ngf_" + "x" * 32)
    assert err is None
    items = fleet.servers()
    assert len(items) == 1
    assert items[0]["url"] == "http://127.0.0.1:9001"
    assert fleet.remove_server(items[0]["id"])
    assert fleet.servers() == []
