import time

from nexguard.modules import filo


def test_filo_age_card_and_collect(env):
    assert filo._age(None) == "hiç"
    assert filo._age(time.time() - 30).endswith("sn önce")
    assert filo._age(time.time() - 600).endswith("dk önce")

    card = filo._card(
        "edge-1",
        {"modules": [{"status": "warn", "slug": "ddos"}]},
        ok=True,
        seen=time.time() - 10,
        sid="s1",
        url="https://edge.example",
    )
    assert card["ok"] and card["state"] == "warn"
    assert len(card["problems"]) == 1
    assert isinstance(filo.collect()["cards"], list)
    assert filo.summary()["slug"] == "filo"
