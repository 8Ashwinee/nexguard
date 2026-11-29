import concurrent.futures
import io
import ipaddress
import json
import stat
import time
import urllib.error

import pytest

from nexguard import abuse, config, db, geoip


def _seed_geo_db(tmp_path, monkeypatch, *, countries=(), asns=(), tors=(), updated="2026-11-30"):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    with geoip._connect() as conn:
        conn.executescript(geoip.SCHEMA)
        for start, end, cc in countries:
            a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
            conn.execute("INSERT INTO country VALUES (?, ?, ?, ?)", (geoip._key(a)[0], geoip._key(a)[1], geoip._key(b)[1], cc))
        for start, end, asn, org in asns:
            a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
            conn.execute("INSERT INTO asn VALUES (?, ?, ?, ?, ?)", (geoip._key(a)[0], geoip._key(a)[1], geoip._key(b)[1], asn, org))
        for ip in tors:
            conn.execute("INSERT INTO tor VALUES (?)", (ip,))
        if updated is not None:
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('updated', ?)", (updated,))


# --- geoip -------------------------------------------------------------------

def test_country_name_known_and_fallbacks():
    assert geoip.country_name("TR") == "Türkiye"
    assert geoip.country_name("DE") == "Almanya"
    assert geoip.country_name("ZZ") == "Bilinmiyor"
    assert geoip.country_name(None) == "Bilinmiyor"
    assert geoip.country_name("") == "Bilinmiyor"
    assert geoip.country_name("XQ") == "XQ"


def test_geoip_lookup_fallbacks_without_or_with_corrupt_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)

    missing = geoip.lookup("8.8.8.8")
    assert missing.cc == "ZZ"
    assert missing.country == "Bilinmiyor"
    assert missing.asn is None
    assert missing.org == ""
    assert missing.flags == []
    assert missing.anonymized is False
    assert missing.flag_labels == []
    assert geoip.status()["installed"] is False

    geoip.db_path().write_text("not a sqlite database")
    corrupt = geoip.lookup("8.8.8.8")
    assert corrupt.cc == "ZZ"
    assert corrupt.country == "Bilinmiyor"
    assert geoip.status()["installed"] is False


@pytest.mark.parametrize(
    "bogon_or_invalid",
    [
        "10.0.0.1",
        "172.16.4.5",
        "192.168.1.50",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
        "not-an-ip",
        "",
    ],
)
def test_geoip_lookup_private_bogon_and_invalid_fall_back_to_unknown(tmp_path, monkeypatch, bogon_or_invalid):
    _seed_geo_db(
        tmp_path,
        monkeypatch,
        countries=[("198.51.100.0", "198.51.100.255", "DE")],
        asns=[("198.51.100.0", "198.51.100.255", 24940, "Hetzner Online GmbH")],
    )
    info = geoip.lookup(bogon_or_invalid)
    assert info.cc == "ZZ"
    assert info.country == "Bilinmiyor"
    assert info.asn is None
    assert info.flags == []


def test_geoip_lookup_ranges_ipv6_mapped_and_flags(tmp_path, monkeypatch):
    _seed_geo_db(
        tmp_path,
        monkeypatch,
        countries=[
            ("198.51.100.10", "198.51.100.20", "DE"),
            ("203.0.113.0", "203.0.113.255", "TR"),
            ("2001:4860::", "2001:4860:ffff:ffff:ffff:ffff:ffff:ffff", "NL"),
        ],
        asns=[
            ("198.51.100.10", "198.51.100.20", 24940, "Hetzner Online GmbH"),
            ("198.51.100.21", "198.51.100.30", 9009, "M247 Europe VPN"),
            ("203.0.113.0", "203.0.113.255", 9121, "Turk Telekomunikasyon A.S."),
        ],
        tors=["198.51.100.25", "2001:4860::1"],
    )

    st = geoip.status()
    assert st["installed"] is True
    assert st["updated"] == "2026-11-30"
    assert st["tor"] == 2

    # Range boundaries: start & end match, start-1 & gap miss
    assert geoip.lookup("198.51.100.9").cc == "ZZ"
    hit = geoip.lookup("198.51.100.10")
    assert hit.cc == "DE" and hit.country == "Almanya" and hit.asn == 24940
    assert hit.flags == ["hosting"]
    assert hit.flag_labels == ["Barındırma/Sunucu"]
    assert hit.anonymized is True

    assert geoip.lookup("198.51.100.20").cc == "DE"
    assert geoip.lookup("198.51.100.21").cc == "ZZ"  # gap after range end

    # Tor + VPN (VPN regex takes precedence over hosting when both could match)
    tor_vpn = geoip.lookup("198.51.100.25")
    assert tor_vpn.flags == ["tor", "vpn"]
    assert tor_vpn.flag_labels == ["Tor çıkışı", "VPN/Proxy"]

    # IPv4-mapped IPv6 maps to IPv4 row; clean ISP has no flags
    mapped = geoip.lookup("::ffff:203.0.113.42")
    assert mapped.cc == "TR" and mapped.country == "Türkiye"
    assert mapped.flags == [] and mapped.anonymized is False

    # Native IPv6 + Tor exit
    v6 = geoip.lookup("2001:4860::1")
    assert v6.cc == "NL" and v6.country == "Hollanda"
    assert v6.flags == ["tor"]


def test_geoip_import_csv_offline_month_fallback_and_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    calls = []

    def fake_open(url):
        calls.append(url)
        if len(calls) == 1:
            raise OSError("current month 404")
        if "country" in url:
            return io.StringIO("bad,row\nx,y,ZZ\n198.51.100.0,198.51.100.255,DE\n")
        return io.StringIO("198.51.100.0,198.51.100.255,24940,Hetzner Online GmbH\n2001:db8::,2001:db8::ff,na,Test\n")

    monkeypatch.setattr(geoip, "_open_gz_csv", fake_open)
    with geoip._connect() as conn:
        conn.executescript(geoip.SCHEMA)
        assert geoip._import_csv(conn, "country", "country", 3) == 1
        assert geoip._import_csv(conn, "asn", "asn", 4) == 2

    assert len(calls) == 3  # 2 for country (fallback), 1 for asn
    assert geoip.lookup("198.51.100.5").cc == "DE"
    assert geoip.lookup("198.51.100.5").asn == 24940

    monkeypatch.setattr(geoip, "_open_gz_csv", lambda _url: (_ for _ in ()).throw(OSError("offline")))
    with geoip._connect() as conn:
        with pytest.raises(OSError):
            geoip._import_csv(conn, "country", "country", 3)


def test_geoip_summarize_and_verdict_variants(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    empty = geoip.summarize([])
    assert empty == {"countries": [], "sources": [], "total": 0, "anon_pct": 0, "verdict": "Kaynak verisi yok."}

    # No DB -> ZZ fallback verdict
    unknown = geoip.summarize([("8.8.8.8", 4)])
    assert unknown["countries"][0]["cc"] == "ZZ"
    assert "belirlenemedi" in unknown["verdict"]

    _seed_geo_db(
        tmp_path,
        monkeypatch,
        countries=[
            ("198.51.100.0", "198.51.100.255", "DE"),
            ("203.0.113.0", "203.0.113.255", "TR"),
        ],
        asns=[
            ("198.51.100.0", "198.51.100.127", 24940, "Hetzner Online GmbH"),
            ("203.0.113.0", "203.0.113.255", 9121, "Turk Telekomunikasyon A.S."),
        ],
    )

    # 0% anonymized
    clean = geoip.summarize([("203.0.113.10", 5), ("203.0.113.20", 3)])
    assert clean["total"] == 8 and clean["anon_pct"] == 0
    assert clean["countries"][0]["ips"] == 2
    assert "Almanya" not in clean["verdict"]
    assert "aracı (VPN/proxy/barındırma) işareti yok" in clean["verdict"]

    # Partial (<50%) anonymized
    partial = geoip.summarize([("203.0.113.10", 7), ("198.51.100.5", 3)])
    assert partial["anon_pct"] == 30
    assert "bir kısmı aracı olabilir" in partial["verdict"]

    # High (>=50%) anonymized
    heavy = geoip.summarize([("198.51.100.5", 4), ("198.51.100.6", 4), ("203.0.113.10", 2)])
    assert heavy["anon_pct"] == 80
    assert heavy["countries"][0]["cc"] == "DE" and heavy["countries"][0]["anon"] == 8
    assert "saklıyor olabilir" in heavy["verdict"]


# --- abuse -------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_ip",
    [
        "",
        "   ",
        "not-an-ip",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:192.168.1.1",
    ],
)
def test_abuse_normalize_rejects_private_bogon_and_invalid(bad_ip):
    assert abuse.normalize(bad_ip) is None


def test_abuse_normalize_accepts_global_ipv4_ipv6_and_mapped():
    assert abuse.normalize("  8.8.8.8 ") == "8.8.8.8"
    assert abuse.normalize("::ffff:8.8.4.4") == "8.8.4.4"
    assert abuse.normalize("2001:4860:4860:0:0:0:0:8888") == "2001:4860:4860::8888"


def test_parse_rdap_fallbacks_depth_limits_and_truncation():
    # startAddress - endAddress fallback when cidr0_cidrs absent or invalid length
    fallback = abuse.parse_rdap({
        "name": "N" * 200,
        "handle": "H" * 120,
        "country": "COUNTRY",
        "port43": "whois.arin.net",
        "startAddress": "198.51.100.0",
        "endAddress": "198.51.100.255",
        "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": "bad"}],
        "entities": ["ignore-non-dict", {"roles": ["abuse"], "vcardArray": "bad"}],
    })
    assert len(fallback["network"]) == 120
    assert len(fallback["handle"]) == 80
    assert fallback["country"] == "COUN"
    assert fallback["range"] == "198.51.100.0 - 198.51.100.255"
    assert fallback["registry"] == "whois.arin.net"

    # IPv6 CIDR + depth limit (depth=3 included, depth=4 excluded) + max 5 abuse emails
    emails = [["email", {}, "text", f"abuse{i}@example.org"] for i in range(7)]
    deep = {
        "cidr0_cidrs": [{"v6prefix": "2001:4860::", "length": 32}],
        "entities": [{
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Org Name"]]],
            "entities": [{
                "roles": [],
                "entities": [{
                    "roles": [],
                    "entities": [{
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", emails],
                        "entities": [{
                            "roles": ["abuse"],
                            "vcardArray": ["vcard", [["email", {}, "text", "too-deep@example.org"]]],
                        }],
                    }],
                }],
            }],
        }],
    }
    parsed = abuse.parse_rdap(deep)
    assert parsed["range"] == "2001:4860::/32"
    assert parsed["org"] == "Org Name"
    assert len(parsed["abuse"]) == 5
    assert "too-deep@example.org" not in parsed["abuse"]


def test_rdap_cache_expiry_eviction_and_http_error(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)

    # Corrupt cache file falls back cleanly
    abuse.cache_path().write_text("{corrupt")
    assert abuse._load_cache() == {}

    # HTTPError is reported cleanly and never cached
    abuse.cache_path().unlink()

    def http_fail(_ip):
        raise urllib.error.HTTPError("https://rdap.org/ip/8.8.8.8", 404, "Not Found", {}, None)

    err = abuse.rdap("8.8.8.8", fetch=http_fail)
    assert err == {"error": "kayıt sorgusu başarısız (HTTP 404)"}
    assert not abuse.cache_path().exists()

    # Expired cache triggers fresh fetch
    stale_ts = time.time() - abuse.CACHE_TTL - 10
    abuse._save_cache({"8.8.8.8": {"ts": stale_ts, "data": {"network": "OLD"}}})
    assert stat.S_IMODE(abuse.cache_path().stat().st_mode) == 0o600

    fresh = abuse.rdap("8.8.8.8", fetch=lambda _ip: {"name": "FRESH-NET"})
    assert fresh["network"] == "FRESH-NET"

    # Eviction caps cache at CACHE_MAX, dropping oldest entries
    oversized = {f"198.51.100.{i}": {"ts": float(i), "data": {}} for i in range(abuse.CACHE_MAX + 5)}
    abuse._save_cache(oversized)
    reloaded = abuse._load_cache()
    assert len(reloaded) == abuse.CACHE_MAX
    assert "198.51.100.0" not in reloaded
    assert f"198.51.100.{abuse.CACHE_MAX + 4}" in reloaded


def test_rdns_success_truncation_and_error_fallbacks(monkeypatch):
    monkeypatch.setattr(abuse.socket, "gethostbyaddr", lambda _ip: ("host-" + "x" * 250, [], []))
    res = abuse.rdns("8.8.8.8")
    assert len(res) == 200

    monkeypatch.setattr(abuse.socket, "gethostbyaddr", lambda _ip: (_ for _ in ()).throw(OSError("nxdomain")))
    assert abuse.rdns("8.8.8.8") == ""

    class TimedOutFuture:
        def result(self, timeout=None):
            raise concurrent.futures.TimeoutError()

    monkeypatch.setattr(abuse._pool, "submit", lambda *_a, **_kw: TimedOutFuture())
    assert abuse.rdns("8.8.8.8", timeout=0.01) == ""


def test_mentions_and_report_formatting_variants(env):
    assert abuse._mentions("drop 2001:db8::1 from eth0", "2001:db8::1") is True
    assert abuse._mentions("drop 2001:db8::10 from eth0", "2001:db8::1") is False

    # Empty evidence omits empty target/network and renders clean header/footer
    empty_ev = {"block": None, "events": [], "flood": [], "trap": []}
    subj, body = abuse.report("8.8.8.8", {}, empty_ev, "")
    assert subj == "Abuse report: 8.8.8.8"
    assert "from 8.8.8.8 directed at our server." in body
    assert "Evidence (timestamps UTC unless noted):\n\nLog excerpts can be provided on request." in body

    # Rich evidence formats flood, trap (commands<=3, downloads<=2), events, and firewall block
    full_ev = {
        "block": {"why": "UDP flood"},
        "events": [{"ts": "2026-11-30 00:00:00", "module": "savunma", "message": "blocked 8.8.8.8"}],
        "flood": [{"proto": "syn", "pps": 12345.6, "mbps": 98.765}],
        "trap": [{
            "ts": "2026-11-30T00:01:00Z",
            "user": "root",
            "password": "pw",
            "client": "SSH-2.0-Test",
            "commands": ["id", "uname -a", "whoami", "cat /etc/passwd"],
            "downloads": ["http://x/1", "http://x/2", "http://x/3"],
        }],
    }
    _, full_body = abuse.report(
        "8.8.8.8",
        {"network": "EX-NET", "range": "8.8.8.0/24"},
        full_ev,
        "203.0.113.10",
    )
    assert "from 8.8.8.8 (EX-NET, 8.8.8.0/24) directed at our server 203.0.113.10." in full_body
    assert "SYN flood: 12346 packets/s, 98.77 Mbit/s" in full_body
    assert "client SSH-2.0-Test, commands: id ; uname -a ; whoami" in full_body
    assert "cat /etc/passwd" not in full_body
    assert "downloaded: http://x/2" in full_body
    assert "http://x/3" not in full_body
    assert "Currently blocked by our firewall: UDP flood" in full_body


def test_research_offline_end_to_end(env, monkeypatch):
    monkeypatch.setattr(
        abuse,
        "rdap",
        lambda _ip: {"network": "NET1", "range": "8.8.8.0/24", "abuse": ["abuse@a.net", "noc@a.net"]},
    )
    monkeypatch.setattr(abuse, "rdns", lambda _ip: "dns.google")
    db.log_event("savunma", "warning", "Otomatik engel: 8.8.8.8 (SYN)")

    res = abuse.research("8.8.8.8", target="203.0.113.5")
    assert res["ip"] == "8.8.8.8"
    assert res["geo"]["cc"] == "ZZ"
    assert res["rdns"] == "dns.google"
    assert res["to"] == "abuse@a.net, noc@a.net"
    assert res["mail"] is False
    assert "NET1" in res["body"]
    assert "203.0.113.5" in res["body"]
