import socket

from nexguard import sensor


def test_skip_iface_bogon_and_parse_edges():
    assert sensor.skip_iface("lo") and sensor.skip_iface("docker0")
    assert not sensor.skip_iface("eth0")
    assert not sensor.is_bogon("10.0.0.1")  # private LAN ranges are explicitly allowed
    assert sensor.is_bogon("127.0.0.1") and sensor.is_bogon("192.0.2.5")
    assert not sensor.is_bogon("1.1.1.1")
    assert sensor.parse_hdr(b"") is None
    assert sensor.parse_ip(b"\x40") is None

    v6 = bytes([0x60, 0, 0, 0, 0, 8, 17, 64]) + socket.inet_pton(socket.AF_INET6, "2001:db8::2") + b"\0" * 24
    parsed = sensor.parse_hdr(v6)
    assert parsed[:2] == ("udp", "2001:db8::2")


def test_baseline_save_and_load_roundtrip(env):
    base = {"1.1.1.1": 8, "8.8.8.8": 12}
    sensor.save_baseline(base)
    loaded = sensor.load_baseline()
    assert loaded == base
