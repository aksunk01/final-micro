from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

import pytest

from nids import synthetic as syn
from nids.analyzer import PacketProcessor, parse_packet
from nids.database import Database
from nids.detector import Detector
from nids.models import PacketMeta
from nids.statistics import TrafficStatistics


def frame(layers):
    pkt = Ether(bytes(Ether(src="02:00:00:00:00:01") / layers))  # round-trip through raw bytes
    pkt.time = 123.5
    return pkt


def test_parse_tcp_udp_icmp_arp():
    tcp = parse_packet(frame(IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=1234, dport=22, flags="S")))
    assert (tcp.protocol, tcp.src_port, tcp.dst_port, tcp.tcp_flags, tcp.ip_version) == ("TCP", 1234, 22, "S", 4)
    assert tcp.timestamp == 123.5 and tcp.src_mac == "02:00:00:00:00:01" and tcp.is_syn
    assert parse_packet(frame(IP() / UDP(dport=53))).protocol == "UDP"
    icmp = parse_packet(frame(IP() / ICMP(type=8)))
    assert icmp.protocol == "ICMP" and icmp.icmp_type == 8
    arp = parse_packet(frame(ARP(psrc="192.0.2.7", pdst="192.0.2.1", hwsrc="02:00:00:00:00:07")))
    assert (arp.protocol, arp.src_ip, arp.src_mac) == ("ARP", "192.0.2.7", "02:00:00:00:00:07")


def test_parse_ipv6():
    tcp6 = parse_packet(frame(IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(dport=443, flags="SA")))
    assert (tcp6.protocol, tcp6.ip_version, tcp6.src_ip) == ("TCP", 6, "2001:db8::1") and not tcp6.is_syn
    assert parse_packet(frame(IPv6() / ICMPv6EchoRequest())).icmp_type == 128
    ns = parse_packet(frame(IPv6() / ICMPv6ND_NS(tgt="fe80::1")))
    assert ns.protocol == "ICMPv6" and ns.icmp_type == 135


def test_parse_other_and_garbage():
    other = parse_packet(frame(Raw(b"\x01" * 20)))
    assert other is not None and other.protocol == "Other"
    truncated = Ether(bytes(Ether() / IP() / TCP())[:20])  # IP header cut short
    truncated.time = 1.0
    parse_packet(truncated)  # must not raise
    assert parse_packet(object()) is None


def test_payload_never_retained():
    meta = parse_packet(frame(IP() / TCP() / Raw(b"secret-password")))
    assert "secret" not in repr(meta.to_dict())


def test_synthetic_pcap_roundtrip():
    for meta in syn.port_scan(5.0, ports=3) + syn.icmp_flood(5.0, count=1) + syn.new_device(5.0):
        parsed = parse_packet(Ether(bytes(syn.meta_to_scapy(meta))))
        assert (parsed.protocol, parsed.src_ip, parsed.dst_port, parsed.length) == \
               (meta.protocol, meta.src_ip, meta.dst_port, meta.length)


@pytest.mark.parametrize("bad", [None, [], {"timestamp": "x", "length": 1, "protocol": "TCP"},
                                 {"length": 1}, {"timestamp": 1, "length": -1, "protocol": "TCP"},
                                 {"timestamp": 1, "length": 1, "protocol": 5}])
def test_meta_from_dict_rejects_malformed(bad):
    with pytest.raises(ValueError):
        PacketMeta.from_dict(bad)


def test_meta_from_dict_ignores_unknown_keys():
    meta = PacketMeta.from_dict({"timestamp": "1.5", "length": "60", "protocol": "UDP", "payload": "x"})
    assert meta.timestamp == 1.5 and meta.length == 60


def test_processor_counts_queue_drops_and_stores_events(config, tmp_path):
    config["capture"]["queue_size"] = 5
    db = Database(tmp_path / "t.db")
    stats = TrafficStatistics()
    proc = PacketProcessor(config, stats, Detector(config), db, mode="demo", timestamps_are_wall_clock=False)
    accepted = [proc.submit(m) for m in syn.icmp_flood(0, count=8)]
    assert accepted.count(False) == 3 and stats.snapshot()["app_queue_drops"] == 3
    while not proc.queue.empty():
        proc.process(proc.queue.get_nowait())
    for meta in syn.icmp_flood(1, count=60):
        proc.process(meta)
    proc.flush_devices()
    assert db.event_counts()["by_type"]["icmp_anomaly"] == 1
    assert db.device_count() == 1  # Python treats RFC 5737 test ranges as private, so the source is a LAN device
