from nids.detector import Detector
from nids.models import PacketMeta
from nids import synthetic as syn


def make(config, **rule_overrides):
    for rule, values in rule_overrides.items():
        config["detection"][rule].update(values)
    return Detector(config)


def feed(detector, packets):
    events = []
    for p in packets:
        events.extend(detector.observe(p))
    return [e for e in events if e.detection_type != "new_device"]


def types(events):
    return [e.detection_type for e in events]


def test_normal_traffic_raises_no_suspicious_alerts(config):
    assert feed(Detector(config), syn.normal_traffic(1000.0, duration=60, rate=30)) == []


def test_port_scan_threshold_boundary(config):
    d = make(config, port_scan={"threshold": 10})
    assert feed(d, syn.port_scan(0, ports=9)) == []
    events = feed(d, [syn.tcp(1, "203.0.113.66", syn.SENSOR_IP, 51000, 1000, "S")])
    assert types(events) == ["port_scan"]
    assert events[0].severity == "medium" and events[0].classification == "suspicious"
    assert len(events[0].metadata["sample_ports"]) == 10


def test_port_scan_ignores_established_traffic_and_repeats(config):
    d = make(config, port_scan={"threshold": 5})
    acks = [syn.tcp(i, "192.0.2.20", syn.SENSOR_IP, 40000, 1000 + i, "A") for i in range(50)]
    same_port = [syn.tcp(i, "192.0.2.21", syn.SENSOR_IP, 40000 + i, 443, "S") for i in range(4)]
    assert feed(d, acks + same_port) == []


def test_port_scan_expired_window(config):
    d = make(config, port_scan={"threshold": 5, "window_seconds": 10})
    slow = [syn.tcp(i * 3.0, "203.0.113.66", syn.SENSOR_IP, 51000, i + 1, "S") for i in range(20)]
    assert feed(d, slow) == []  # never 5 distinct ports within 10 s


def test_repeated_connections(config):
    d = make(config, repeated_connections={"threshold": 20})
    events = feed(d, syn.repeated_connections(0, attempts=30, interval=1.0))
    assert types(events) == ["repeated_connections"]
    assert events[0].timestamp == 19.0  # 20th attempt
    assert "no authentication failure is confirmed" in events[0].description


def test_syn_anomaly_boundary(config):
    d = make(config, syn_anomaly={"threshold": 100, "window_seconds": 10})
    events = feed(d, syn.syn_anomaly(0, count=99))
    assert "syn_anomaly" not in types(events)
    events = feed(d, syn.syn_anomaly(0.5, count=1))
    assert "syn_anomaly" in types(events)


def test_syn_anomaly_below_rate(config):
    d = make(config, syn_anomaly={"threshold": 100, "window_seconds": 10})
    events = feed(d, syn.syn_anomaly(0, count=300, rate=5.0))  # 50 per 10 s
    assert "syn_anomaly" not in types(events)


def test_icmp_anomaly_and_ndp_ignored(config):
    d = make(config, icmp_anomaly={"threshold": 50})
    ndp = [PacketMeta(timestamp=i / 100, length=86, protocol="ICMPv6", ip_version=6, src_ip="fe80::1",
                      dst_ip="ff02::1", icmp_type=135) for i in range(200)]
    assert feed(d, ndp) == []
    assert types(feed(d, syn.icmp_flood(10, count=60))) == ["icmp_anomaly"]


def test_traffic_volume_packets_and_bytes(config):
    d = make(config, traffic_volume={"threshold": 1000, "byte_threshold": 10**9})
    assert types(feed(d, syn.traffic_volume(0, count=1200))) == ["traffic_volume"]
    d = make(config, traffic_volume={"threshold": 10**6, "byte_threshold": 14000})
    events = feed(d, syn.traffic_volume(0, count=10))  # 10 x 1400 B
    assert types(events) == ["traffic_volume"] and events[0].metadata["bytes_in_window"] == 14000


def test_traffic_volume_byte_sum_stays_consistent_when_deque_is_full(config):
    d = make(config, traffic_volume={"threshold": 5, "byte_threshold": 10**9, "cooldown_seconds": 0})
    feed(d, syn.traffic_volume(0, count=50, rate=1.0))  # 1 pkt/s, window 10 s, deque capped at 5
    rule = next(r for r in d.rules if r.name == "traffic_volume")
    window = rule.windows["203.0.113.70"]
    assert rule.byte_sums["203.0.113.70"] == sum(b for _, b in window)


def test_cooldown_suppresses_duplicates_then_realerts(config):
    d = make(config, port_scan={"threshold": 10, "cooldown_seconds": 100})
    first = feed(d, syn.port_scan(0, ports=60))
    again = feed(d, syn.port_scan(50, ports=60))
    assert types(first) == ["port_scan"] and again == []
    assert d.state_size()["suppressed_alerts"] > 0
    later = feed(d, syn.port_scan(200, ports=60))
    assert types(later) == ["port_scan"]


def test_cleanup_removes_expired_state(config):
    d = make(config, port_scan={"threshold": 10, "cooldown_seconds": 30})
    feed(d, syn.port_scan(0, ports=60) + syn.icmp_flood(0, count=60) + syn.repeated_connections(0, attempts=25))
    assert any(d.state_size()["tracked_keys"].values())
    d.cleanup(10_000)
    state = d.state_size()
    assert not any(state["tracked_keys"].values()) and not any(state["cooldown_entries"].values())
    rule = next(r for r in d.rules if r.name == "traffic_volume")
    assert rule.byte_sums == {}


def test_memory_bounded_under_spoofed_sources(config):
    config["detection"]["max_tracked_sources"] = 100
    d = Detector(config)
    packets = [syn.tcp(i * 0.001, f"10.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}", syn.SENSOR_IP, 1234, 80, "S")
               for i in range(5000)]
    feed(d, packets)
    assert all(n <= 100 for n in d.state_size()["tracked_keys"].values())
    assert d.state_size()["untracked_sources"] > 0
    flood = Detector(config)
    feed(flood, syn.syn_anomaly(0, count=5000, rate=10000))
    syn_rule = next(r for r in flood.rules if r.name == "syn_anomaly")
    assert len(syn_rule.windows["203.0.113.68"]) <= syn_rule.threshold


def test_new_device_once_and_persisted_known(config):
    d = Detector(config)
    events = [e for p in syn.new_device(0) + syn.new_device(5) for e in d.observe(p)]
    assert [e.detection_type for e in events] == ["new_device"]
    assert events[0].classification == "informational" and events[0].metadata["mac"] == syn.mac_for("192.0.2.99")
    updates = d.drain_device_updates()
    assert updates[0]["packets"] == 6
    restarted = Detector(config, known_device_ips={"192.0.2.99"})
    assert [e for p in syn.new_device(9) for e in restarted.observe(p)] == []


def test_new_device_local_only_and_special_addresses(config):
    d = Detector(config)
    for ip in ("8.8.8.8", "0.0.0.0", "255.255.255.255", "224.0.0.251", "127.0.0.1", "not-an-ip"):
        assert d.observe(PacketMeta(timestamp=0, length=60, protocol="UDP", src_ip=ip)) == []


def test_allowlist_exempts_rules(config):
    d = make(config, port_scan={"threshold": 5})
    d2 = Detector({**config, "detection": {**config["detection"], "allowlist": ["203.0.113.0/24"]}})
    assert types(feed(d, syn.port_scan(0, ports=10))) == ["port_scan"]
    assert feed(d2, syn.port_scan(0, ports=10)) == []


def test_disabled_rule(config):
    d = make(config, port_scan={"enabled": False, "threshold": 5})
    assert feed(d, syn.port_scan(0, ports=50)) == []


def test_packets_without_addresses_are_harmless(config):
    d = Detector(config)
    odd = [PacketMeta(timestamp=1, length=0, protocol="Other"),
           PacketMeta(timestamp=1, length=60, protocol="TCP", tcp_flags=None, src_ip="192.0.2.5"),
           PacketMeta(timestamp=1, length=60, protocol="TCP", tcp_flags="S", src_ip="192.0.2.5", dst_port=None)]
    assert feed(d, odd) == []
