"""Synthetic packet metadata for demonstration, tests, PCAP fixtures and benchmarks.

All addresses come from the RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) and MACs are locally administered (02:...),
so synthetic traffic can never be confused with real hosts. Nothing here sends
packets on a network.
"""

from __future__ import annotations

import heapq
import itertools
import logging
import random
import threading
import time

from nids.models import PacketMeta

log = logging.getLogger(__name__)

SENSOR_IP = "192.0.2.10"  # plays the role of the Raspberry Pi
GATEWAY_IP = "192.0.2.1"
CLIENT_IPS = [f"192.0.2.{n}" for n in range(20, 25)]
SERVER_IPS = ["198.51.100.80", "198.51.100.53"]


def mac_for(ip: str) -> str:
    octets = [int(x) for x in ip.split(".")]
    return "02:00:{:02x}:{:02x}:{:02x}:{:02x}".format(*octets)


def tcp(ts, src, dst, sport, dport, flags, length=60) -> PacketMeta:
    return PacketMeta(timestamp=ts, length=length, protocol="TCP", ip_version=4, src_mac=mac_for(src),
                      src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, tcp_flags=flags)


def udp(ts, src, dst, sport, dport, length=80) -> PacketMeta:
    return PacketMeta(timestamp=ts, length=length, protocol="UDP", ip_version=4, src_mac=mac_for(src),
                      src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport)


def icmp(ts, src, dst, icmp_type=8, length=98) -> PacketMeta:
    return PacketMeta(timestamp=ts, length=length, protocol="ICMP", ip_version=4, src_mac=mac_for(src),
                      src_ip=src, dst_ip=dst, icmp_type=icmp_type)


def arp(ts, src, dst) -> PacketMeta:
    return PacketMeta(timestamp=ts, length=42, protocol="ARP", src_mac=mac_for(src), src_ip=src, dst_ip=dst)


# ---- scenarios: each returns packets with timestamps starting at `start` -------
def normal_traffic(start: float, duration: float = 10.0, rate: float = 20.0, rng: random.Random | None = None) -> list[PacketMeta]:
    """Ordinary LAN chatter: HTTPS/SSH sessions, DNS, ARP and an occasional ping."""
    rng = rng or random.Random(1)
    packets = []
    for i in range(int(duration * rate)):
        ts = start + i / rate
        client = rng.choice(CLIENT_IPS)
        roll = rng.random()
        if roll < 0.45:
            packets.append(tcp(ts, client, rng.choice(SERVER_IPS), rng.randint(40000, 60000), 443, "PA", rng.randint(80, 1400)))
        elif roll < 0.75:
            packets.append(tcp(ts, rng.choice(SERVER_IPS), client, 443, rng.randint(40000, 60000), "A", rng.randint(60, 1500)))
        elif roll < 0.85:
            packets.append(udp(ts, client, GATEWAY_IP, rng.randint(40000, 60000), 53, 74))
        elif roll < 0.92:
            packets.append(tcp(ts, client, SENSOR_IP, rng.randint(40000, 60000), 22, "PA", 120))
        elif roll < 0.96:
            packets.append(tcp(ts, client, rng.choice(SERVER_IPS), rng.randint(40000, 60000), 443, "S"))
        elif roll < 0.98:
            packets.append(arp(ts, GATEWAY_IP, client))
        else:
            packets.append(icmp(ts, client, GATEWAY_IP))
    return packets


def port_scan(start: float, attacker: str = "203.0.113.66", ports: int = 60, rate: float = 30.0) -> list[PacketMeta]:
    return [tcp(start + i / rate, attacker, SENSOR_IP, 51000, port, "S") for i, port in enumerate(range(1, ports + 1))]


def repeated_connections(start: float, attacker: str = "203.0.113.67", attempts: int = 30, interval: float = 1.0) -> list[PacketMeta]:
    return [tcp(start + i * interval, attacker, SENSOR_IP, 42000 + i, 22, "S") for i in range(attempts)]


def syn_anomaly(start: float, attacker: str = "203.0.113.68", count: int = 300, rate: float = 200.0) -> list[PacketMeta]:
    return [tcp(start + i / rate, attacker, SENSOR_IP, 1024 + i, 80, "S") for i in range(count)]


def icmp_flood(start: float, attacker: str = "203.0.113.69", count: int = 200, rate: float = 100.0) -> list[PacketMeta]:
    return [icmp(start + i / rate, attacker, SENSOR_IP) for i in range(count)]


def traffic_volume(start: float, source: str = "203.0.113.70", count: int = 6000, rate: float = 1000.0) -> list[PacketMeta]:
    return [udp(start + i / rate, source, SENSOR_IP, 40000, 5001, 1400) for i in range(count)]


def new_device(start: float, ip: str = "192.0.2.99") -> list[PacketMeta]:
    return [arp(start, ip, GATEWAY_IP), udp(start + 0.5, ip, GATEWAY_IP, 50000, 53), tcp(start + 1, ip, SERVER_IPS[0], 50001, 443, "S")]


ATTACKS = [
    ("port_scan", port_scan),
    ("repeated_connections", repeated_connections),
    ("syn_anomaly", syn_anomaly),
    ("icmp_anomaly", icmp_flood),
    ("traffic_volume", traffic_volume),
]


def meta_to_scapy(meta: PacketMeta):
    """Build a real frame for a synthetic record (used to write PCAP fixtures)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Raw

    ether = Ether(src=meta.src_mac or "02:00:00:00:00:01", dst="02:00:00:00:00:ff")
    if meta.protocol == "ARP":
        pkt = ether / ARP(op=1, hwsrc=meta.src_mac, psrc=meta.src_ip, pdst=meta.dst_ip)
    else:
        ip = IP(src=meta.src_ip, dst=meta.dst_ip)
        if meta.protocol == "TCP":
            pkt = ether / ip / TCP(sport=meta.src_port, dport=meta.dst_port, flags=meta.tcp_flags)
        elif meta.protocol == "UDP":
            pkt = ether / ip / UDP(sport=meta.src_port, dport=meta.dst_port)
        else:
            pkt = ether / ip / ICMP(type=meta.icmp_type or 8)
    if len(pkt) < meta.length:
        pkt = pkt / Raw(b"\x00" * (meta.length - len(pkt)))
    pkt.time = meta.timestamp
    return pkt


class SyntheticTraffic:
    """Live demo source: continuous normal traffic plus a rotating attack scenario,
    replayed in real time through the same queue and processor as live capture."""

    mode = "demo"

    def __init__(self, processor, attack_interval: float = 20.0, background_rate: float = 20.0):
        self.interface = "synthetic-demo"
        self.processor = processor
        self.attack_interval = attack_interval
        self.background_rate = background_rate
        self.status = "starting"
        self.error: str | None = None
        self._stop = threading.Event()
        self._rng = random.Random(7)

    def start(self) -> None:
        threading.Thread(target=self._run, name="synthetic-traffic", daemon=True).start()

    def _run(self) -> None:
        self.status = "running"
        pending: list = []
        counter = itertools.count()
        attacks = itertools.cycle(ATTACKS)
        device_ids = itertools.count(100)
        next_background = next_attack = time.time() + 1
        while not self._stop.is_set():
            now = time.time()
            if now >= next_background:
                for meta in normal_traffic(next_background, 1.0, self.background_rate, self._rng):
                    heapq.heappush(pending, (meta.timestamp, next(counter), meta))
                next_background += 1.0
            if now >= next_attack:
                name, scenario = next(attacks)
                log.info("demo: injecting synthetic %s scenario", name)
                batch = scenario(now) + new_device(now + 2, f"192.0.2.{next(device_ids) % 250 + 1}")
                for meta in batch:
                    heapq.heappush(pending, (meta.timestamp, next(counter), meta))
                next_attack = now + self.attack_interval
            while pending and pending[0][0] <= now:
                self.processor.submit(heapq.heappop(pending)[2])
            wake = min(next_background, next_attack, pending[0][0] if pending else next_background)
            self._stop.wait(max(0.0, min(0.05, wake - time.time())))

    def stop(self) -> None:
        self._stop.set()
        self.status = "stopped"
