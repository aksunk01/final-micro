"""Packet analysis: Scapy packet -> PacketMeta, and the processing thread that feeds
statistics, detection and storage from the bounded capture queue."""

from __future__ import annotations

import logging
import queue
import threading
import time

from nids.models import PacketMeta

log = logging.getLogger(__name__)

IP_PROTOCOL_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}


def parse_packet(pkt) -> PacketMeta | None:
    """Extract metadata from a Scapy packet. Returns None for frames that cannot be decoded."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether

    try:
        meta = PacketMeta(timestamp=float(pkt.time), length=len(pkt), protocol="Other")
        if Ether in pkt:
            meta.src_mac = pkt[Ether].src
        if ARP in pkt:
            arp = pkt[ARP]
            meta.protocol = "ARP"
            meta.src_ip, meta.dst_ip = arp.psrc, arp.pdst
            meta.src_mac = arp.hwsrc or meta.src_mac
            return meta
        if IP in pkt:
            ip = pkt[IP]
            meta.ip_version, meta.src_ip, meta.dst_ip = 4, ip.src, ip.dst
            proto = ip.proto
        elif IPv6 in pkt:
            ip = pkt[IPv6]
            meta.ip_version, meta.src_ip, meta.dst_ip = 6, ip.src, ip.dst
            proto = ip.nh
        else:
            return meta
        meta.protocol = IP_PROTOCOL_NAMES.get(proto, "Other")
        if TCP in pkt:
            tcp = pkt[TCP]
            meta.protocol = "TCP"
            meta.src_port, meta.dst_port, meta.tcp_flags = tcp.sport, tcp.dport, str(tcp.flags)
        elif UDP in pkt:
            meta.protocol = "UDP"
            meta.src_port, meta.dst_port = pkt[UDP].sport, pkt[UDP].dport
        elif ICMP in pkt:
            meta.icmp_type = pkt[ICMP].type
        elif proto == 58 and hasattr(ip.payload, "type"):
            meta.icmp_type = ip.payload.type
        return meta
    except Exception:  # Scapy raises many types on truncated/odd frames; a bad frame must not stop capture.
        log.debug("could not parse packet", exc_info=True)
        return None


class PacketProcessor:
    """Consumes PacketMeta from a bounded queue on its own thread, so dashboard requests
    never block capture. Also performs periodic maintenance (device flush, cleanup,
    performance sampling, retention)."""

    def __init__(self, config, stats, detector, database, system_monitor=None,
                 mode: str = "live", timestamps_are_wall_clock: bool = True):
        self.stats = stats
        self.detector = detector
        self.database = database
        self.system_monitor = system_monitor
        self.mode = mode
        self.timestamps_are_wall_clock = timestamps_are_wall_clock
        self.queue: queue.Queue = queue.Queue(maxsize=int(config["capture"]["queue_size"]))
        self.cleanup_interval = float(config["detection"]["cleanup_interval_seconds"])
        self.flush_interval = float(config["storage"]["device_flush_interval_seconds"])
        self.sample_interval = float(config["performance"]["sample_interval_seconds"])
        self.retention_days = float(config["storage"]["retention_days"])
        self.stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_cleanup = 0.0
        self._last_flush = time.monotonic()
        self._last_perf_sample = time.monotonic()
        self._last_retention = 0.0
        self.on_event = None  # optional callback(event), used by demo scenarios

    # Called from the capture thread. Never blocks: overload is counted, not queued forever.
    def submit(self, meta: PacketMeta) -> bool:
        try:
            self.queue.put_nowait(meta)
            return True
        except queue.Full:
            self.stats.record_queue_drop()
            return False

    def process(self, meta: PacketMeta) -> list:
        received = time.time()
        started = time.perf_counter()
        self.stats.record_packet(meta)
        events = self.detector.observe(meta)
        for event in events:
            event.mode = self.mode
            self.database.insert_event(event)
            reference = meta.timestamp if self.timestamps_are_wall_clock else received
            self.stats.record_detection_latency(time.time() - reference)
            log.info("[%s] %s from %s: %s", event.severity.upper(), event.detection_type, event.src_ip, event.description)
            if self.on_event:
                self.on_event(event)
        self.stats.record_processing_time(time.perf_counter() - started)
        if self.timestamps_are_wall_clock:
            self.stats.record_pipeline_latency(time.time() - meta.timestamp)
        if meta.timestamp - self._last_cleanup >= self.cleanup_interval:
            self.detector.cleanup(meta.timestamp)
            self._last_cleanup = meta.timestamp
        return events

    def maintenance(self, force: bool = False) -> None:
        now = time.monotonic()
        self.stats.sample_history()
        if force or now - self._last_flush >= self.flush_interval:
            self.flush_devices()
            self._last_flush = now
        if self.timestamps_are_wall_clock and time.time() - self._last_cleanup >= self.cleanup_interval:
            self.detector.cleanup(time.time())
            self._last_cleanup = time.time()
        if self.system_monitor and (force or now - self._last_perf_sample >= self.sample_interval):
            self._last_perf_sample = now
            self.database.insert_performance_sample(self.performance_snapshot())
        # Replayed PCAPs carry old timestamps; retention would delete their results immediately.
        if self.timestamps_are_wall_clock and now - self._last_retention >= 3600:
            self._last_retention = now
            removed = self.database.apply_retention(self.retention_days)
            if removed:
                log.info("retention removed %d old rows", removed)

    def flush_devices(self) -> None:
        updates = self.detector.drain_device_updates()
        if updates:
            self.database.upsert_devices(updates)

    def performance_snapshot(self) -> dict:
        snap = self.stats.snapshot()
        system = self.system_monitor.snapshot() if self.system_monitor else {}
        return {
            "timestamp": time.time(),
            "cpu_percent": system.get("cpu", {}).get("percent"),
            "memory_percent": system.get("memory", {}).get("percent"),
            "app_cpu_percent": system.get("application", {}).get("cpu_percent"),
            "app_rss_mb": system.get("application", {}).get("rss_mb"),
            "cpu_temperature_c": system.get("temperature_c"),
            "packets_per_second": snap["packets_per_second"],
            "bytes_per_second": snap["bytes_per_second"],
            "total_packets": snap["total_packets"],
            "avg_processing_ms": snap["latency"]["processing_avg_ms"],
            "p95_processing_ms": snap["latency"]["processing_p95_ms"],
            "avg_pipeline_ms": snap["latency"]["pipeline_avg_ms"],
            "avg_detection_ms": snap["latency"]["detection_avg_ms"],
            "app_queue_drops": snap["app_queue_drops"],
            "kernel_drops": snap["kernel_drops"],
            "queue_depth": self.queue.qsize(),
            "database_bytes": self.database.size_bytes(),
        }

    def _run(self) -> None:
        log.info("packet processor started (mode=%s)", self.mode)
        last_maintenance = time.monotonic()
        while not self.stop_event.is_set():
            try:
                meta = self.queue.get(timeout=1.0)  # blocking get: no busy wait
            except queue.Empty:
                meta = None
            if meta is not None:
                try:
                    self.process(meta)
                except Exception:
                    log.exception("error processing packet")
            if time.monotonic() - last_maintenance >= 1.0:
                last_maintenance = time.monotonic()
                try:
                    self.maintenance()
                except Exception:
                    log.exception("maintenance failed")
        self.maintenance(force=True)
        log.info("packet processor stopped")

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="packet-processor", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_event.set()
        if self._thread:
            self._thread.join(timeout)

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())
