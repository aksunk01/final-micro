"""Thread-safe traffic counters, bounded history and latency measurements."""

from __future__ import annotations

import threading
import time
from collections import Counter, deque


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(pct / 100 * (len(ordered) - 1))))]


def _ms(value: float | None) -> float | None:
    return None if value is None else round(value * 1000, 3)


class TrafficStatistics:
    def __init__(self, history_points: int = 300, top_sources: int = 10, max_sources: int = 2000):
        self._lock = threading.Lock()
        self.top_sources = top_sources
        self.max_sources = max_sources
        self.started = time.time()
        self.total_packets = 0
        self.total_bytes = 0
        self.malformed = 0
        self.app_queue_drops = 0
        self.kernel_packets = 0
        self.kernel_drops = 0
        self.protocols: Counter = Counter()
        self.source_packets: Counter = Counter()
        self.source_bytes: Counter = Counter()
        self.history: deque = deque(maxlen=history_points)
        self._last_sample = (time.monotonic(), 0, 0)
        self._rate = (0.0, 0.0)
        self._processing: deque = deque(maxlen=2000)
        self._pipeline: deque = deque(maxlen=2000)
        self._detection: deque = deque(maxlen=500)

    def record_packet(self, meta) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += meta.length
            self.protocols[meta.protocol] += 1
            if meta.src_ip:
                self.source_packets[meta.src_ip] += 1
                self.source_bytes[meta.src_ip] += meta.length
                if len(self.source_packets) > self.max_sources:
                    self._trim_sources()

    def _trim_sources(self) -> None:
        # shortcut: keeps the busiest half when the table is full; long-run top talkers are approximate.
        keep = dict(self.source_packets.most_common(self.max_sources // 2))
        self.source_packets = Counter(keep)
        self.source_bytes = Counter({ip: self.source_bytes[ip] for ip in keep})

    def record_malformed(self) -> None:
        with self._lock:
            self.malformed += 1

    def record_queue_drop(self) -> None:
        with self._lock:
            self.app_queue_drops += 1

    def record_kernel_stats(self, packets: int, drops: int) -> None:
        """Cumulative counters reported by the capture socket (PACKET_STATISTICS)."""
        with self._lock:
            self.kernel_packets = packets
            self.kernel_drops = drops

    def record_processing_time(self, seconds: float) -> None:
        self._processing.append(seconds)  # deque.append is atomic

    def record_pipeline_latency(self, seconds: float) -> None:
        self._pipeline.append(seconds)

    def record_detection_latency(self, seconds: float) -> None:
        self._detection.append(seconds)

    def sample_history(self) -> None:
        """Called about once per second; computes current rates and appends a history point."""
        with self._lock:
            now = time.monotonic()
            last_time, last_packets, last_bytes = self._last_sample
            elapsed = now - last_time
            if elapsed < 0.5:
                return
            pps = (self.total_packets - last_packets) / elapsed
            bps = (self.total_bytes - last_bytes) / elapsed
            self._rate = (pps, bps)
            self._last_sample = (now, self.total_packets, self.total_bytes)
            self.history.append({"timestamp": round(time.time(), 3), "packets_per_second": round(pps, 2),
                                 "bytes_per_second": round(bps, 1)})

    def latency_summary(self) -> dict:
        processing, pipeline, detection = list(self._processing), list(self._pipeline), list(self._detection)
        avg = lambda xs: sum(xs) / len(xs) if xs else None
        return {
            "processing_avg_ms": _ms(avg(processing)),
            "processing_p95_ms": _ms(_percentile(processing, 95)),
            "pipeline_avg_ms": _ms(avg(pipeline)),
            "pipeline_p95_ms": _ms(_percentile(pipeline, 95)),
            "detection_avg_ms": _ms(avg(detection)),
            "detection_max_ms": _ms(max(detection) if detection else None),
        }

    def snapshot(self) -> dict:
        with self._lock:
            pps, bps = self._rate
            data = {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "packets_per_second": round(pps, 2),
                "bytes_per_second": round(bps, 1),
                "malformed_packets": self.malformed,
                "app_queue_drops": self.app_queue_drops,
                "kernel_packets": self.kernel_packets,
                "kernel_drops": self.kernel_drops,
                "uptime_seconds": round(time.time() - self.started, 1),
            }
        data["latency"] = self.latency_summary()
        return data

    def protocol_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self.protocols.most_common())

    def top_talkers(self, limit: int | None = None) -> list[dict]:
        with self._lock:
            return [{"ip": ip, "packets": count, "bytes": self.source_bytes[ip]}
                    for ip, count in self.source_packets.most_common(limit or self.top_sources)]

    def traffic_history(self) -> list[dict]:
        with self._lock:
            return list(self.history)
