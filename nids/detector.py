"""Rule-based intrusion detection.

Time is taken from packet timestamps, so live capture, PCAP replay and synthetic
scenarios behave identically. Every per-source window is capped at the rule
threshold: "threshold packets inside the window" is all a rule needs to know, so
memory per tracked key is O(threshold) no matter how fast a flood is.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import OrderedDict, deque
from typing import Hashable

from nids.models import CLASSIFICATION_INFORMATIONAL, DetectionEvent, PacketMeta

log = logging.getLogger(__name__)

NDP_ICMPV6_TYPES = range(133, 138)  # router/neighbor discovery is normal IPv6 housekeeping


class Rule:
    name = "rule"

    def __init__(self, cfg: dict, max_keys: int):
        self.enabled = bool(cfg.get("enabled", True))
        self.threshold = int(cfg["threshold"])
        self.window = float(cfg["window_seconds"])
        self.cooldown = float(cfg["cooldown_seconds"])
        self.severity = cfg["severity"]
        self.max_keys = max_keys
        self.windows: dict[Hashable, deque] = {}
        self.last_alert: dict[Hashable, float] = {}
        self.suppressed = 0
        self.untracked = 0

    def key_for(self, meta: PacketMeta) -> Hashable | None:
        raise NotImplementedError

    def describe(self, key: Hashable, meta: PacketMeta, span: float) -> DetectionEvent:
        raise NotImplementedError

    def _window(self, key: Hashable, now: float) -> deque | None:
        window = self.windows.get(key)
        if window is None:
            if len(self.windows) >= self.max_keys:
                self.cleanup(now)
                if len(self.windows) >= self.max_keys:
                    self.untracked += 1
                    return None
            window = self.windows[key] = deque(maxlen=self.threshold)
        return window

    def observe(self, meta: PacketMeta) -> DetectionEvent | None:
        key = self.key_for(meta)
        if key is None:
            return None
        now = meta.timestamp
        window = self._window(key, now)
        if window is None:
            return None
        window.append(now)
        if len(window) < self.threshold or now - window[0] > self.window:
            return None
        return self._fire(key, meta, now - window[0])

    def _fire(self, key: Hashable, meta: PacketMeta, span: float) -> DetectionEvent | None:
        now = meta.timestamp
        last = self.last_alert.get(key)
        if last is not None and now - last < self.cooldown:
            self.suppressed += 1
            return None
        self.last_alert[key] = now
        event = self.describe(key, meta, span)
        event.metadata.update({"threshold": self.threshold, "window_seconds": self.window,
                               "observed_span_seconds": round(span, 3)})
        return event

    def _expired(self, window: deque, now: float) -> bool:
        return not window or now - window[-1] > self.window

    def cleanup(self, now: float) -> None:
        for key in [k for k, w in self.windows.items() if self._expired(w, now)]:
            del self.windows[key]
        for key in [k for k, t in self.last_alert.items() if now - t >= self.cooldown]:
            del self.last_alert[key]

    def _event(self, meta: PacketMeta, description: str, dst_ip: str | None = None, **metadata) -> DetectionEvent:
        return DetectionEvent(timestamp=meta.timestamp, detection_type=self.name, severity=self.severity,
                              src_ip=meta.src_ip, dst_ip=dst_ip, description=description,
                              packet_count=self.threshold, metadata=metadata)


class PortScanRule(Rule):
    """Many distinct destination ports probed by one source (TCP without ACK, or UDP)."""

    name = "port_scan"

    def key_for(self, meta):
        if meta.src_ip and meta.dst_port is not None and (meta.is_tcp_probe or meta.protocol == "UDP"):
            return meta.src_ip
        return None

    def observe(self, meta):
        key = self.key_for(meta)
        if key is None:
            return None
        now = meta.timestamp
        ports = self.windows.get(key)
        if ports is None:
            if len(self.windows) >= self.max_keys:
                self.cleanup(now)
            if len(self.windows) >= self.max_keys:
                self.untracked += 1
                return None
            ports = self.windows[key] = OrderedDict()
        ports[meta.dst_port] = now
        ports.move_to_end(meta.dst_port)
        while now - next(iter(ports.values())) > self.window:
            ports.popitem(last=False)
        if len(ports) > self.threshold:
            ports.popitem(last=False)  # cap memory at threshold entries
        if len(ports) < self.threshold:
            return None
        return self._fire(key, meta, now - next(iter(ports.values())))

    def _expired(self, window, now):
        return not window or now - next(reversed(window.values())) > self.window

    def describe(self, key, meta, span):
        ports = sorted(self.windows[key])
        return self._event(
            meta, f"Suspicious: {meta.src_ip} probed {len(ports)} distinct ports within {span:.1f}s "
                  f"(threshold {self.threshold} in {self.window:g}s). Pattern consistent with a port scan.",
            dst_ip=meta.dst_ip, sample_ports=ports[:50])


class RepeatedConnectionRule(Rule):
    """Frequent TCP connection attempts from one source to the same service."""

    name = "repeated_connections"

    def key_for(self, meta):
        return (meta.src_ip, meta.dst_ip, meta.dst_port) if meta.src_ip and meta.is_syn else None

    def describe(self, key, meta, span):
        return self._event(
            meta, f"Suspicious: {self.threshold} TCP connection attempts from {meta.src_ip} to "
                  f"{meta.dst_ip}:{meta.dst_port} within {span:.1f}s. May indicate brute forcing or a "
                  f"misbehaving client; no authentication failure is confirmed by network data alone.",
            dst_ip=meta.dst_ip, dst_port=meta.dst_port)


class SynAnomalyRule(Rule):
    name = "syn_anomaly"

    def key_for(self, meta):
        return meta.src_ip if meta.src_ip and meta.is_syn else None

    def describe(self, key, meta, span):
        rate = self.threshold / span if span > 0 else float(self.threshold)
        return self._event(
            meta, f"Suspicious: {self.threshold} TCP SYN packets from {meta.src_ip} within {span:.1f}s "
                  f"(~{rate:.0f}/s). Unusually high SYN rate; possible SYN flood or aggressive scanning.",
            syn_rate_per_second=round(rate, 1))


class IcmpAnomalyRule(Rule):
    name = "icmp_anomaly"

    def key_for(self, meta):
        if not meta.src_ip:
            return None
        if meta.protocol == "ICMP" or (meta.protocol == "ICMPv6" and meta.icmp_type not in NDP_ICMPV6_TYPES):
            return meta.src_ip
        return None

    def describe(self, key, meta, span):
        rate = self.threshold / span if span > 0 else float(self.threshold)
        return self._event(
            meta, f"Suspicious: {self.threshold} ICMP packets from {meta.src_ip} within {span:.1f}s "
                  f"(~{rate:.0f}/s). Unusually high ICMP rate; possible ping flood or ICMP sweep.",
            icmp_rate_per_second=round(rate, 1), last_icmp_type=meta.icmp_type)


class TrafficVolumeRule(Rule):
    """Source exceeding a packet-count or byte-count threshold inside the window."""

    name = "traffic_volume"

    def __init__(self, cfg, max_keys):
        super().__init__(cfg, max_keys)
        self.byte_threshold = int(cfg["byte_threshold"])
        self.byte_sums: dict[Hashable, int] = {}

    def key_for(self, meta):
        return meta.src_ip

    def observe(self, meta):
        key = meta.src_ip
        if key is None:
            return None
        now = meta.timestamp
        window = self._window(key, now)
        if window is None:
            return None
        total = self.byte_sums.get(key, 0)
        while window and now - window[0][0] > self.window:
            total -= window.popleft()[1]
        if len(window) == window.maxlen:
            total -= window[0][1]  # about to be evicted by append
        window.append((now, meta.length))
        total += meta.length
        self.byte_sums[key] = total
        if len(window) >= self.threshold or total >= self.byte_threshold:
            return self._fire(key, meta, now - window[0][0])
        return None

    def _expired(self, window, now):
        return not window or now - window[-1][0] > self.window

    def cleanup(self, now):
        super().cleanup(now)
        for key in [k for k in self.byte_sums if k not in self.windows]:
            del self.byte_sums[key]

    def describe(self, key, meta, span):
        window = self.windows[key]
        total = self.byte_sums[key]
        event = self._event(
            meta, f"Suspicious: {meta.src_ip} sent {len(window)} packets / {total:,} bytes within {span:.1f}s, "
                  f"above the volume threshold ({self.threshold} packets or {self.byte_threshold:,} bytes "
                  f"in {self.window:g}s).",
            bytes_in_window=total, byte_threshold=self.byte_threshold)
        event.packet_count = len(window)
        return event


class DeviceTracker:
    """Records devices (keyed by IP) and reports first sightings as informational events."""

    name = "new_device"

    def __init__(self, cfg: dict, known_ips: set[str] | None = None):
        self.enabled = bool(cfg["enabled"])
        self.local_only = bool(cfg["local_only"])
        self.max_devices = int(cfg["max_devices"])
        self.severity = cfg["severity"]
        self.known: set[str] = set(known_ips or ())
        self.pending: dict[str, dict] = {}  # per-device deltas since the last database flush
        self.untracked = 0

    def _eligible(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_unspecified or addr.is_multicast or addr.is_loopback or ip == "255.255.255.255":
            return False
        return addr.is_private or addr.is_link_local if self.local_only else True

    def observe(self, meta: PacketMeta) -> DetectionEvent | None:
        ip = meta.src_ip
        if not self.enabled or not ip or not self._eligible(ip):
            return None
        mac = meta.src_mac if meta.src_mac and meta.src_mac != "00:00:00:00:00:00" else None
        entry = self.pending.get(ip)
        if entry is None:
            is_new = ip not in self.known
            if is_new and len(self.known) >= self.max_devices:
                self.untracked += 1
                return None
            entry = self.pending[ip] = {"ip": ip, "mac": mac, "first_seen": meta.timestamp,
                                        "last_seen": meta.timestamp, "packets": 0}
            if is_new:
                self.known.add(ip)
                entry["packets"] = 1
                return DetectionEvent(
                    timestamp=meta.timestamp, detection_type=self.name, severity=self.severity,
                    src_ip=ip, dst_ip=None, packet_count=1, classification=CLASSIFICATION_INFORMATIONAL,
                    description=f"Informational: first observation of device {ip}"
                                f"{f' (MAC {mac})' if mac else ''}. New devices are not treated as malicious.",
                    metadata={"mac": mac, "protocol": meta.protocol})
        entry["packets"] += 1
        entry["last_seen"] = max(entry["last_seen"], meta.timestamp)
        entry["mac"] = mac or entry["mac"]
        return None

    def drain(self) -> list[dict]:
        updates, self.pending = list(self.pending.values()), {}
        return updates


class Detector:
    def __init__(self, config: dict, known_device_ips: set[str] | None = None):
        det = config["detection"]
        max_keys = int(det["max_tracked_sources"])
        self.allowlist = [ipaddress.ip_network(str(n), strict=False) for n in det["allowlist"]]
        self.rules: list[Rule] = [cls(det[cls.name], max_keys) for cls in
                                  (PortScanRule, RepeatedConnectionRule, SynAnomalyRule, IcmpAnomalyRule, TrafficVolumeRule)]
        self.rules = [r for r in self.rules if r.enabled]
        self.devices = DeviceTracker(det["new_device"], known_device_ips)
        self._allow_cache: dict[str, bool] = {}

    def _allowlisted(self, ip: str) -> bool:
        if not self.allowlist:
            return False
        hit = self._allow_cache.get(ip)
        if hit is None:
            try:
                addr = ipaddress.ip_address(ip)
                hit = any(addr in net for net in self.allowlist)
            except ValueError:
                hit = False
            if len(self._allow_cache) > 10000:
                self._allow_cache.clear()
            self._allow_cache[ip] = hit
        return hit

    def observe(self, meta: PacketMeta) -> list[DetectionEvent]:
        events = []
        device_event = self.devices.observe(meta)
        if device_event:
            events.append(device_event)
        if meta.src_ip and self._allowlisted(meta.src_ip):
            return events
        for rule in self.rules:
            event = rule.observe(meta)
            if event:
                events.append(event)
        return events

    def cleanup(self, now: float) -> None:
        for rule in self.rules:
            rule.cleanup(now)

    def drain_device_updates(self) -> list[dict]:
        return self.devices.drain()

    def state_size(self) -> dict:
        return {
            "tracked_keys": {r.name: len(r.windows) for r in self.rules},
            "cooldown_entries": {r.name: len(r.last_alert) for r in self.rules},
            "suppressed_alerts": sum(r.suppressed for r in self.rules),
            "untracked_sources": sum(r.untracked for r in self.rules) + self.devices.untracked,
            "known_devices": len(self.devices.known),
        }
