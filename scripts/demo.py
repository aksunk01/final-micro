#!/usr/bin/env python3
"""Controlled demonstration scenarios. Uses synthetic metadata only (RFC 5737 test
addresses); nothing is sent on any network and no privileges are needed.

  python scripts/demo.py                 # run all 11 scenarios, write results/scenario_results.{csv,md}
  python scripts/demo.py --from-pcap     # same, but each scenario is written to a PCAP fixture and
                                         # re-read through the Scapy parser (exercises packet parsing)
  python scripts/demo.py --write-pcaps   # only write PCAP fixtures to results/fixtures/
"""

from __future__ import annotations

import argparse
import csv
import platform
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nids import synthetic as syn  # noqa: E402
from nids.analyzer import PacketProcessor, parse_packet  # noqa: E402
from nids.config import load_config  # noqa: E402
from nids.database import Database  # noqa: E402
from nids.detector import Detector  # noqa: E402
from nids.statistics import TrafficStatistics  # noqa: E402
from nids.system_monitor import SystemMonitor  # noqa: E402

RESULTS = ROOT / "results"
FIXTURES = RESULTS / "fixtures"
PROCESS = psutil.Process()
START = 1_700_000_000.0  # fixed synthetic clock so runs are reproducible


def platform_label() -> str:
    try:
        model = Path("/proc/device-tree/model").read_text().strip("\x00\n ")
    except OSError:
        model = ""
    return model or f"{platform.machine()} {platform.system()} (development computer, not a Raspberry Pi)"


def with_background(attack: list, seconds: float) -> list:
    return sorted(syn.normal_traffic(START, seconds, 20) + attack, key=lambda m: m.timestamp)


SCENARIO_TRAFFIC = {
    "normal": lambda: syn.normal_traffic(START, 120, 30),
    "port_scan": lambda: with_background(syn.port_scan(START + 5), 15),
    "repeated_connections": lambda: with_background(syn.repeated_connections(START + 5), 40),
    "syn_anomaly": lambda: with_background(syn.syn_anomaly(START + 5), 10),
    "icmp_anomaly": lambda: with_background(syn.icmp_flood(START + 5), 10),
    "traffic_volume": lambda: with_background(syn.traffic_volume(START + 5), 15),
    "new_device": lambda: with_background(syn.new_device(START + 5) + syn.new_device(START + 8), 10),
    "duplicate": lambda: with_background(syn.port_scan(START + 2, attacker="203.0.113.71") +
                                         syn.port_scan(START + 30, attacker="203.0.113.71") +
                                         syn.port_scan(START + 60, attacker="203.0.113.71"), 70),
}


def load_traffic(name: str, from_pcap: bool) -> list:
    packets = SCENARIO_TRAFFIC[name]()
    if not from_pcap:
        return packets
    from scapy.utils import rdpcap, wrpcap

    FIXTURES.mkdir(parents=True, exist_ok=True)
    path = FIXTURES / f"{name}.pcap"
    wrpcap(str(path), [syn.meta_to_scapy(m) for m in packets])
    return [m for m in (parse_packet(p) for p in rdpcap(str(path))) if m is not None]


class Harness:
    """Runs packets through the real PacketProcessor/Detector/Database code path."""

    def __init__(self, config: dict, db_path: Path):
        self.config = config
        self.db = Database(db_path)
        self.stats = TrafficStatistics()
        self.detector = Detector(config)
        self.processor = PacketProcessor(config, self.stats, self.detector, self.db, mode="demo",
                                         timestamps_are_wall_clock=False)
        self.events = []
        self.processor.on_event = self.events.append

    def run(self, packets: list) -> dict:
        cpu_before, wall_before = time.process_time(), time.perf_counter()
        first_attack = next((p.timestamp for p in packets if p.src_ip and p.src_ip.startswith("203.0.113.")), None)
        for meta in packets:
            self.processor.process(meta)
        self.processor.flush_devices()
        wall = time.perf_counter() - wall_before
        # CPU needed to keep up with this traffic in real time: CPU seconds / traffic seconds (% of one core).
        span = packets[-1].timestamp - packets[0].timestamp if len(packets) > 1 else 0.0
        cpu = (time.process_time() - cpu_before) / span * 100 if span else None
        suspicious = [e for e in self.events if e.classification != "informational"]
        detection_ms = [round(x * 1000, 3) for x in self.stats._detection]
        return {
            "packets": len(packets), "events": self.events, "suspicious": suspicious,
            "types": sorted({e.detection_type for e in suspicious}),
            "detection_ms": max(detection_ms) if suspicious and detection_ms else None,
            "time_to_detect_s": round(suspicious[0].timestamp - first_attack, 3) if suspicious and first_attack else None,
            "cpu_percent": round(cpu, 3) if cpu is not None else None, "rss_mb": round(PROCESS.memory_info().rss / 2**20, 1),
            "throughput_pps": round(len(packets) / wall) if wall else None,
            "suppressed": self.detector.state_size()["suppressed_alerts"],
        }


def attack_row(n, name, label, expected_type, config, tmp, from_pcap):
    h = Harness(config, tmp / f"{name}.db")
    r = h.run(load_traffic(name, from_pcap))
    passed = expected_type in r["types"]
    return row(n, label, f"{expected_type} alert raised", f"alerts: {', '.join(r['types']) or 'none'} "
               f"({r['packets']} packets)", passed, r)


def row(n, label, expected, actual, passed, r=None, detection_ms=None):
    r = r or {}
    return {"#": n, "scenario": label, "expected_result": expected, "actual_result": actual,
            "status": "PASS" if passed else "FAIL",
            "detection_latency_ms": r.get("detection_ms", detection_ms),
            "time_to_detect_traffic_s": r.get("time_to_detect_s"),
            "cpu_percent": r.get("cpu_percent"),
            "memory_rss_mb": r.get("rss_mb", round(PROCESS.memory_info().rss / 2**20, 1)),
            "system_memory_percent": psutil.virtual_memory().percent}


def run_all(from_pcap: bool) -> list[dict]:
    config = load_config(ROOT / "config.yaml")
    rows = []
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)

        h = Harness(config, tmp / "normal.db")
        r = h.run(load_traffic("normal", from_pcap))
        rows.append(row(1, "Normal network traffic", "no suspicious alerts (new-device info only)",
                        f"{len(r['suspicious'])} suspicious, {len(r['events'])} informational ({r['packets']} packets, "
                        f"{r['throughput_pps']} pkt/s processed)", not r["suspicious"], r))

        for n, name, label in [(2, "port_scan", "Simulated port scan"),
                               (3, "repeated_connections", "Simulated repeated connection attempts"),
                               (4, "syn_anomaly", "Simulated SYN traffic anomaly"),
                               (5, "icmp_anomaly", "Simulated excessive ICMP traffic"),
                               (6, "traffic_volume", "Simulated abnormal traffic volume")]:
            rows.append(attack_row(n, name, label, name, config, tmp, from_pcap))

        h = Harness(config, tmp / "newdev.db")
        h.detector.devices.known.update(p.src_ip for p in syn.normal_traffic(START, 10, 20) if p.src_ip)
        r = h.run(load_traffic("new_device", from_pcap))
        new = [e for e in r["events"] if e.detection_type == "new_device"]
        rows.append(row(7, "New device observation", "exactly 1 informational new_device event for 192.0.2.99",
                        f"{len(new)} new_device event(s): {', '.join(e.src_ip for e in new)}; severity "
                        f"{new[0].severity if new else '-'}",
                        len(new) == 1 and new[0].src_ip == "192.0.2.99" and new[0].classification == "informational", r))

        h = Harness(config, tmp / "dup.db")
        r = h.run(load_traffic("duplicate", from_pcap))
        scans = [e for e in r["suspicious"] if e.detection_type == "port_scan"]
        rows.append(row(8, "Duplicate alert prevention", "3 scans inside the 300 s cooldown -> 1 alert, rest suppressed",
                        f"{len(scans)} port_scan alert(s), {r['suppressed']} duplicate detections suppressed",
                        len(scans) == 1 and r["suppressed"] > 0, r))

        db_path = tmp / "persist.db"
        h = Harness(config, db_path)
        r = h.run(load_traffic("port_scan", from_pcap))
        stored = h.db.query_events()["total"]
        h.db.close()
        reopened = Database(db_path).query_events()["total"]
        rows.append(row(9, "Persistent event storage", "events identical after closing and reopening SQLite",
                        f"{stored} events before restart, {reopened} after", stored == reopened > 0))

        rows.append(dashboard_row(config, tmp))

        monitor = SystemMonitor()
        time.sleep(0.5)
        snap = monitor.snapshot()
        temp = snap["temperature_c"]
        rows.append(row(11, "System resource monitoring", "CPU, memory, disk, uptime reported; temperature or 'unavailable'",
                        f"CPU {snap['cpu']['percent']}%, mem {snap['memory']['percent']}%, disk {snap['disk']['percent']}%, "
                        f"temp {f'{temp} C' if temp is not None else 'unavailable'}, app RSS {snap['application']['rss_mb']} MB",
                        all(snap[k] is not None for k in ("cpu", "memory", "disk", "system_uptime_seconds"))))
    return rows


def dashboard_row(config, tmp):
    from main import build_runtime
    from nids.web import create_app

    cfg = {**config, "storage": {**config["storage"], "demo_database_path": str(tmp / "dash.db")}}
    runtime = build_runtime(cfg, "demo")
    runtime.processor.start()
    for meta in syn.normal_traffic(time.time(), 3, 20) + syn.port_scan(time.time()):
        runtime.processor.submit(meta)
    time.sleep(1.5)
    client = create_app(runtime).test_client()
    paths = ["/", "/api/status", "/api/statistics", "/api/traffic", "/api/protocols", "/api/events",
             "/api/events/export", "/api/devices", "/api/system", "/api/health"]
    started = time.perf_counter()
    codes = {p: client.get(p).status_code for p in paths}
    elapsed_ms = (time.perf_counter() - started) * 1000 / len(paths)
    alerts = client.get("/api/events?type=port_scan").json["data"]["total"]
    runtime.processor.stop()
    runtime.database.close()
    ok = all(c == 200 for c in codes.values()) and alerts == 1
    bad = [f"{p}={c}" for p, c in codes.items() if c != 200]
    return row(10, "Dashboard functionality", "all 10 dashboard/API routes return 200; alert visible via API",
               f"{len(paths) - len(bad)}/{len(paths)} routes OK {bad or ''}; port_scan alerts via API: {alerts}; "
               f"avg response {elapsed_ms:.1f} ms", ok)


def write_results(rows: list[dict], from_pcap: bool) -> None:
    RESULTS.mkdir(exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    label = platform_label()
    with open(RESULTS / "scenario_results.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[*rows[0].keys(), "input", "platform", "run_at"])
        writer.writeheader()
        for r in rows:
            writer.writerow({**r, "input": "pcap fixtures" if from_pcap else "synthetic metadata",
                             "platform": label, "run_at": stamp})
    headers = ["#", "Scenario", "Expected", "Actual", "Status", "Detection latency (ms)",
               "CPU % of one core at real-time rate", "RSS (MB)"]
    notes = ["", "Detection latency: wall time from processing the threshold-crossing packet to the event being "
             "stored in SQLite (max over the scenario's alerts).",
             "CPU %: process CPU seconds spent on the scenario divided by its traffic duration, i.e. the share of "
             "one core needed to monitor that traffic in real time. n/a for rows that are not traffic replays."]
    lines = [f"Scenario results: {stamp}, platform: {label}, input: {'PCAP fixtures' if from_pcap else 'synthetic metadata'}",
             "", "| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows:
        lines.append("| " + " | ".join(str(x) if x is not None else "n/a" for x in (
            r["#"], r["scenario"], r["expected_result"], r["actual_result"], r["status"],
            r["detection_latency_ms"], r["cpu_percent"], r["memory_rss_mb"])) + " |")
    lines += notes
    (RESULTS / "scenario_results.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from-pcap", action="store_true", help="round-trip each scenario through a PCAP file")
    parser.add_argument("--write-pcaps", action="store_true", help="only write PCAP fixtures and exit")
    args = parser.parse_args()
    if args.write_pcaps:
        for name in SCENARIO_TRAFFIC:
            load_traffic(name, from_pcap=True)
            print(f"wrote {FIXTURES / (name + '.pcap')}")
        return 0
    rows = run_all(args.from_pcap)
    write_results(rows, args.from_pcap)
    failed = [r for r in rows if r["status"] != "PASS"]
    print(f"\n{len(rows) - len(failed)}/{len(rows)} scenarios passed. CSV: results/scenario_results.csv")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
