#!/usr/bin/env python3
"""Benchmark the processing pipeline at different synthetic packet rates.

Two measurements:
  * engine:   PacketProcessor.process() called directly as fast as possible
              (upper bound of the detection engine, no threading/queue overhead).
  * pipeline: a producer thread offers packets at a fixed rate into the bounded queue;
              the real processor thread consumes them. Reports achieved rate,
              application queue drops and latency.

The producer shares the Python GIL with the processor, so pipeline figures are a
conservative lower bound. Live capture adds Scapy decoding in the separate helper
process, which is usually the real bottleneck on a Raspberry Pi (see docs).

  python scripts/benchmark.py                       # default rates, 5 s each
  python scripts/benchmark.py --rates 500 2000 --duration 10
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nids import synthetic as syn  # noqa: E402
from nids.analyzer import PacketProcessor  # noqa: E402
from nids.config import load_config  # noqa: E402
from nids.database import Database  # noqa: E402
from nids.detector import Detector  # noqa: E402
from nids.statistics import TrafficStatistics  # noqa: E402
from scripts.demo import platform_label  # noqa: E402

PROCESS = psutil.Process()


def traffic_pool(size: int = 20000) -> list:
    """Mostly normal traffic with periodic attack bursts so every rule does real work."""
    pool = syn.normal_traffic(0, size / 100, 100)
    attacks = syn.port_scan(0, attacker="203.0.113.90") + syn.icmp_flood(0, attacker="203.0.113.91") + \
        syn.syn_anomaly(0, attacker="203.0.113.92")
    step = max(1, len(pool) // len(attacks))
    for i, meta in enumerate(attacks):
        pool.insert(i * step, meta)
    return pool


def build(config: dict, db_path: Path):
    stats = TrafficStatistics()
    db = Database(db_path)
    return PacketProcessor(config, stats, Detector(config), db, mode="demo"), stats, db


def bench_engine(config: dict, tmp: Path, packets: int) -> dict:
    processor, stats, db = build(config, tmp / "engine.db")
    pool = traffic_pool()
    base = time.time()
    metas = [dataclasses.replace(pool[i % len(pool)], timestamp=base + i / 5000) for i in range(packets)]
    cpu0, wall0 = time.process_time(), time.perf_counter()
    for meta in metas:
        processor.process(meta)
    wall = time.perf_counter() - wall0
    cpu = time.process_time() - cpu0
    lat = stats.latency_summary()
    db.close()
    return {"test": "engine (max throughput)", "offered_pps": "unpaced", "duration_s": round(wall, 2),
            "offered_packets": packets, "processed_packets": stats.total_packets,
            "achieved_pps": round(stats.total_packets / wall), "app_queue_drops": 0, "drop_percent": 0.0,
            "avg_processing_ms": lat["processing_avg_ms"], "p95_processing_ms": lat["processing_p95_ms"],
            "avg_pipeline_ms": None, "p95_pipeline_ms": None, "avg_detection_ms": lat["detection_avg_ms"],
            "cpu_percent": round(cpu / wall * 100, 1), "rss_mb": round(PROCESS.memory_info().rss / 2**20, 1)}


def bench_rate(config: dict, tmp: Path, rate: int, duration: float) -> dict:
    processor, stats, db = build(config, tmp / f"rate{rate}.db")
    processor.start()
    pool = traffic_pool()
    tick = 0.01
    sent = 0
    cpu0, wall0 = time.process_time(), time.perf_counter()
    start = time.time()
    next_tick = time.perf_counter()
    while time.perf_counter() - wall0 < duration:
        due = int((time.perf_counter() - wall0) * rate) - sent
        now = time.time()
        for _ in range(max(0, due)):
            processor.submit(dataclasses.replace(pool[sent % len(pool)], timestamp=now))
            sent += 1
        next_tick += tick
        time.sleep(max(0.0, next_tick - time.perf_counter()))  # paced, not busy-waiting
    deadline = time.perf_counter() + 10
    while not processor.queue.empty() and time.perf_counter() < deadline:
        time.sleep(0.01)
    wall = time.perf_counter() - wall0
    cpu = time.process_time() - cpu0
    elapsed = time.time() - start  # measured before stop(): its 1 s queue timeout is not processing time
    snap = stats.snapshot()
    processor.stop()
    lat = snap["latency"]
    db.close()
    return {"test": "pipeline (paced)", "offered_pps": rate, "duration_s": round(elapsed, 2),
            "offered_packets": sent, "processed_packets": snap["total_packets"],
            "achieved_pps": round(snap["total_packets"] / elapsed), "app_queue_drops": snap["app_queue_drops"],
            "drop_percent": round(100 * snap["app_queue_drops"] / sent, 2) if sent else 0.0,
            "avg_processing_ms": lat["processing_avg_ms"], "p95_processing_ms": lat["processing_p95_ms"],
            "avg_pipeline_ms": lat["pipeline_avg_ms"], "p95_pipeline_ms": lat["pipeline_p95_ms"],
            "avg_detection_ms": lat["detection_avg_ms"], "cpu_percent": round(cpu / wall * 100, 1),
            "rss_mb": round(PROCESS.memory_info().rss / 2**20, 1)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rates", type=int, nargs="+", default=[100, 500, 1000, 2000, 5000, 10000, 20000])
    parser.add_argument("--duration", type=float, default=5.0, help="seconds per paced rate")
    parser.add_argument("--engine-packets", type=int, default=100000)
    parser.add_argument("--output", default=None, help="CSV path (default results/benchmark_<timestamp>.csv)")
    args = parser.parse_args()
    if any(r <= 0 for r in args.rates) or args.duration <= 0:
        parser.error("rates and duration must be positive")

    config = load_config(ROOT / "config.yaml")
    rows = []
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        print("engine benchmark...", flush=True)
        rows.append(bench_engine(config, tmp, args.engine_packets))
        for rate in args.rates:
            print(f"pipeline at {rate} pkt/s for {args.duration:g}s...", flush=True)
            rows.append(bench_rate(config, tmp, rate, args.duration))

    out = Path(args.output) if args.output else ROOT / "results" / f"benchmark_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    label, stamp = platform_label(), time.strftime("%Y-%m-%d %H:%M:%S")
    with open(out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[*rows[0].keys(), "platform", "run_at"])
        writer.writeheader()
        writer.writerows({**r, "platform": label, "run_at": stamp} for r in rows)

    print(f"\nPlatform: {label}")
    cols = ["test", "offered_pps", "achieved_pps", "app_queue_drops", "drop_percent", "avg_processing_ms",
            "p95_pipeline_ms", "cpu_percent", "rss_mb"]
    print("  ".join(f"{c:>17}" for c in cols))
    for r in rows:
        print("  ".join(f"{str(r[c] if r[c] is not None else 'n/a'):>17}" for c in cols))
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
