#!/usr/bin/env python3
"""Export stored events, devices and performance samples to CSV for the project report.

  python scripts/export_results.py            # live database  -> results/live_*.csv
  python scripts/export_results.py --demo     # demo database  -> results/demo_*.csv
  python scripts/export_results.py --db path/to/file.db --out results/
"""

from __future__ import annotations

import argparse
import csv
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nids.config import ConfigError, load_config, resolve_path  # noqa: E402
from nids.database import Database  # noqa: E402

DEVICE_FIELDS = ["ip", "mac", "first_seen_time", "last_seen_time", "packet_count", "alert_count", "suspicious_count"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=str(ROOT / "config.yaml"))
    parser.add_argument("--demo", action="store_true", help="export the demo/PCAP database instead of the live one")
    parser.add_argument("--db", help="explicit database path (overrides --demo)")
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
    db_path = Path(args.db) if args.db else resolve_path(
        config, config["storage"]["demo_database_path" if args.demo else "database_path"])
    if not db_path.exists():
        print(f"No database at {db_path}. Run the monitor first.", file=sys.stderr)
        return 1

    prefix = "demo" if args.demo else "live" if not args.db else db_path.stem
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    db = Database(db_path)

    events_path = out / f"{prefix}_events_{stamp}.csv"
    events_path.write_text("".join(db.events_csv()))
    performance_path = out / f"{prefix}_performance_{stamp}.csv"
    performance_path.write_text("".join(db.performance_csv()))
    devices_path = out / f"{prefix}_devices_{stamp}.csv"
    with open(devices_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=DEVICE_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(db.list_devices(limit=100000))
    summary = db.event_counts()
    db.close()

    for path in (events_path, devices_path, performance_path):
        print(f"wrote {path} ({sum(1 for _ in open(path)) - 1} rows)")
    print(f"events by type: {summary['by_type']}")
    print(f"events by severity: {summary['by_severity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
