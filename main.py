#!/usr/bin/env python3
"""Raspberry Pi NIDS entry point.

  python main.py --list-interfaces
  python main.py --interface eth0          # live monitoring (capture helper via sudo)
  python main.py --demo                    # synthetic traffic, no privileges
  python main.py --pcap fixture.pcap       # replay a PCAP file, no privileges
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler

from nids.analyzer import PacketProcessor
from nids.capture import LiveCapture, PcapReplay, choose_interface, list_interfaces
from nids.config import PROJECT_ROOT, ConfigError, load_config, resolve_path
from nids.database import Database
from nids.detector import Detector
from nids.statistics import TrafficStatistics
from nids.synthetic import SyntheticTraffic
from nids.system_monitor import SystemMonitor

log = logging.getLogger("nids")


@dataclass
class Runtime:
    config: dict
    mode: str
    stats: TrafficStatistics
    database: Database
    detector: Detector
    processor: PacketProcessor
    system_monitor: SystemMonitor
    source: object


def setup_logging(config: dict, verbose: bool = False) -> None:
    log_cfg = config["logging"]
    path = resolve_path(config, log_cfg["file"])
    path.parent.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    file_handler = RotatingFileHandler(path, maxBytes=int(log_cfg["max_bytes"]), backupCount=int(log_cfg["backup_count"]))
    console = logging.StreamHandler()
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else getattr(logging, str(log_cfg["level"]).upper(), logging.INFO))
    for handler in (file_handler, console):
        handler.setFormatter(fmt)
        root.addHandler(handler)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)  # no per-request log spam on the SD card


def build_runtime(config: dict, mode: str, interface: str | None = None, pcap: str | None = None) -> Runtime:
    db_key = "database_path" if mode == "live" else "demo_database_path"
    database = Database(resolve_path(config, config["storage"][db_key]))
    dash = config["dashboard"]
    stats = TrafficStatistics(history_points=int(dash["history_points"]), top_sources=int(dash["top_sources"]))
    detector = Detector(config, known_device_ips=database.known_device_ips())
    system_monitor = SystemMonitor(disk_path=resolve_path(config, config["storage"][db_key]).parent)
    processor = PacketProcessor(config, stats, detector, database, system_monitor, mode=mode,
                                timestamps_are_wall_clock=mode != "pcap")
    if mode == "live":
        source = LiveCapture(config, interface, processor, stats, system_monitor)
    elif mode == "pcap":
        source = PcapReplay(pcap, processor, stats)
    else:
        source = SyntheticTraffic(processor)
    return Runtime(config, mode, stats, database, detector, processor, system_monitor, source)


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Raspberry Pi Network Intrusion Detection System")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.yaml"), help="YAML configuration file")
    parser.add_argument("--interface", help="network interface to monitor (overrides config; 'auto' picks one)")
    parser.add_argument("--list-interfaces", action="store_true", help="show network interfaces and exit")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--demo", action="store_true", help="synthetic demonstration traffic (no privileges)")
    group.add_argument("--pcap", help="replay a PCAP file instead of live capture (no privileges)")
    parser.add_argument("--host", help="dashboard bind address (default from config: 127.0.0.1)")
    parser.add_argument("--port", type=int, help="dashboard port")
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.list_interfaces:
        for info in list_interfaces():
            print(f"{info['name']:<16} {info['kind']:<9} {'UP' if info['up'] else 'down':<5} "
                  f"mac={info['mac'] or '-':<18} ipv4={','.join(info['ipv4']) or '-'}")
        return 0
    if os.geteuid() == 0:
        print("Refusing to run the dashboard as root. Run as a normal user; only the capture helper is "
              "elevated (see capture.privilege_command in config.yaml).", file=sys.stderr)
        return 1

    overrides: dict = {}
    if args.host or args.port:
        overrides["dashboard"] = {k: v for k, v in (("host", args.host), ("port", args.port)) if v}
    try:
        config = load_config(args.config, overrides)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
    setup_logging(config, args.verbose)

    mode = "demo" if args.demo else "pcap" if args.pcap else "live"
    interface = None
    if mode == "live":
        try:
            interface = choose_interface(args.interface or config["capture"]["interface"])
        except ValueError as exc:
            log.error("%s", exc)
            return 1
    if mode == "pcap" and not os.path.isfile(args.pcap):
        log.error("PCAP file not found: %s", args.pcap)
        return 1

    runtime = build_runtime(config, mode, interface, args.pcap)
    if mode != "live":
        log.warning("%s MODE: traffic is %s and stored in the separate demo database",
                    mode.upper(), "synthetic" if mode == "demo" else "replayed from a file")

    from werkzeug.serving import make_server
    from nids.web import create_app

    host, port = config["dashboard"]["host"], int(config["dashboard"]["port"])
    try:
        server = make_server(host, port, create_app(runtime), threaded=True)
    except OSError as exc:
        log.error("cannot bind dashboard to %s:%s: %s", host, port, exc)
        return 1

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    runtime.processor.start()
    runtime.source.start()
    threading.Thread(target=server.serve_forever, name="dashboard", daemon=True).start()
    log.info("dashboard: http://%s:%s/  (mode=%s, interface=%s)", host, port, mode, runtime.source.interface)
    if host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("dashboard is reachable from the network at %s; it has no authentication", host)

    stop.wait()
    log.info("shutting down...")
    server.shutdown()
    runtime.source.stop()
    runtime.processor.stop()
    runtime.database.close()
    log.info("stopped cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
