# Raspberry Pi Network Intrusion Detection System

CSE 525 Microcomputer Systems Design, final group project (University of Louisville).

A lightweight, rule-based **network intrusion detection system (NIDS)** that runs on a Raspberry Pi
using its built-in Ethernet or Wi-Fi. It captures packet metadata with Scapy, detects suspicious
traffic patterns, stores events in SQLite, and serves a real-time Flask/Chart.js dashboard with
Raspberry Pi system-health monitoring. Total hardware cost: **$0**. It uses only the Pi, its SD card
and power supply, and an existing network.

![Dashboard in demo mode (development computer)](docs/images/dashboard_demo_dev.png)

*Screenshot taken in demo mode on a development computer, not on a Raspberry Pi.*

## Features

| Area | What it does |
|---|---|
| Interface discovery | Lists interfaces with kind (ethernet / wifi / virtual), state, MAC and IPs; `auto` selection or `--interface` |
| Packet capture | Scapy raw-socket capture in a separate, minimally privileged helper process; optional kernel BPF filter |
| Packet analysis | IPv4/IPv6; TCP, UDP, ICMP, ICMPv6, ARP, IGMP and others; timestamps, IPs, ports, TCP flags, size. **Payloads are never kept** |
| Detection | Port scan, repeated connection attempts, SYN anomaly, ICMP anomaly, abnormal traffic volume, new device. Each rule has a configurable threshold, window, cooldown and severity |
| Storage | SQLite (WAL) events, devices and performance samples; filtering, pagination, CSV export, retention |
| Dashboard | Overview tiles, packets/s, bytes/s, protocols, top sources, alert table (filter, search, paging, CSV), devices, Pi health |
| Performance | CPU, memory, temperature, processing/pipeline/detection latency, app queue drops vs kernel drops, DB size; CSV export |
| Demo & tests | Synthetic scenarios (no network activity), PCAP fixtures, 71 automated tests, benchmark script |

## Important: what a Raspberry Pi can see

On a **switched network** a switch forwards each frame only to the port of its destination, so the
Pi **cannot automatically observe traffic between other devices**. This NIDS monitors traffic
**visible to the selected interface**:

* traffic to and from the Raspberry Pi itself (the main use case: scans or floods aimed at the Pi);
* broadcast and multicast traffic on the LAN (ARP, DHCP, mDNS, etc.), which is how most devices are discovered;
* on Wi-Fi in normal (managed) mode, only the Pi's own traffic plus broadcast/multicast.

Seeing all LAN traffic would need a switch with port mirroring (SPAN) or a network tap. This project
**does not** do ARP spoofing, interception or any monitoring of networks you are not authorised to
monitor, and it never modifies firewall rules, routing or network configuration.

## Alerts are "suspicious", not "confirmed"

Every alert is generated from traffic thresholds and is labelled `classification: suspicious` (or
`informational` for new devices). No alert claims a confirmed attack. For example,
*repeated connection attempts* means many TCP SYNs to the same service. It may be a brute-force
attempt or a misbehaving client; network metadata alone cannot confirm an authentication failure.

---

## Quick start

### 1. Install (on the Raspberry Pi)

Raspberry Pi OS (Bookworm or later, 32- or 64-bit), Python 3.11+.

```bash
git clone <your-repo-url> raspberry-pi-nids     # or copy the folder to the Pi
cd raspberry-pi-nids
./scripts/setup.sh            # apt packages + .venv + Python deps (use --no-apt to skip apt)
```

Manual equivalent:

```bash
sudo apt-get install -y python3-venv python3-pip libpcap0.8 tcpdump
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 2. Discover network interfaces

```bash
.venv/bin/python main.py --list-interfaces
```

Typical Pi output: `eth0` (ethernet), `wlan0` (wifi), `lo` (loopback).

### 3. Run the demonstration (no privileges, no network activity)

```bash
.venv/bin/python main.py --demo
```

Open http://127.0.0.1:8080. A yellow banner marks all data as **synthetic**. Demo traffic uses
RFC 5737 documentation addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and is stored in the
separate `data/demo.db`, never mixed with live results. A new attack scenario is injected every 20 s.

### 4. Start live monitoring

```bash
.venv/bin/python main.py --interface eth0     # or wlan0, or omit for config.yaml (default "auto")
```

The application itself runs as your normal user. Only the capture helper is started through `sudo`
(you may be asked for your password once). Stop with **Ctrl+C**, which shuts down gracefully: the
helper is terminated, pending device updates are flushed and the database is closed.

### 5. Replay a PCAP file (no privileges)

```bash
.venv/bin/python scripts/demo.py --write-pcaps            # creates results/fixtures/*.pcap
.venv/bin/python main.py --pcap results/fixtures/port_scan.pcap
```

---

## Accessing the dashboard from another computer

The dashboard binds to **127.0.0.1 only** by default and has no authentication. Recommended remote
access is SSH port forwarding. Run this on your laptop:

```bash
ssh -L 8080:127.0.0.1:8080 pi@<raspberry-pi-ip>
```

Then browse to http://127.0.0.1:8080 on the laptop. On a **trusted** network only, you may instead bind
to the Pi's address: `main.py --host 0.0.0.0` (or set `dashboard.host` in `config.yaml`). A warning is
logged when you do.

## Privileges (least privilege)

Raw packet capture needs `CAP_NET_RAW`. Instead of running the whole application as root:

* `main.py` **refuses to start as root**, so the Flask server never runs with root privileges;
* a small helper process (`python -m nids.capture`) is started with `capture.privilege_command`
  (default `sudo`). It only opens the raw socket, decodes headers and writes one JSON line of metadata
  per packet to a pipe;
* the unprivileged main process does everything else (detection, database, web server).

For unattended start (systemd), the service user needs passwordless sudo, which is the default for the
first user on Raspberry Pi OS. Setting `privilege_command: ""` runs the helper without elevation. That
only works where the helper can already open raw sockets; otherwise the dashboard reports
`capture_error` with the reason.

## Configuration

All settings live in [`config.yaml`](config.yaml) (commented). Every key is optional; missing keys use
defaults from `nids/config.py`, and invalid values are rejected at startup with a clear message.

| Setting | Default | Notes |
|---|---|---|
| `capture.interface` | `auto` | `eth0`, `wlan0`, ... (`--interface` overrides) |
| `capture.bpf_filter` | `""` | Kernel filter, e.g. `"not port 22"` to ignore your SSH session |
| `capture.queue_size` | 10000 | Bounded queue; overflow counted as *application queue drops* |
| `detection.port_scan` | 20 ports / 60 s | cooldown 300 s, medium |
| `detection.repeated_connections` | 20 SYNs to one IP:port / 60 s | cooldown 300 s, low |
| `detection.syn_anomaly` | 100 SYNs / 10 s | cooldown 120 s, high |
| `detection.icmp_anomaly` | 50 ICMP / 10 s | cooldown 120 s, medium; IPv6 neighbor discovery ignored |
| `detection.traffic_volume` | 5000 pkts or 10 MB / 10 s | cooldown 300 s, low |
| `detection.new_device` | local addresses only | informational |
| `detection.allowlist` | `[]` | IPs/CIDRs exempt from rules (e.g. your update mirror) |
| `storage.retention_days` | 30 | Older events, devices and samples are deleted hourly |
| `dashboard.host` / `port` | `127.0.0.1` / 8080 | `--host` / `--port` override |
| `dashboard.refresh_interval_seconds` | 2 | Browser polling interval |

**Tuning:** to make a rule more sensitive, lower `threshold` or raise `window_seconds`. If a busy
legitimate host triggers `traffic_volume`, add it to `allowlist` or raise the thresholds. Use
`bpf_filter` to drop uninteresting traffic in the kernel, which is the cheapest way to save CPU on a Pi.

## REST API

All JSON responses use `{"status": "ok", "data": ...}` or `{"status": "error", "error": {"message": ...}}`
with proper HTTP codes (400 invalid input, 404, 405, 503 unhealthy). No file paths, commands or other
configuration details are exposed.

| Endpoint | Description |
|---|---|
| `GET /api/status` | Mode, interface, monitoring status, uptime, version |
| `GET /api/statistics` | Packet/byte totals, rates, latency, queue and kernel drops, event counts, device count, DB size |
| `GET /api/traffic?limit=10` | Per-second history (bounded) and top source IPs |
| `GET /api/protocols` | Packet count per protocol |
| `GET /api/events` | Events. Filters: `severity`, `type`, `src_ip`, `since`, `until` (Unix time or ISO-8601), `search`; paging: `page`, `page_size` (max 500) |
| `GET /api/events/export` | Same filters, CSV download |
| `GET /api/devices?limit=200` | Observed devices with alert counts |
| `GET /api/system` | CPU, memory, disk, temperature, uptime, app and capture-helper resource usage |
| `GET /api/health` | Database / processor / capture checks (200 or 503) |
| `GET /api/performance/export` | Stored performance samples as CSV |

Example: `curl -s 'http://127.0.0.1:8080/api/events?severity=high&page_size=10'`

## Tests, scenarios and benchmarks

```bash
.venv/bin/python -m pytest -q tests          # 71 automated tests (detector, database, config, API, parser)
.venv/bin/python scripts/demo.py             # 11 demonstration scenarios -> results/scenario_results.{csv,md}
.venv/bin/python scripts/demo.py --from-pcap # same scenarios round-tripped through PCAP files + Scapy parser
.venv/bin/python scripts/benchmark.py        # throughput/latency at 100 to 20000 pkt/s -> results/benchmark_*.csv
.venv/bin/python scripts/export_results.py   # live DB -> results/live_{events,devices,performance}_*.csv
.venv/bin/python scripts/export_results.py --demo
```

Every results CSV records the platform it ran on (the Pi model from `/proc/device-tree/model`, or
"development computer, not a Raspberry Pi"). See [docs/testing.md](docs/testing.md).

## Run at boot (optional, systemd)

```bash
sudo cp deploy/raspberry-pi-nids.service /etc/systemd/system/   # edit User/paths first
sudo systemctl daemon-reload
sudo systemctl enable --now raspberry-pi-nids
journalctl -u raspberry-pi-nids -f
sudo systemctl stop raspberry-pi-nids        # graceful stop
```

## Repository layout

```
main.py                  entry point (CLI, wiring, graceful shutdown)
config.yaml              documented configuration
nids/
  config.py              YAML loading, defaults, validation
  models.py              PacketMeta and DetectionEvent records
  capture.py             interface discovery, privileged capture helper, live and PCAP sources
  analyzer.py            Scapy packet -> metadata; processing thread (queue -> stats/detector/DB)
  detector.py            detection rules, cooldowns, bounded state, device tracking
  statistics.py          thread-safe counters, rates, bounded history, latency
  database.py            SQLite events/devices/performance, filters, CSV, retention
  system_monitor.py      CPU/memory/disk/temperature/uptime via psutil and sysfs
  synthetic.py           synthetic scenarios, PCAP fixture builder, live demo source
  web.py                 Flask REST API and dashboard route
templates/dashboard.html, static/{css,js,vendor}   dashboard (Chart.js served locally)
scripts/                 setup.sh, demo.py, benchmark.py, export_results.py
deploy/                  optional systemd unit
tests/                   pytest suite
docs/                    architecture.md, testing.md, report_evidence.md
data/ logs/ results/     runtime output (databases and logs are git-ignored)
```

## Known limitations

* Scapy decodes in Python, so on a Raspberry Pi the capture helper (not the detector) is the
  throughput limit. Measure it on your hardware (see docs/report_evidence.md) and use `bpf_filter` under heavy load.
* On the loopback interface Linux delivers each packet twice (outgoing and incoming copies); physical
  interfaces do not.
* Detection is threshold-based. Spoofed-source floods spread across many IPs evade per-source rules
  (state is bounded by `max_tracked_sources` to protect memory).
* The dashboard has no authentication; keep it on localhost or a trusted network.
