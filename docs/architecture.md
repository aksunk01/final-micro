# Architecture

## Implementation plan (as executed)

1. Examine repository: it was empty, so the project specification was the sole reference.
2. Core records and configuration: `models.py`, `config.py` (YAML + validated defaults).
3. Packet path: `analyzer.parse_packet` (Scapy to metadata), `capture.py` (interface discovery,
   privileged helper, live and PCAP sources), bounded queue and processor thread.
4. Detection engine (`detector.py`) with bounded sliding windows, cooldowns and cleanup.
5. Persistence (`database.py`), statistics (`statistics.py`), system monitor (`system_monitor.py`).
6. Flask API (`web.py`) and dashboard (`templates/`, `static/`).
7. Synthetic traffic (`synthetic.py`), demo scenarios, benchmark, export scripts.
8. Tests, setup script, systemd unit, documentation; run everything and fix defects.

## Process and thread layout

```
 ┌───────────────────────────── privileged (sudo) ─────────────────────────────┐
 │  capture helper process: python -m nids.capture --interface eth0            │
 │   PF_PACKET socket (+ optional kernel BPF filter)                           │
 │   -> parse_packet(): headers only, payload discarded                        │
 │   -> one JSON line per packet on stdout, plus a stats line every 2 s        │
 │      (kernel packets/drops via PACKET_STATISTICS, malformed count)          │
 └──────────────────────────────────────┬──────────────────────────────────────┘
                                        │ pipe
 ┌──────────────────────── unprivileged main process ──────────────────────────┐
 │ capture-reader thread ── PacketProcessor.submit() ──► bounded queue.Queue    │
 │                                (put_nowait; full -> app_queue_drops += 1)   │
 │                                                          │                  │
 │ packet-processor thread ◄────────────────────────────────┘  (blocking get)   │
 │   TrafficStatistics.record_packet  (locked counters, bounded tables)        │
 │   Detector.observe                 (rules, cooldowns, device tracker)       │
 │   Database.insert_event            (SQLite, one locked connection, WAL)     │
 │   maintenance ~1 s: rate sample, device flush (5 s), perf sample (10 s),    │
 │                     state cleanup, retention (hourly)                       │
 │                                                                             │
 │ dashboard thread: werkzeug server -> Flask -> read-only snapshots           │
 └─────────────────────────────────────────────────────────────────────────────┘
```

Alternative sources feed the **same** queue and processor:
`PcapReplay` (reads a file, lossless back-pressure) and `SyntheticTraffic` (demo mode).

### Why a helper process instead of a capture thread
* Least privilege: only ~100 lines run with `CAP_NET_RAW`; Flask and SQLite never do.
* Scapy decoding is CPU-heavy. In a separate process it runs on another core of the Pi's
  quad-core CPU instead of competing with detection and the web server for the GIL.
* A dashboard request can never block capture; if the main process stalls, the kernel buffer and
  then the bounded queue absorb or count the overload.

## Detection engine

All rules share one pattern (`detector.Rule`): a key (usually source IP), a per-key
`deque(maxlen=threshold)` of timestamps, and an alert when the deque is full and its oldest entry
lies inside the window. Capping the deque at the threshold means memory per key is O(threshold)
regardless of attack rate. Time comes from packet timestamps, so PCAP replay and synthetic tests are
deterministic.

| Rule | Key | Counts | Default |
|---|---|---|---|
| port_scan | src IP | distinct dst ports of TCP-without-ACK or UDP (`OrderedDict` port -> last seen) | 20 / 60 s, medium |
| repeated_connections | (src, dst, dport) | TCP SYN without ACK | 20 / 60 s, low |
| syn_anomaly | src IP | TCP SYN without ACK | 100 / 10 s, high |
| icmp_anomaly | src IP | ICMP and ICMPv6 except neighbor discovery (types 133-137) | 50 / 10 s, medium |
| traffic_volume | src IP | packets (threshold) or running byte sum (byte_threshold) | 5000 pkts or 10 MB / 10 s, low |
| new_device | src IP | first sighting of a private/link-local address (MAC recorded when available) | informational |

* **Cooldown:** `last_alert[key]`; repeats inside `cooldown_seconds` are counted as `suppressed_alerts`.
* **Cleanup:** every `cleanup_interval_seconds` (packet time, plus wall time when idle), keys whose
  newest entry is outside the window and expired cooldowns are deleted.
* **Bounds:** `max_tracked_sources` per rule (new keys beyond it are counted as `untracked_sources`
  rather than tracked); `new_device.max_devices`; statistics tables trimmed to the busiest half at 2000
  sources; history `deque(maxlen=history_points)`; latency samples `deque(maxlen=2000)`.
* **Allowlist:** CIDRs exempt from rules 1-5 (device tracking still records them).
* Every event carries `classification` (`suspicious` / `informational`), evidence in `metadata`
  (threshold, window, observed span, sample ports, rates) and a human-readable description.

## Storage

SQLite in WAL mode with `synchronous=NORMAL` (fewer fsyncs, which is gentler on SD cards). Tables:
`events`, `devices` (upserted in 5 s batches instead of per packet), `performance` (one JSON sample
every 10 s). A single connection is shared under a lock: the write rate is a few rows per second, so
pooling would add complexity for no gain. Demo/PCAP results use a different database file.

## Performance metrics

| Metric | Source |
|---|---|
| CPU, memory, disk, temperature, uptime | psutil, `/sys/class/thermal/thermal_zone0/temp` |
| App CPU / RSS / threads; helper RSS | psutil on own PID and helper PID |
| Packets/s, bytes/s | 1 s samples of counters |
| Processing latency | `perf_counter` around `PacketProcessor.process` |
| Pipeline latency | processing finished minus kernel capture timestamp (includes pipe and queue) |
| Detection latency | event stored minus capture timestamp of the triggering packet |
| Application queue drops | `queue.Full` in `submit` (our software, main process) |
| Kernel drops | `PACKET_STATISTICS.tp_drops` from the helper's socket (socket buffer overrun before Scapy reads) |
| Database size | file size of DB + WAL |

**Queue drops vs kernel drops:** a kernel drop means the helper (Scapy) did not read the socket fast
enough and the kernel discarded the frame. An application queue drop means the frame was captured
and decoded, but the main process's processor fell behind and the bounded queue was full.
