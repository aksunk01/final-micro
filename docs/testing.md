# Testing

All tests use synthetic data or PCAP files built from synthetic data. None of them sends packets
to, scans, or otherwise touches any external device.

## Automated tests (`pytest`)

```bash
.venv/bin/python -m pytest -q tests
```

| File | Covers |
|---|---|
| `test_config.py` | defaults, shipped config, partial-file merge, path resolution, 9 invalid-value cases, unreadable/invalid YAML |
| `test_detector.py` | every rule; **threshold boundaries** (N-1 vs N); **expired windows** (slow scan never alerts); established-traffic false-positive checks; **duplicate suppression** and re-alert after cooldown; **memory cleanup**; bounded state under 5000 spoofed sources and a 5000-packet flood; new-device once and persistence of known devices; local-only filtering; allowlist; disabled rules; packets with missing fields |
| `test_analyzer.py` | Scapy parsing of TCP/UDP/ICMP/ARP/IPv6/ICMPv6 from raw bytes, unknown and truncated frames, payload never retained, synthetic to PCAP to parse round trip, **malformed metadata** rejection, queue-drop counting and end-to-end event storage |
| `test_database.py` | filters (severity, type, src IP, since/until, search), pagination, SQL-injection-safe search, CSV quoting, persistence across reopen, device upsert merge, retention, 8 concurrent writer threads, performance CSV |
| `test_api.py` | all endpoints return the JSON envelope, health 503 when the processor is down, dashboard page and local Chart.js, 7 invalid-input 400 cases, CSV exports, 404/405 JSON, **no sensitive config** in responses |

## Demonstration scenarios

```bash
.venv/bin/python scripts/demo.py               # synthetic metadata
.venv/bin/python scripts/demo.py --from-pcap   # each scenario written to results/fixtures/*.pcap and re-parsed
```

Writes `results/scenario_results.csv` and `results/scenario_results.md` (the report's results table).
Scenarios: 1 normal traffic, 2 port scan, 3 repeated connection attempts, 4 SYN anomaly, 5 ICMP flood,
6 traffic volume, 7 new device, 8 duplicate alert prevention, 9 persistent storage (close and reopen
SQLite), 10 dashboard functionality (all routes through Flask), 11 system resource monitoring.
Attack scenarios are mixed with normal background traffic.

Column definitions:
* **Detection latency (ms):** wall time from processing the threshold-crossing packet to the event
  being committed to SQLite.
* **Time to detect (traffic s):** time from the first attack packet to the alert, measured in traffic
  time (how much of the attack had to happen first; governed by the thresholds).
* **CPU %:** CPU seconds used for the scenario divided by the scenario's traffic duration, i.e. the
  share of one core required to keep up with that traffic in real time.

Note on scenario 4: a SYN flood against one port also satisfies the repeated-connection rule, so
both alerts appear. This is expected.

## Benchmark

```bash
.venv/bin/python scripts/benchmark.py                          # 100 to 20000 pkt/s, 5 s each
.venv/bin/python scripts/benchmark.py --rates 500 1000 --duration 30
```

* `engine` row: `PacketProcessor.process()` as fast as possible, the upper bound of the detection engine.
* `pipeline` rows: a paced producer feeds the bounded queue, and the real processor thread consumes it.
  The producer shares the GIL, so results are conservative.
* The benchmark does **not** include Scapy decoding. For live capture, measure helper throughput
  on the Pi (docs/report_evidence.md, Part 2).

## Manual live-capture check

Development-machine verification of the real capture path was done inside an unprivileged
user and network namespace (`unshare -rn`), which gives `CAP_NET_RAW` only for a private, isolated
loopback interface and touches no real network:

```bash
unshare -rn bash -c 'ip link set lo up; .venv/bin/python -m nids.capture --interface lo & sleep 2; ping -c 3 127.0.0.1; sleep 3; kill %1'
```

The helper emitted ICMP, ICMPv6, TCP (SYN, RST/ACK) and UDP metadata lines. On the Raspberry Pi,
use the procedure in report_evidence.md instead.

## Results recorded so far

`results/scenario_results*.csv|md` and `results/benchmark_*.csv` currently in the repository were
produced on an **x86_64 Linux development computer**, not on a Raspberry Pi; each file says so in
its `platform` column. Re-run them on the Pi for the report.
