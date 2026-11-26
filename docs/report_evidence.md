# Final Report: Evidence Collection Guide

This lists exactly what to collect on the **Raspberry Pi** for each part of the report. Everything
below assumes the project is in `~/raspberry-pi-nids` and the venv is set up (`./scripts/setup.sh`).

> **Honesty rule:** results currently in `results/` were produced on a development computer
> (their `platform` column says so). Re-run every command below **on the Pi** and use those files.
> Do not present development-computer numbers as Raspberry Pi measurements.

> **Authorised traffic only:** live tests must target **your own Raspberry Pi** on a network you own or
> administer, with your group's consent. Never scan or flood other devices or public networks.

Create a folder for evidence: `mkdir -p ~/evidence`.

---

## Part 1: Raspberry Pi and Network Configuration

| Evidence | Command / action |
|---|---|
| Pi model and OS | `cat /proc/device-tree/model; echo; cat /etc/os-release \| head -4; uname -a` |
| ARM CPU | `lscpu \| head -15` (shows `aarch64`/`armv7l`, Cortex-A cores) |
| Memory / storage | `free -h; df -h /` |
| Network interfaces | `ip -br addr` and `.venv/bin/python main.py --list-interfaces` |
| Link details | `ethtool eth0 \| grep -E 'Speed\|Link'` (Ethernet); `iw dev wlan0 link` (Wi-Fi) |
| Python and libraries | `.venv/bin/python --version; .venv/bin/pip freeze \| grep -iE 'scapy\|flask\|psutil\|pyyaml'` |
| Setup log | `./scripts/setup.sh 2>&1 \| tee ~/evidence/setup.log` |

Screenshots: terminal showing the commands above; a photo of the Pi connected via Ethernet (optional).
Explain in the report why the Pi only sees traffic to/from itself plus broadcast/multicast on a
switched network (README, "What a Raspberry Pi can see").

## Part 2: Network Packet Capture

1. Start live monitoring: `.venv/bin/python main.py --interface eth0 2>&1 | tee ~/evidence/live_run.log`
2. From your laptop: `ssh -L 8080:127.0.0.1:8080 <user>@<pi-ip>`, then open http://127.0.0.1:8080
3. Generate ordinary traffic: browse to the dashboard, `ping <pi-ip>` from the laptop, `curl https://example.com` on the Pi.

| Evidence | How |
|---|---|
| Privilege separation | `ps -o user,pid,cmd -C python3,python \| grep -E 'main.py\|nids.capture'` shows `root` only for the helper |
| Packet metadata | `curl -s 127.0.0.1:8080/api/statistics \| python3 -m json.tool` |
| Protocol identification | `curl -s 127.0.0.1:8080/api/protocols` + screenshot of the protocol chart |
| Rates | Screenshot of packets/s and bytes/s charts |
| Malformed handling | `malformed_packets` in `/api/statistics` |
| Capture log | `grep -E 'capture helper\|processor' logs/nids.log` |

**Capture throughput (key embedded-systems measurement):** from the laptop, `sudo ping -f -c 20000 <pi-ip>`
(flood ping against your own Pi only), then repeat with `-c 100000`. During each run note packets/s, CPU,
temperature, **kernel drops** and **app queue drops** on the dashboard, then export:
`curl -s 127.0.0.1:8080/api/performance/export > ~/evidence/perf_flood.csv`.
Kernel drops > 0 means Scapy in the helper could not keep up; app queue drops > 0 means the detector
could not. Try again with `capture.bpf_filter: "icmp"` and compare CPU.

## Part 3: Intrusion Detection

**A. Reproducible synthetic scenarios (required):**
```bash
.venv/bin/python scripts/demo.py 2>&1 | tee ~/evidence/scenarios.log
.venv/bin/python scripts/demo.py --from-pcap 2>&1 | tee ~/evidence/scenarios_pcap.log
```
Outputs `results/scenario_results.csv` and `.md`, the results table for the report.

**B. Controlled live tests against your own Pi (recommended)**, from the laptop while live monitoring runs:

| Rule | Laptop command (target = your Pi only) | Expected alert |
|---|---|---|
| Port scan | `nmap -sS -p 1-200 <pi-ip>` (or `nmap -sT ...` without root) | `port_scan` (medium) |
| Repeated connections | `for i in $(seq 30); do nc -z -w1 <pi-ip> 22; sleep 0.5; done` | `repeated_connections` (low) |
| SYN anomaly | `sudo nmap -sS -p 1-1000 -T4 <pi-ip>` (>= 100 SYN in 10 s) | `syn_anomaly` (high) + `port_scan` |
| ICMP anomaly | `sudo ping -f -c 500 <pi-ip>` (or `ping -i 0.05 -c 200 <pi-ip>`) | `icmp_anomaly` (medium) |
| Traffic volume | `sudo ping -f -s 1400 -c 8000 <pi-ip>` or copy a large file via `scp` | `traffic_volume` (low) |
| New device | connect a phone to the same network/ping the Pi from it | `new_device` (informational) |
| Duplicate prevention | repeat the port scan within 5 min | no second `port_scan` alert |

Evidence per test: screenshot of the alert table row, `grep -E 'WARNING|INFO.*\[(LOW|MEDIUM|HIGH)' logs/nids.log`,
and `curl -s '127.0.0.1:8080/api/events?type=port_scan' | python3 -m json.tool` showing metadata.
Record the clock time when you start each command and compare with the alert timestamp
(detection delay = alert time - start time).

## Part 4: Event Logging and Dashboard

| Evidence | How |
|---|---|
| Full dashboard | Screenshots of each section: overview, charts, alerts, devices, system health |
| Filtering/search/paging | Screenshot with severity = high filter; search for an IP; page 2 |
| CSV export | Click *Export CSV*; or `.venv/bin/python scripts/export_results.py` (writes `results/live_*.csv`) |
| Persistence | Stop (Ctrl+C), restart, show the same events still listed; `sqlite3 data/nids.db 'select count(*) from events'` |
| Log rotation | `ls -l logs/` (rotates at 1 MiB, 3 backups) |
| API | `curl -s 127.0.0.1:8080/api/health`, `/api/status`, `/api/system` |
| Remote access | Screenshot of the laptop browser using the SSH tunnel |
| Demo separation | Screenshot of `main.py --demo` with the yellow SYNTHETIC banner |

## Part 5: System Integration and Testing

```bash
.venv/bin/python -m pytest -v tests 2>&1 | tee ~/evidence/pytest.log
.venv/bin/python scripts/benchmark.py 2>&1 | tee ~/evidence/benchmark.log      # writes results/benchmark_*.csv
```

Long-run stability (embedded resource management): run live monitoring for >= 1 hour, then
`curl -s 127.0.0.1:8080/api/performance/export > ~/evidence/perf_1h.csv`. Plot CPU %, app RSS,
temperature and database size over time. A flat RSS line demonstrates bounded memory.
Also record `vcgencmd measure_temp` and `vcgencmd get_throttled` before/after (0x0 = no throttling).

Graceful stop: `kill -TERM <pid>` (or `systemctl stop raspberry-pi-nids`), then show "stopped cleanly" in the log.

Optional boot test: install the systemd unit (README) and reboot; show `systemctl status raspberry-pi-nids`.

## Results

Include these tables, generated **on the Pi**:

1. **Scenario results:** `results/scenario_results.md` (test scenario, expected result, actual
   result, pass/fail, detection latency, CPU utilisation, memory utilisation).
2. **Live test results:** same columns, filled in by hand from Part 3B (expected alert, observed
   alert, pass/fail, delay, CPU and RAM from the dashboard at that time).
3. **Benchmark:** `results/benchmark_*.csv` (offered vs achieved packets/s, queue drops, latency, CPU, RSS).
4. **Capture throughput:** Part 2 flood results (packets/s at which kernel drops begin).
5. **Long-run resource use:** `perf_1h.csv` chart.

Template for live results:

| Test scenario | Expected result | Actual result | Pass/Fail | Detection latency | CPU % | Memory % |
|---|---|---|---|---|---|---|
| Port scan (nmap -sS 1-200) | port_scan alert, medium | | | | | |
| Repeated connections (30x nc :22) | repeated_connections alert, low | | | | | |
| SYN anomaly | syn_anomaly alert, high | | | | | |
| ICMP flood | icmp_anomaly alert, medium | | | | | |
| Traffic volume | traffic_volume alert, low | | | | | |
| New device | new_device informational | | | | | |
| Repeat scan within cooldown | no duplicate alert | | | | | |

## Conclusion

Support each claim with the evidence above:
* **ARM/embedded:** CPU and memory headroom on the Pi (benchmark + 1 h run), temperature, no throttling.
* **Real-time processing:** detection latency (ms) and pipeline latency from `/api/statistics`.
* **Resource management:** bounded queue (drops counted, not unbounded growth), flat RSS, DB size growth.
* **Limitations (state honestly):** switched-network visibility, Scapy throughput ceiling on the Pi,
  threshold-based detection (false positives/negatives, spoofed sources), no dashboard authentication.
* **Future work:** port mirroring/tap, AF_PACKET/eBPF capture for higher rates, authentication logs
  (e.g. SSH `journalctl`) to confirm brute-force attempts, adaptive thresholds.
