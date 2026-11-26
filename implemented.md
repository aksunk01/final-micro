# Implementation Summary

The NIDS is built and runs end to end on a development computer: all 71 automated tests pass and all
11 demo scenarios pass. **None of it has been run on a Raspberry Pi yet.** Every result so far comes
from an x86_64 Linux machine, and each results file says so in its `platform` column.

## What's implemented

- **Capture:** interfaces are found automatically or chosen with `--interface`, Ethernet or Wi-Fi. A
  small capture process is the only part started with `sudo`. It reads packets with Scapy and passes
  only header details (no payloads) to the main app, which runs as a normal user and refuses to start
  as root.
- **Processing:** IPv4 and IPv6; TCP, UDP, ICMP, ICMPv6, ARP and others. Packets go through a
  fixed-size queue to a separate processing thread, so the dashboard can't slow capture down. Packets
  dropped because the app fell behind are counted separately from packets the kernel dropped.
- **Detection rules:** port scan, repeated connection attempts, SYN anomaly, ICMP anomaly, traffic
  volume, and new device (informational). Each has its own threshold, time window, cooldown and
  severity in `config.yaml`. Alerts are labelled "suspicious" or "informational", never "confirmed".
  Memory used by tracking stays bounded even under a flood.
- **Storage:** SQLite for events, devices and performance samples, with filtering, paging, CSV export
  and data retention. Logs rotate at 1 MiB.
- **Dashboard and API:** dark Chart.js dashboard (served locally, no internet needed) with all
  requested sections, plus the 9 requested endpoints and one extra, `/api/performance/export`. It binds
  to localhost by default.
- **Demo:** synthetic traffic uses reserved documentation IP addresses (RFC 5737), shows a yellow
  "SYNTHETIC" banner and is stored in a separate `data/demo.db`. PCAP replay also works.

## Startup commands

```bash
./scripts/setup.sh                                   # on the Pi
.venv/bin/python main.py --list-interfaces
.venv/bin/python main.py --demo                      # no privileges
.venv/bin/python main.py --interface eth0            # live monitoring
.venv/bin/python -m pytest -q tests
.venv/bin/python scripts/demo.py                     # results/scenario_results.{csv,md}
.venv/bin/python scripts/benchmark.py
.venv/bin/python scripts/export_results.py
```

Remote access: `ssh -L 8080:127.0.0.1:8080 pi@<pi-ip>`, then open http://127.0.0.1:8080.

## Results on the development computer

- **Tests:** 71 passed.
- **Scenarios:** 11/11 passed, both from synthetic data and when round-tripped through PCAP files.
  Alerts were stored about 0.1–0.2 ms after the triggering packet.
- **Benchmark:** the detection engine alone handled about 119k packets/s. The full pipeline kept up at
  every rate from 100 to 20,000 packets/s with no queue drops, using about 50% CPU at 20k packets/s.
- **Live capture:** without sudo on the development computer, the real capture path was tested inside
  an isolated network namespace on its own loopback interface. It captured ICMP, ICMPv6, TCP and UDP
  correctly.
- **Bugs found and fixed:** live capture failed to open its socket because of a missing Scapy import.
  The benchmark understated throughput by about 17%. The demo's CPU column showed meaningless values
  like 545%; it now shows the share of one CPU core needed to keep up with the traffic in real time.
- **Dashboard:** a headless-browser screenshot of the populated page was used to fix two layout
  problems. The screenshot is at `docs/images/dashboard_demo_dev.png`, labelled as taken on a
  development computer.

## Still needs the Raspberry Pi

1. Run the setup script and live capture on the Pi's `eth0`/`wlan0` with sudo. That full startup path
   has never actually run.
2. Measure how fast the capture process can go on the Pi. Scapy will likely be the bottleneck there;
   the benchmark covers detection only, not Scapy decoding.
3. Re-run the tests, scenarios and benchmark on the Pi, and do a one-hour run to show memory stays flat.
4. Check that CPU temperature reads correctly on the Pi.

`docs/report_evidence.md` lists the exact commands and screenshots for Parts 1–5, Results and
Conclusion, with a blank results table for the live tests.

## Demo for the professor

1. SSH into the Pi with the port forward above and run `.venv/bin/python main.py --demo`. Point out the
   SYNTHETIC banner; a new attack scenario appears every 20 s.
2. Run `.venv/bin/python scripts/demo.py` in a second terminal and show the 11-row pass/fail table.
3. Stop the demo (Ctrl+C) and start `main.py --interface eth0`. From your own laptop, scan only your
   own Pi (`nmap -sT -p 1-200 <pi-ip>`, then `ping -i 0.05 -c 200 <pi-ip>`). Show the alerts appearing
   live.
4. Filter the alerts, export a CSV, and show the system health panel.
5. Stop and restart the app to show the events are still there. Run `pytest -q` to finish.

## Notes

- The project folder isn't a git repository yet, so nothing has been committed or pushed;
  `.gitignore` already excludes databases, logs and live exports.
- There is no setcap-based alternative to sudo, so the systemd service needs passwordless sudo (the
  default for the first user on Raspberry Pi OS).
