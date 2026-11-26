# CLAUDE.md: Raspberry Pi NIDS (CSE 525 final project)

Persistent instructions for working on this repository.

## Project
Rule-based network intrusion detection system for a Raspberry Pi (ARM, Raspberry Pi OS). Python 3.11+,
Scapy, Flask, SQLite, psutil, PyYAML, Chart.js (vendored in `static/vendor/`). The project must cost $0:
no extra hardware, Docker, cloud services, paid APIs, LEDs/OLEDs/sensors or extra network adapters.

## Architecture rules
- Capture runs in a separate helper process (`python -m nids.capture`) launched via
  `capture.privilege_command`. Only it is privileged. `main.py` refuses to run as root; Flask never runs as root.
- Data flow: source (LiveCapture | PcapReplay | SyntheticTraffic) -> bounded `queue.Queue`
  (`PacketProcessor.submit`, never blocks; overflow counted as app queue drops) -> processor thread ->
  `TrafficStatistics` + `Detector` + `Database`. Flask only reads thread-safe snapshots.
- Detection time comes from packet timestamps (deterministic replays). Per-key windows are capped at
  the threshold; state is cleaned periodically; `max_tracked_sources` bounds key count.
- Never store packet payloads. Never store every packet. Keep history bounded.
- Alerts are `suspicious` or `informational`, never "confirmed". Repeated connections must not be
  described as authentication failures.
- Demo and PCAP results go to `storage.demo_database_path`, never the live DB; the dashboard shows a banner.
- No hardcoded IPs, interface names or machine paths in code (synthetic RFC 5737 addresses are the exception).

## Commands
- Tests: `.venv/bin/python -m pytest -q tests`
- Scenarios: `.venv/bin/python scripts/demo.py [--from-pcap]`
- Benchmark: `.venv/bin/python scripts/benchmark.py`
- Demo dashboard: `.venv/bin/python main.py --demo`
- On a dev machine without python3-venv: `uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt`

## Rules
- Run the test suite after changes; fix failures before finishing.
- Never fabricate test or benchmark results; results files record the platform they ran on.
  Do not claim Raspberry Pi hardware validation unless it was actually run on a Pi.
- No unauthorised network activity: no scanning, spoofing or interception. Tests use synthetic data only.
- Do not modify firewall, routing, sudoers or network configuration from scripts.
- Do not commit databases, logs, live exports (`results/live_*`) or credentials.
- Do not push to a remote without permission.
- Keep it simple: standard library first, no new dependencies without a strong reason.
