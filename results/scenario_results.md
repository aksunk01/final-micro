Scenario results: 2026-11-26 12:19:35, platform: x86_64 Linux (development computer, not a Raspberry Pi), input: synthetic metadata

| # | Scenario | Expected | Actual | Status | Detection latency (ms) | CPU % of one core at real-time rate | RSS (MB) |
|---|---|---|---|---|---|---|---|
| 1 | Normal network traffic | no suspicious alerts (new-device info only) | 0 suspicious, 8 informational (3600 packets, 122952 pkt/s processed) | PASS | n/a | 0.024 | 24.3 |
| 2 | Simulated port scan | port_scan alert raised | alerts: port_scan (360 packets) | PASS | 0.094 | 0.024 | 24.5 |
| 3 | Simulated repeated connection attempts | repeated_connections alert raised | alerts: repeated_connections (830 packets) | PASS | 0.108 | 0.018 | 24.7 |
| 4 | Simulated SYN traffic anomaly | syn_anomaly alert raised | alerts: repeated_connections, syn_anomaly (500 packets) | PASS | 0.116 | 0.05 | 24.9 |
| 5 | Simulated excessive ICMP traffic | icmp_anomaly alert raised | alerts: icmp_anomaly (400 packets) | PASS | 0.11 | 0.037 | 25.1 |
| 6 | Simulated abnormal traffic volume | traffic_volume alert raised | alerts: traffic_volume (6300 packets) | PASS | 0.137 | 0.347 | 26.0 |
| 7 | New device observation | exactly 1 informational new_device event for 192.0.2.99 | 1 new_device event(s): 192.0.2.99; severity informational | PASS | n/a | 0.019 | 26.0 |
| 8 | Duplicate alert prevention | 3 scans inside the 300 s cooldown -> 1 alert, rest suppressed | 1 port_scan alert(s), 160 duplicate detections suppressed | PASS | 0.102 | 0.019 | 26.0 |
| 9 | Persistent event storage | events identical after closing and reopening SQLite | 10 events before restart, 10 after | PASS | n/a | n/a | 26.4 |
| 10 | Dashboard functionality | all 10 dashboard/API routes return 200; alert visible via API | 10/10 routes OK ; port_scan alerts via API: 1; avg response 1.3 ms | PASS | n/a | n/a | 37.4 |
| 11 | System resource monitoring | CPU, memory, disk, uptime reported; temperature or 'unavailable' | CPU 0.8%, mem 13.1%, disk 84.8%, temp 27.8 C, app RSS 37.4 MB | PASS | n/a | n/a | 37.4 |

Detection latency: wall time from processing the threshold-crossing packet to the event being stored in SQLite (max over the scenario's alerts).
CPU %: process CPU seconds spent on the scenario divided by its traffic duration, i.e. the share of one core needed to monitor that traffic in real time. n/a for rows that are not traffic replays.
