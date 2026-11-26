import csv
import io
import threading
import time

from nids.database import Database
from nids.models import DetectionEvent


def event(ts, severity="medium", dtype="port_scan", src="192.0.2.5", desc="Suspicious: test"):
    return DetectionEvent(timestamp=ts, detection_type=dtype, severity=severity, src_ip=src, dst_ip="192.0.2.10",
                          description=desc, packet_count=20, metadata={"k": [1, 2]}, mode="demo")


def test_insert_query_filters_and_pagination(tmp_path):
    db = Database(tmp_path / "a.db")
    now = time.time()
    for i in range(30):
        db.insert_event(event(now - i, severity="high" if i % 3 == 0 else "low",
                              dtype="syn_anomaly" if i % 2 else "port_scan", src=f"192.0.2.{i % 5}"))
    page = db.query_events(page=2, page_size=10)
    assert page["total"] == 30 and page["pages"] == 3 and len(page["events"]) == 10
    assert page["events"][0]["metadata"] == {"k": [1, 2]}
    assert db.query_events({"severity": "high"})["total"] == 10
    assert db.query_events({"detection_type": "syn_anomaly"})["total"] == 15
    assert db.query_events({"src_ip": "192.0.2.1"})["total"] == 6
    assert db.query_events({"since": now - 4.5})["total"] == 5
    assert db.query_events({"until": now - 25.5})["total"] == 4
    assert db.query_events({"search": "Suspicious"})["total"] == 30
    assert db.query_events({"search": "%' OR 1=1 --"})["total"] == 0  # parameterised, no injection
    assert db.query_events(page=99, page_size=10)["events"] == []


def test_csv_export(tmp_path):
    db = Database(tmp_path / "a.db")
    db.insert_event(event(time.time(), desc='has "quotes", commas'))
    rows = list(csv.DictReader(io.StringIO("".join(db.events_csv()))))
    assert len(rows) == 1 and rows[0]["description"] == 'has "quotes", commas' and rows[0]["mode"] == "demo"


def test_persistence_across_reopen(tmp_path):
    path = tmp_path / "p.db"
    db = Database(path)
    db.insert_event(event(time.time()))
    db.upsert_devices([{"ip": "192.0.2.9", "mac": None, "first_seen": 10.0, "last_seen": 20.0, "packets": 3}])
    db.close()
    reopened = Database(path)
    assert reopened.query_events()["total"] == 1
    assert reopened.known_device_ips() == {"192.0.2.9"}


def test_device_upsert_merges(tmp_path):
    db = Database(tmp_path / "d.db")
    db.upsert_devices([{"ip": "192.0.2.9", "mac": None, "first_seen": 10.0, "last_seen": 20.0, "packets": 3}])
    db.upsert_devices([{"ip": "192.0.2.9", "mac": "02:00:00:00:00:09", "first_seen": 15.0, "last_seen": 30.0, "packets": 4}])
    db.insert_event(event(time.time(), src="192.0.2.9"))
    (dev,) = db.list_devices()
    assert (dev["mac"], dev["first_seen"], dev["last_seen"], dev["packet_count"], dev["alert_count"]) == \
           ("02:00:00:00:00:09", 10.0, 30.0, 7, 1)


def test_retention(tmp_path):
    db = Database(tmp_path / "r.db")
    db.insert_event(event(time.time() - 10 * 86400))
    db.insert_event(event(time.time()))
    db.insert_performance_sample({"timestamp": time.time() - 10 * 86400})
    assert db.apply_retention(5) == 2
    assert db.query_events()["total"] == 1


def test_concurrent_writers(tmp_path):
    db = Database(tmp_path / "c.db")
    threads = [threading.Thread(target=lambda: [db.insert_event(event(time.time())) for _ in range(50)]) for _ in range(8)]
    for t in threads:
        t.start()
    reader_results = [db.query_events(page_size=5)["total"] for _ in range(20)]
    for t in threads:
        t.join()
    assert db.query_events()["total"] == 400 and all(0 <= r <= 400 for r in reader_results)


def test_performance_csv(tmp_path):
    db = Database(tmp_path / "f.db")
    db.insert_performance_sample({"timestamp": time.time(), "cpu_percent": 12.5, "packets_per_second": 30})
    rows = list(csv.DictReader(io.StringIO("".join(db.performance_csv()))))
    assert rows[0]["cpu_percent"] == "12.5" and rows[0]["app_queue_drops"] == ""
