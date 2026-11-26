"""SQLite persistence for events, devices and performance samples.

One connection guarded by a lock: SQLite serialises writes anyway, and the load on
a Raspberry Pi is a few writes per second, so a pool would add nothing.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Iterator

from nids.models import DetectionEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    detection_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    classification TEXT NOT NULL,
    description TEXT NOT NULL,
    packet_count INTEGER NOT NULL,
    metadata TEXT NOT NULL,
    mode TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE TABLE IF NOT EXISTS devices (
    ip TEXT PRIMARY KEY,
    mac TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    packet_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS performance (
    timestamp REAL NOT NULL,
    data TEXT NOT NULL
);
"""

EVENT_COLUMNS = ("id", "timestamp", "src_ip", "dst_ip", "detection_type", "severity", "classification",
                 "description", "packet_count", "metadata", "mode")
PERFORMANCE_FIELDS = ("timestamp", "cpu_percent", "memory_percent", "app_cpu_percent", "app_rss_mb",
                      "cpu_temperature_c", "packets_per_second", "bytes_per_second", "total_packets",
                      "avg_processing_ms", "p95_processing_ms", "avg_pipeline_ms", "avg_detection_ms",
                      "app_queue_drops", "kernel_drops", "queue_depth", "database_bytes")


def _iso(ts: float | None) -> str:
    return "" if ts is None else time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if str(path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")  # fewer fsyncs: kinder to SD cards
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ping(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1")
            return True
        except sqlite3.Error:
            return False

    # ---- events -------------------------------------------------------------
    def insert_event(self, event: DetectionEvent) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO events (timestamp, src_ip, dst_ip, detection_type, severity, classification,"
                " description, packet_count, metadata, mode) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (event.timestamp, event.src_ip, event.dst_ip, event.detection_type, event.severity,
                 event.classification, event.description, event.packet_count,
                 json.dumps(event.metadata, default=str), event.mode))
            self._conn.commit()
            event.id = cur.lastrowid
            return cur.lastrowid

    @staticmethod
    def _where(filters: dict) -> tuple[str, list]:
        clauses, params = [], []
        for column in ("severity", "detection_type", "src_ip"):
            if filters.get(column):
                clauses.append(f"{column} = ?")
                params.append(filters[column])
        if filters.get("since") is not None:
            clauses.append("timestamp >= ?")
            params.append(filters["since"])
        if filters.get("until") is not None:
            clauses.append("timestamp <= ?")
            params.append(filters["until"])
        if filters.get("search"):
            clauses.append("(description LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR detection_type LIKE ?)")
            params.extend([f"%{filters['search']}%"] * 4)
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    @staticmethod
    def _event_dict(row: sqlite3.Row) -> dict:
        data = dict(row)
        data["metadata"] = json.loads(data["metadata"])
        data["time"] = _iso(data["timestamp"])
        return data

    def query_events(self, filters: dict | None = None, page: int = 1, page_size: int = 50) -> dict:
        where, params = self._where(filters or {})
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]
            rows = self._conn.execute(f"SELECT * FROM events{where} ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
                                      params + [page_size, (page - 1) * page_size]).fetchall()
        return {"events": [self._event_dict(r) for r in rows], "total": total, "page": page,
                "page_size": page_size, "pages": max(1, -(-total // page_size))}

    def iter_events(self, filters: dict | None = None) -> Iterator[dict]:
        where, params = self._where(filters or {})
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM events{where} ORDER BY timestamp", params).fetchall()
        for row in rows:
            yield self._event_dict(row)

    def event_counts(self) -> dict:
        with self._lock:
            by_severity = dict(self._conn.execute("SELECT severity, COUNT(*) FROM events GROUP BY severity").fetchall())
            by_type = dict(self._conn.execute(
                "SELECT detection_type, COUNT(*) FROM events GROUP BY detection_type").fetchall())
        return {"total": sum(by_severity.values()), "by_severity": by_severity, "by_type": by_type,
                "suspicious": sum(v for k, v in by_severity.items() if k != "informational")}

    def events_csv(self, filters: dict | None = None) -> Iterator[str]:
        columns = ["time", *EVENT_COLUMNS]
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(columns)
        for event in self.iter_events(filters):
            event["metadata"] = json.dumps(event["metadata"])
            writer.writerow([event[c] for c in columns])
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
        yield buffer.getvalue()

    # ---- devices ------------------------------------------------------------
    def upsert_devices(self, updates: list[dict]) -> None:
        with self._lock:
            self._conn.executemany(
                "INSERT INTO devices (ip, mac, first_seen, last_seen, packet_count) VALUES (:ip,:mac,:first_seen,:last_seen,:packets)"
                " ON CONFLICT(ip) DO UPDATE SET mac=COALESCE(excluded.mac, devices.mac),"
                " first_seen=MIN(devices.first_seen, excluded.first_seen),"
                " last_seen=MAX(devices.last_seen, excluded.last_seen),"
                " packet_count=devices.packet_count + excluded.packet_count", updates)
            self._conn.commit()

    def known_device_ips(self) -> set[str]:
        with self._lock:
            return {row[0] for row in self._conn.execute("SELECT ip FROM devices")}

    def list_devices(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT d.*, (SELECT COUNT(*) FROM events e WHERE e.src_ip = d.ip) AS alert_count,"
                " (SELECT COUNT(*) FROM events e WHERE e.src_ip = d.ip AND e.classification != 'informational')"
                " AS suspicious_count FROM devices d ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r, first_seen_time=_iso(r["first_seen"]), last_seen_time=_iso(r["last_seen"])) for r in rows]

    def device_count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]

    # ---- performance --------------------------------------------------------
    def insert_performance_sample(self, sample: dict) -> None:
        with self._lock:
            self._conn.execute("INSERT INTO performance (timestamp, data) VALUES (?, ?)",
                               (sample["timestamp"], json.dumps(sample)))
            self._conn.commit()

    def performance_csv(self) -> Iterator[str]:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["time", *PERFORMANCE_FIELDS])
        with self._lock:
            rows = self._conn.execute("SELECT data FROM performance ORDER BY timestamp").fetchall()
        for (data,) in rows:
            sample = json.loads(data)
            writer.writerow([_iso(sample["timestamp"]), *(sample.get(f) for f in PERFORMANCE_FIELDS)])
        yield buffer.getvalue()

    # ---- maintenance --------------------------------------------------------
    def apply_retention(self, retention_days: float) -> int:
        cutoff = time.time() - retention_days * 86400
        with self._lock:
            removed = self._conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,)).rowcount
            removed += self._conn.execute("DELETE FROM performance WHERE timestamp < ?", (cutoff,)).rowcount
            removed += self._conn.execute("DELETE FROM devices WHERE last_seen < ?", (cutoff,)).rowcount
            self._conn.commit()
        return removed

    def size_bytes(self) -> int:
        if str(self.path) == ":memory:":
            return 0
        return sum(p.stat().st_size for p in (self.path, Path(f"{self.path}-wal")) if p.exists())
