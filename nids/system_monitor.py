"""Raspberry Pi / Linux resource monitoring via psutil and sysfs."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import psutil

THERMAL_ZONE = Path("/sys/class/thermal/thermal_zone0/temp")  # Raspberry Pi SoC sensor


def read_cpu_temperature() -> float | None:
    """CPU temperature in Celsius, or None when the platform does not expose one."""
    try:
        return round(int(THERMAL_ZONE.read_text().strip()) / 1000.0, 1)
    except (OSError, ValueError):
        pass
    try:
        sensors = psutil.sensors_temperatures()
    except (AttributeError, OSError):
        return None
    for name in ("cpu_thermal", "coretemp", "k10temp", "soc_thermal", "acpitz"):
        if sensors.get(name):
            return round(sensors[name][0].current, 1)
    return None


class SystemMonitor:
    def __init__(self, disk_path: str | Path = "/", cache_seconds: float = 1.0):
        self.disk_path = str(disk_path)
        self.process = psutil.Process(os.getpid())
        self.helper_pid: int | None = None
        self.cache_seconds = cache_seconds
        self._cache: tuple[float, dict] | None = None
        self._lock = threading.Lock()
        psutil.cpu_percent(None)  # prime the non-blocking counters
        self.process.cpu_percent(None)

    def _helper_usage(self) -> dict | None:
        if not self.helper_pid:
            return None
        try:
            proc = psutil.Process(self.helper_pid)
            with proc.oneshot():
                return {"pid": self.helper_pid, "rss_mb": round(proc.memory_info().rss / 2**20, 1),
                        "cpu_seconds": round(sum(proc.cpu_times()[:2]), 2)}
        except (psutil.Error, OSError):
            return None

    def snapshot(self) -> dict:
        with self._lock:
            if self._cache and time.monotonic() - self._cache[0] < self.cache_seconds:
                return self._cache[1]
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage(self.disk_path)
            with self.process.oneshot():
                app = {
                    "cpu_percent": round(self.process.cpu_percent(None), 1),
                    "rss_mb": round(self.process.memory_info().rss / 2**20, 1),
                    "threads": self.process.num_threads(),
                    "uptime_seconds": round(time.time() - self.process.create_time(), 1),
                }
            try:
                load = [round(x, 2) for x in os.getloadavg()]
            except OSError:
                load = None
            data = {
                "cpu": {"percent": psutil.cpu_percent(None), "count": psutil.cpu_count(), "load_average": load},
                "memory": {"percent": memory.percent, "used_mb": round((memory.total - memory.available) / 2**20, 1),
                           "total_mb": round(memory.total / 2**20, 1)},
                "disk": {"percent": disk.percent, "used_gb": round(disk.used / 2**30, 2),
                         "total_gb": round(disk.total / 2**30, 2)},
                "temperature_c": read_cpu_temperature(),
                "system_uptime_seconds": round(time.time() - psutil.boot_time(), 1),
                "application": app,
                "capture_helper": self._helper_usage(),
            }
            self._cache = (time.monotonic(), data)
            return data
