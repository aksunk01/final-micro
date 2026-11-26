"""Flask REST API and dashboard. Reads thread-safe snapshots only; never touches capture."""

from __future__ import annotations

import ipaddress
import time
from datetime import datetime

from flask import Flask, Response, jsonify, render_template, request

from nids import __version__
from nids.config import PROJECT_ROOT
from nids.models import SEVERITIES

DETECTION_TYPES = ("port_scan", "repeated_connections", "syn_anomaly", "icmp_anomaly", "traffic_volume", "new_device")
MAX_PAGE_SIZE = 500


class ApiError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def ok(data, status: int = 200):
    return jsonify({"status": "ok", "data": data}), status


def _int_arg(name: str, default: int, low: int, high: int) -> int:
    raw = request.args.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ApiError(f"'{name}' must be an integer")
    if not low <= value <= high:
        raise ApiError(f"'{name}' must be between {low} and {high}")
    return value


def _time_arg(name: str) -> float | None:
    """Accepts a Unix timestamp or an ISO-8601 date/time."""
    raw = request.args.get(name)
    if raw in (None, ""):
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(raw).timestamp()
    except ValueError:
        raise ApiError(f"'{name}' must be a Unix timestamp or ISO-8601 date")


def event_filters() -> dict:
    severity = request.args.get("severity") or None
    if severity and severity not in SEVERITIES:
        raise ApiError(f"'severity' must be one of {', '.join(SEVERITIES)}")
    detection_type = request.args.get("type") or None
    if detection_type and detection_type not in DETECTION_TYPES:
        raise ApiError(f"'type' must be one of {', '.join(DETECTION_TYPES)}")
    src_ip = request.args.get("src_ip") or None
    if src_ip:
        try:
            src_ip = str(ipaddress.ip_address(src_ip))
        except ValueError:
            raise ApiError("'src_ip' must be a valid IP address")
    search = (request.args.get("search") or "").strip()[:100] or None
    return {"severity": severity, "detection_type": detection_type, "src_ip": src_ip,
            "since": _time_arg("since"), "until": _time_arg("until"), "search": search}


def create_app(runtime) -> Flask:
    """`runtime` exposes: config, stats, database, detector, processor, source, system_monitor, mode."""
    app = Flask(__name__, template_folder=str(PROJECT_ROOT / "templates"), static_folder=str(PROJECT_ROOT / "static"))
    app.json.sort_keys = False

    @app.errorhandler(ApiError)
    def handle_api_error(err: ApiError):
        return jsonify({"status": "error", "error": {"message": err.message}}), err.status

    @app.errorhandler(404)
    def not_found(_):
        return jsonify({"status": "error", "error": {"message": "not found"}}), 404

    @app.errorhandler(405)
    def not_allowed(_):
        return jsonify({"status": "error", "error": {"message": "method not allowed"}}), 405

    @app.errorhandler(500)
    def server_error(_):
        return jsonify({"status": "error", "error": {"message": "internal server error"}}), 500

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", demo=runtime.mode != "live", mode=runtime.mode,
                               refresh_ms=int(runtime.config["dashboard"]["refresh_interval_seconds"] * 1000))

    @app.get("/api/status")
    def status():
        source = runtime.source
        return ok({
            "version": __version__,
            "mode": runtime.mode,
            "synthetic": runtime.mode == "demo",
            "interface": source.interface,
            "monitoring_status": source.status,
            "error": source.error,
            "processor_running": runtime.processor.is_alive(),
            "started_at": runtime.stats.started,
            "uptime_seconds": round(time.time() - runtime.stats.started, 1),
            "refresh_interval_seconds": runtime.config["dashboard"]["refresh_interval_seconds"],
        })

    @app.get("/api/statistics")
    def statistics():
        data = runtime.stats.snapshot()
        counts = runtime.database.event_counts()
        data.update({
            "events_total": counts["total"],
            "suspicious_events": counts["suspicious"],
            "high_severity_events": counts["by_severity"].get("high", 0),
            "events_by_severity": counts["by_severity"],
            "events_by_type": counts["by_type"],
            "observed_devices": runtime.database.device_count(),
            "queue_depth": runtime.processor.queue.qsize(),
            "queue_capacity": runtime.processor.queue.maxsize,
            "database_bytes": runtime.database.size_bytes(),
            "detector_state": runtime.detector.state_size(),
        })
        return ok(data)

    @app.get("/api/traffic")
    def traffic():
        limit = _int_arg("limit", 10, 1, 100)
        return ok({"history": runtime.stats.traffic_history(), "top_sources": runtime.stats.top_talkers(limit)})

    @app.get("/api/protocols")
    def protocols():
        return ok({"protocols": runtime.stats.protocol_counts()})

    @app.get("/api/events")
    def events():
        filters = event_filters()
        page = _int_arg("page", 1, 1, 1_000_000)
        page_size = _int_arg("page_size", 25, 1, MAX_PAGE_SIZE)
        return ok(runtime.database.query_events(filters, page, page_size))

    @app.get("/api/events/export")
    def export_events():
        filters = event_filters()
        name = f"nids_{runtime.mode}_events_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(runtime.database.events_csv(filters), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename={name}"})

    @app.get("/api/performance/export")
    def export_performance():
        name = f"nids_{runtime.mode}_performance_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(runtime.database.performance_csv(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename={name}"})

    @app.get("/api/devices")
    def devices():
        limit = _int_arg("limit", 200, 1, 1000)
        return ok({"devices": runtime.database.list_devices(limit)})

    @app.get("/api/system")
    def system():
        return ok(runtime.system_monitor.snapshot())

    @app.get("/api/health")
    def health():
        checks = {"database": runtime.database.ping(), "processor": runtime.processor.is_alive(),
                  "capture": runtime.source.status not in ("capture_error",)}
        healthy = all(checks.values())
        return jsonify({"status": "ok" if healthy else "error", "data": {"healthy": healthy, "checks": checks}}), \
            200 if healthy else 503

    return app
