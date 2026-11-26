import time

import pytest

from main import build_runtime
from nids import synthetic as syn
from nids.web import create_app


@pytest.fixture
def client(config):
    runtime = build_runtime(config, "demo")
    for meta in syn.normal_traffic(time.time(), 5, 20) + syn.port_scan(time.time(), ports=30):
        runtime.processor.process(meta)
    runtime.processor.maintenance(force=True)
    app = create_app(runtime)
    app.testing = True
    yield app.test_client()
    runtime.database.close()


@pytest.mark.parametrize("path", ["/api/status", "/api/statistics", "/api/traffic", "/api/protocols",
                                  "/api/events", "/api/devices", "/api/system"])
def test_endpoints_return_ok_envelope(client, path):
    res = client.get(path)
    assert res.status_code == 200 and res.json["status"] == "ok" and "data" in res.json


def test_health_reports_checks(client):
    res = client.get("/api/health")  # processor thread not started in this fixture -> unhealthy
    assert res.status_code == 503 and res.json["data"]["checks"]["database"] is True


def test_dashboard_page_marks_demo(client):
    res = client.get("/")
    assert res.status_code == 200 and b"SYNTHETIC" in res.data and b"chart.umd.min.js" in res.data
    assert client.get("/static/vendor/chart.umd.min.js").status_code == 200


def test_statistics_content(client):
    data = client.get("/api/statistics").json["data"]
    assert data["total_packets"] > 0 and data["events_by_type"]["port_scan"] == 1
    assert data["suspicious_events"] == 1 and data["observed_devices"] > 0


def test_events_filters_and_pagination(client):
    data = client.get("/api/events?type=port_scan&severity=medium&page=1&page_size=1").json["data"]
    assert data["total"] == 1 and data["events"][0]["detection_type"] == "port_scan"
    assert client.get("/api/events?src_ip=203.0.113.66").json["data"]["total"] >= 1
    assert client.get("/api/events?since=2020-01-01T00:00:00").json["data"]["total"] > 0


@pytest.mark.parametrize("query", ["severity=critical", "type=nope", "src_ip=999.1.1.1", "page=0",
                                   "page_size=10000", "page=abc", "since=yesterday"])
def test_events_validation(client, query):
    res = client.get(f"/api/events?{query}")
    assert res.status_code == 400 and res.json["status"] == "error"


def test_csv_exports(client):
    res = client.get("/api/events/export?type=port_scan")
    assert res.status_code == 200 and res.mimetype == "text/csv" and b"port_scan" in res.data
    assert "attachment" in res.headers["Content-Disposition"]
    assert client.get("/api/performance/export").data.startswith(b"time,timestamp,cpu_percent")


def test_unknown_route_and_method(client):
    assert client.get("/api/nope").status_code == 404
    assert client.post("/api/status").status_code == 405


def test_no_sensitive_configuration_exposed(client):
    body = b"".join(client.get(p).data for p in ("/api/status", "/api/statistics", "/api/system", "/api/health"))
    for secret in (b"database_path", b"privilege_command", b"sudo", b".db", b"/home", b"bpf_filter"):
        assert secret not in body
