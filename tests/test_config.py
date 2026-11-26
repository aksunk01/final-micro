import pytest

from nids.config import ConfigError, PROJECT_ROOT, load_config, resolve_path


def test_defaults_and_shipped_file_load():
    assert load_config()["dashboard"]["host"] == "127.0.0.1"
    shipped = load_config(PROJECT_ROOT / "config.yaml")
    assert shipped["detection"]["port_scan"]["threshold"] == 20
    assert shipped["capture"]["interface"] == "auto"


def test_partial_file_merges_with_defaults(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text("detection:\n  syn_anomaly:\n    threshold: 7\n")
    cfg = load_config(path)
    assert cfg["detection"]["syn_anomaly"]["threshold"] == 7
    assert cfg["detection"]["syn_anomaly"]["window_seconds"] == 10  # default kept
    assert resolve_path(cfg, "data/x.db") == tmp_path / "data/x.db"


@pytest.mark.parametrize("override", [
    {"detection": {"port_scan": {"threshold": 0}}},
    {"detection": {"port_scan": {"threshold": -5}}},
    {"detection": {"icmp_anomaly": {"severity": "critical"}}},
    {"detection": {"allowlist": ["not-an-ip"]}},
    {"dashboard": {"port": 70000}},
    {"dashboard": {"port": "8080"}},
    {"capture": {"queue_size": True}},
    {"bogus_section": {}},
    {"detection": {"port_scan": "yes"}},
])
def test_invalid_values_rejected(override):
    with pytest.raises(ConfigError):
        load_config(overrides=override)


def test_unreadable_or_bad_yaml(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("- just\n- a list\n")
    with pytest.raises(ConfigError):
        load_config(bad)
