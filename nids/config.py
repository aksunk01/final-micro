"""YAML configuration loading with defaults and validation."""

from __future__ import annotations

import copy
import ipaddress
from pathlib import Path
from typing import Any

import yaml

from nids.models import SEVERITIES

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULTS: dict[str, Any] = {
    "capture": {
        "interface": "auto",
        "bpf_filter": "",
        "privilege_command": "sudo",
        "queue_size": 10000,
    },
    "detection": {
        "allowlist": [],
        "cleanup_interval_seconds": 10,
        "max_tracked_sources": 5000,
        "port_scan": {"enabled": True, "threshold": 20, "window_seconds": 60, "cooldown_seconds": 300, "severity": "medium"},
        "repeated_connections": {"enabled": True, "threshold": 20, "window_seconds": 60, "cooldown_seconds": 300, "severity": "low"},
        "syn_anomaly": {"enabled": True, "threshold": 100, "window_seconds": 10, "cooldown_seconds": 120, "severity": "high"},
        "icmp_anomaly": {"enabled": True, "threshold": 50, "window_seconds": 10, "cooldown_seconds": 120, "severity": "medium"},
        "traffic_volume": {
            "enabled": True, "threshold": 5000, "byte_threshold": 10_000_000,
            "window_seconds": 10, "cooldown_seconds": 300, "severity": "low",
        },
        "new_device": {"enabled": True, "local_only": True, "max_devices": 4096, "severity": "informational"},
    },
    "storage": {
        "database_path": "data/nids.db",
        "demo_database_path": "data/demo.db",
        "retention_days": 30,
        "device_flush_interval_seconds": 5,
    },
    "logging": {"file": "logs/nids.log", "level": "INFO", "max_bytes": 1_048_576, "backup_count": 3},
    "dashboard": {"host": "127.0.0.1", "port": 8080, "refresh_interval_seconds": 2, "history_points": 300, "top_sources": 10},
    "performance": {"sample_interval_seconds": 10},
}

RULES = ("port_scan", "repeated_connections", "syn_anomaly", "icmp_anomaly", "traffic_volume")


class ConfigError(ValueError):
    pass


def _merge(base: dict, override: dict, path: str = "") -> dict:
    for key, value in override.items():
        if key not in base:
            raise ConfigError(f"unknown configuration key: {path}{key}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{path}{key} must be a mapping")
            _merge(base[key], value, f"{path}{key}.")
        else:
            base[key] = value
    return base


def _positive(cfg: dict, section: str, key: str, allow_zero: bool = False) -> None:
    value = cfg[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0 or (value == 0 and not allow_zero):
        raise ConfigError(f"{section}.{key} must be a {'non-negative' if allow_zero else 'positive'} number")


def validate(config: dict) -> None:
    det = config["detection"]
    for rule in RULES:
        rule_cfg = det[rule]
        for key in ("threshold", "window_seconds"):
            _positive(rule_cfg, f"detection.{rule}", key)
        _positive(rule_cfg, f"detection.{rule}", "cooldown_seconds", allow_zero=True)
        if rule_cfg["severity"] not in SEVERITIES:
            raise ConfigError(f"detection.{rule}.severity must be one of {SEVERITIES}")
        if int(rule_cfg["threshold"]) < 1:
            raise ConfigError(f"detection.{rule}.threshold must be at least 1")
    _positive(det["traffic_volume"], "detection.traffic_volume", "byte_threshold")
    if det["new_device"]["severity"] not in SEVERITIES:
        raise ConfigError(f"detection.new_device.severity must be one of {SEVERITIES}")
    _positive(det["new_device"], "detection.new_device", "max_devices")
    _positive(det, "detection", "cleanup_interval_seconds")
    _positive(det, "detection", "max_tracked_sources")
    if not isinstance(det["allowlist"], list):
        raise ConfigError("detection.allowlist must be a list")
    for entry in det["allowlist"]:
        try:
            ipaddress.ip_network(str(entry), strict=False)
        except ValueError as exc:
            raise ConfigError(f"detection.allowlist entry {entry!r} is not an IP or CIDR") from exc

    _positive(config["capture"], "capture", "queue_size")
    if not isinstance(config["capture"]["interface"], str) or not config["capture"]["interface"]:
        raise ConfigError("capture.interface must be a non-empty string")
    for key in ("retention_days", "device_flush_interval_seconds"):
        _positive(config["storage"], "storage", key)
    dash = config["dashboard"]
    if not isinstance(dash["port"], int) or not 1 <= dash["port"] <= 65535:
        raise ConfigError("dashboard.port must be an integer between 1 and 65535")
    for key in ("refresh_interval_seconds", "history_points", "top_sources"):
        _positive(dash, "dashboard", key)
    _positive(config["performance"], "performance", "sample_interval_seconds")
    for key in ("max_bytes", "backup_count"):
        _positive(config["logging"], "logging", key)


def resolve_path(config: dict, value: str) -> Path:
    """Relative paths are relative to the directory holding the config file."""
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path(config["_base_dir"]) / path


def load_config(path: str | Path | None = None, overrides: dict | None = None) -> dict:
    config = copy.deepcopy(DEFAULTS)
    base_dir = PROJECT_ROOT
    if path is not None:
        path = Path(path)
        try:
            loaded = yaml.safe_load(path.read_text()) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot read configuration file {path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError("configuration file must contain a mapping")
        _merge(config, loaded)
        base_dir = path.resolve().parent
    if overrides:
        _merge(config, overrides)
    validate(config)
    config["_base_dir"] = str(base_dir)
    return config
