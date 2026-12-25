"""Static service configuration loaded from the per-run runtime config JSON."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse


class ConfigError(ValueError):
    """Raised when the runtime config cannot be used by the diagnostic service."""


@dataclass(frozen=True)
class CircuitConfig:
    failure_threshold: int = 3
    failure_window_ms: int = 60_000
    open_ms: int = 30_000


@dataclass(frozen=True)
class FeatureFlags:
    p1_enabled: bool = True
    p2_enabled: bool = True
    p7_enabled: bool = True
    p8_task_state_enabled: bool = True
    p8_completion_gate_enabled: bool = True
    p3_retry_enabled: bool = True
    p3_circuit_breaker_enabled: bool = True


@dataclass(frozen=True)
class ServiceConfig:
    allowed_root: Path
    case_token: str
    parse_db_path: Path
    task_db_path: Path | None
    features: FeatureFlags
    base_url: str | None = None
    timeout_ms: int = 3000
    max_retries: int = 1
    circuit: CircuitConfig = field(default_factory=CircuitConfig)
    schema_version: int = 1


def _mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{field_name} must be an object")
    return value


def _flag(features: Mapping[str, Any], name: str, default: bool) -> bool:
    value = features.get(name, default)
    if not isinstance(value, bool):
        raise ConfigError(f"features.{name} must be a boolean")
    return value


def _positive_int(value: Any, field_name: str, default: int) -> int:
    if value is None:
        return default
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ConfigError(f"{field_name} must be a positive integer")
    return value


def _base_url_port(base_url: str) -> int:
    parsed = urlparse(base_url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ConfigError("diagnostic.baseUrl must be http://127.0.0.1:<port>")
    if parsed.port is None:
        raise ConfigError("diagnostic.baseUrl must include a port")
    return parsed.port


def load_config(path: str | Path) -> ServiceConfig:
    """Load and validate the static service configuration; never echo secret values in errors."""
    config_path = Path(path)
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise ConfigError("cannot read config file") from None
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        raise ConfigError("config file is not valid JSON") from None
    if not isinstance(data, dict):
        raise ConfigError("config root must be an object")

    schema_version = data.get("schemaVersion", 1)
    if schema_version != 1:
        raise ConfigError("unsupported schemaVersion")

    root_raw = data.get("allowedReadRoot", data.get("allowedRoot"))
    if not isinstance(root_raw, str) or not root_raw:
        raise ConfigError("allowedReadRoot is required")
    root_path = Path(root_raw)
    if not root_path.is_absolute():
        raise ConfigError("allowedReadRoot must be an absolute directory")
    try:
        allowed_root = root_path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ConfigError("allowedReadRoot does not exist") from None
    if not allowed_root.is_dir():
        raise ConfigError("allowedReadRoot must be a directory")

    diagnostic = _mapping(data.get("diagnostic"), "diagnostic")
    token = diagnostic.get("caseToken", data.get("caseToken"))
    if not isinstance(token, str) or not token:
        raise ConfigError("diagnostic.caseToken is required")

    db_raw = diagnostic.get("parseDbPath", data.get("parseDbPath"))
    if not isinstance(db_raw, str) or not db_raw:
        raise ConfigError("diagnostic.parseDbPath is required")
    parse_db_path = Path(db_raw)
    if not parse_db_path.is_absolute():
        raise ConfigError("diagnostic.parseDbPath must be an absolute path")

    tasks = _mapping(data.get("tasks"), "tasks")
    task_raw = tasks.get("dbPath", data.get("taskDbPath"))
    task_db_path: Path | None = None
    if task_raw is not None:
        if not isinstance(task_raw, str) or not task_raw:
            raise ConfigError("tasks.dbPath must be a non-empty string")
        task_db_path = Path(task_raw)
        if not task_db_path.is_absolute():
            raise ConfigError("tasks.dbPath must be an absolute path")

    features_raw = _mapping(data.get("features"), "features")
    features = FeatureFlags(
        p1_enabled=_flag(features_raw, "P1_ENABLED", True),
        p2_enabled=_flag(features_raw, "P2_ENABLED", True),
        p7_enabled=_flag(features_raw, "P7_ENABLED", True),
        p8_task_state_enabled=_flag(features_raw, "P8_TASK_STATE_ENABLED", True),
        p8_completion_gate_enabled=_flag(features_raw, "P8_COMPLETION_GATE_ENABLED", True),
        p3_retry_enabled=_flag(features_raw, "P3_RETRY_ENABLED", True),
        p3_circuit_breaker_enabled=_flag(features_raw, "P3_CIRCUIT_BREAKER_ENABLED", True),
    )
    # Align with extension config.ts on sandbox branch B: P1 cannot be disabled at startup.
    if not features.p1_enabled:
        raise ConfigError("features.P1_ENABLED=false is rejected on sandbox branch B")

    base_url_raw = diagnostic.get("baseUrl")
    base_url: str | None = None
    if base_url_raw is not None:
        if not isinstance(base_url_raw, str) or not base_url_raw:
            raise ConfigError("diagnostic.baseUrl must be a string")
        _base_url_port(base_url_raw)
        base_url = base_url_raw

    timeout_ms = _positive_int(diagnostic.get("timeoutMs"), "diagnostic.timeoutMs", 3000)
    max_retries_raw = diagnostic.get("maxRetries", 1)
    if (
        not isinstance(max_retries_raw, int)
        or isinstance(max_retries_raw, bool)
        or max_retries_raw < 0
    ):
        raise ConfigError("diagnostic.maxRetries must be a non-negative integer")

    circuit_raw = _mapping(diagnostic.get("circuit"), "diagnostic.circuit")
    circuit = CircuitConfig(
        failure_threshold=_positive_int(
            circuit_raw.get("failureThreshold"), "diagnostic.circuit.failureThreshold", 3
        ),
        failure_window_ms=_positive_int(
            circuit_raw.get("failureWindowMs"), "diagnostic.circuit.failureWindowMs", 60_000
        ),
        open_ms=_positive_int(circuit_raw.get("openMs"), "diagnostic.circuit.openMs", 30_000),
    )

    return ServiceConfig(
        allowed_root=allowed_root,
        case_token=token,
        parse_db_path=parse_db_path,
        task_db_path=task_db_path,
        features=features,
        base_url=base_url,
        timeout_ms=timeout_ms,
        max_retries=max_retries_raw,
        circuit=circuit,
        schema_version=schema_version,
    )


def config_port(config: ServiceConfig) -> int | None:
    """Return the configured loopback port, if diagnostic.baseUrl is present."""
    if config.base_url is None:
        return None
    return _base_url_port(config.base_url)
