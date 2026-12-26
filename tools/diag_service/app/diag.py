"""Diagnostic parsing, deterministic anomaly detection, and /parse + /anomaly endpoints."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable

from fastapi import APIRouter, Request

from .auth import AuthFirstRoute
from .db import Database
from .errors import ApiError
from .models import DiagnosticRequest
from .source import (
    iter_normalized_lines,
    make_excerpt,
    resolve_source,
    snippet_hash,
)

SCHEMA_VERSION = 1
OPTIONS_HASH = hashlib.sha256(b"{}").hexdigest()
LOG_CLUSTER_GAP_SECONDS = 120.0
MAX_ANOMALY_REFS = 50
MAX_METRIC_ANOMALIES_PER_SERIES = 5

_ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
)
_LOG_LEVEL_RE = re.compile(r"^\S+\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\b")
_LOG_MESSAGE_RE = re.compile(
    r"^\S+\s+(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s*(.*)$"
)
_RISK_CHANGE_RE = re.compile(
    r"(?<![a-z])(?:config|lock|pool|limit|timeout|retry|batch|heap|memory|cache|"
    r"enable|disable|rollback|downgrade|upgrade|deploy|prefetch|max|min|size|threshold)",
    re.IGNORECASE,
)

router = APIRouter(route_class=AuthFirstRoute)


@dataclass(frozen=True)
class ParsedRecord:
    line_number: int
    kind: str
    locator: dict[str, object]
    snippet_hash: str
    payload_text: str
    excerpt: str
    timestamp: str | None = None
    value: float | None = None
    change_summary: str | None = None

    def evidence_ref(self, source: str) -> dict[str, object]:
        """Build the contract EvidenceRef for this record."""
        return {
            "kind": self.kind,
            "source": source,
            "locator": self.locator,
            "snippetHash": self.snippet_hash,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True)
class ScanResult:
    format: str
    total_lines: int
    record_count: int
    anomalies: list[dict[str, object]]
    evidence_refs: list[dict[str, object]]


@dataclass
class _OpenLogCluster:
    bucket: str
    start_ts: str | None
    end_ts: str | None
    last_ts_seconds: float | None
    count: int
    sample: str
    refs: list[dict[str, object]]


@dataclass
class _MetricSeries:
    prev_value: float | None = None
    prev_ts: str | None = None
    prev_ref: dict[str, object] | None = None
    anomaly_count: int = 0


def _ts_seconds(timestamp: str | None) -> float | None:
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _log_message(line: str) -> str:
    match = _LOG_MESSAGE_RE.match(line)
    return match.group(1) if match is not None else line


def _format_number(value: float) -> str:
    if value.is_integer():
        return str(int(value))
    return f"{value:g}"


def _detect_format(physical: Path) -> str:
    name = physical.name.lower()
    if name == "app.log" or name.endswith(".log"):
        return "log"
    if name.endswith(".jsonl"):
        if "metric" in name:
            return "metric"
        if "change" in name:
            return "change"
    for line in iter_normalized_lines(physical):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return "log"
        if isinstance(obj, dict):
            if "metric" in obj:
                return "metric"
            if "commit" in obj:
                return "change"
        return "log"
    return "log"


def _parse_log_line(line_number: int, line: str) -> ParsedRecord:
    match = _ISO_TS_RE.match(line)
    timestamp = match.group(1) if match is not None else None
    return ParsedRecord(
        line_number=line_number,
        kind="log",
        locator={"line": line_number},
        snippet_hash=snippet_hash(line),
        payload_text=line,
        excerpt=make_excerpt(line),
        timestamp=timestamp,
    )


def _parse_metric_line(line_number: int, line: str) -> ParsedRecord | None:
    if not line.strip():
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    metric = obj.get("metric")
    labels = obj.get("labels")
    ts = obj.get("ts")
    if not isinstance(metric, str) or not isinstance(labels, dict) or not isinstance(ts, str):
        return None
    raw_value = obj.get("value")
    numeric_value: float | None = None
    if isinstance(raw_value, (int, float)) and not isinstance(raw_value, bool):
        numeric_value = float(raw_value)
    return ParsedRecord(
        line_number=line_number,
        kind="metric",
        locator={"line": line_number, "metric": metric, "labels": labels, "ts": ts},
        snippet_hash=snippet_hash(line),
        payload_text=line,
        excerpt=make_excerpt(line),
        timestamp=ts,
        value=numeric_value,
    )


def _parse_change_line(line_number: int, line: str) -> ParsedRecord | None:
    if not line.strip():
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    commit = obj.get("commit")
    if not isinstance(commit, str):
        return None
    raw_ts = obj.get("ts")
    timestamp = raw_ts if isinstance(raw_ts, str) else None
    raw_summary = obj.get("summary")
    summary = raw_summary if isinstance(raw_summary, str) else ""
    return ParsedRecord(
        line_number=line_number,
        kind="change",
        locator={"line": line_number, "commit": commit},
        snippet_hash=snippet_hash(line),
        payload_text=line,
        excerpt=make_excerpt(line),
        timestamp=timestamp,
        change_summary=summary,
    )


class _LogClusterTracker:
    """Groups WARN and ERROR/FATAL log lines into time-adjacent clusters."""

    def __init__(self, source: str) -> None:
        self.source = source
        self._open: dict[str, _OpenLogCluster] = {}
        self._closed: list[dict[str, object]] = []

    def add(self, record: ParsedRecord) -> None:
        match = _LOG_LEVEL_RE.match(record.payload_text)
        if match is None:
            return
        level = match.group(1)
        if level in ("ERROR", "FATAL"):
            bucket = "ERROR"
        elif level in ("WARN", "WARNING"):
            bucket = "WARN"
        else:
            return
        seconds = _ts_seconds(record.timestamp)
        cluster = self._open.get(bucket)
        if (
            cluster is not None
            and cluster.last_ts_seconds is not None
            and seconds is not None
            and seconds - cluster.last_ts_seconds > LOG_CLUSTER_GAP_SECONDS
        ):
            self._close(bucket)
            cluster = None
        if cluster is None:
            cluster = _OpenLogCluster(
                bucket=bucket,
                start_ts=record.timestamp,
                end_ts=record.timestamp,
                last_ts_seconds=seconds,
                count=0,
                sample=_log_message(record.payload_text),
                refs=[],
            )
            self._open[bucket] = cluster
        else:
            if record.timestamp is not None:
                cluster.end_ts = record.timestamp
            if seconds is not None:
                cluster.last_ts_seconds = seconds
        cluster.count += 1
        if len(cluster.refs) < MAX_ANOMALY_REFS:
            cluster.refs.append(record.evidence_ref(self.source))

    def _close(self, bucket: str) -> None:
        cluster = self._open.pop(bucket)
        kind = "log_error_cluster" if cluster.bucket == "ERROR" else "log_warn_cluster"
        summary = (
            f"{cluster.bucket} log cluster: {cluster.count} lines; "
            f"sample: {cluster.sample[:160]}"
        )
        self._closed.append(
            {
                "kind": kind,
                "summary": summary,
                "windowStart": cluster.start_ts,
                "windowEnd": cluster.end_ts,
                "evidenceRefs": cluster.refs,
            }
        )

    def finish(self) -> list[dict[str, object]]:
        for bucket in list(self._open.keys()):
            self._close(bucket)
        return self._closed


class _MetricShiftTracker:
    """Flags large relative shifts between consecutive samples of one metric series."""

    def __init__(self, source: str) -> None:
        self.source = source
        self._series: dict[tuple[str, str], _MetricSeries] = {}
        self._all: list[dict[str, object]] = []

    def add(self, record: ParsedRecord) -> None:
        if record.value is None:
            return
        metric = record.locator.get("metric")
        labels = record.locator.get("labels")
        if not isinstance(metric, str) or not isinstance(labels, dict):
            return
        labels_key = json.dumps(
            labels, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        key = (metric, labels_key)
        series = self._series.get(key)
        if series is None:
            series = _MetricSeries()
            self._series[key] = series
        current_ref = record.evidence_ref(self.source)
        if series.prev_value is None:
            series.prev_value = record.value
            series.prev_ts = record.timestamp
            series.prev_ref = current_ref
            return
        delta = record.value - series.prev_value
        threshold = max(0.1, 0.5 * abs(series.prev_value))
        if (
            abs(delta) >= threshold
            and series.anomaly_count < MAX_METRIC_ANOMALIES_PER_SERIES
            and series.prev_ref is not None
        ):
            anomaly = {
                "kind": "metric_shift",
                "summary": (
                    f"metric {metric} labels={labels_key} shifted from "
                    f"{_format_number(series.prev_value)} to "
                    f"{_format_number(record.value)}"
                ),
                "windowStart": series.prev_ts,
                "windowEnd": record.timestamp,
                "evidenceRefs": [series.prev_ref, current_ref],
            }
            series.anomaly_count += 1
            self._all.append(anomaly)
        series.prev_value = record.value
        series.prev_ts = record.timestamp
        series.prev_ref = current_ref

    def finish(self) -> list[dict[str, object]]:
        return self._all


def scan_source(
    physical: Path,
    logical: str,
    *,
    on_record: Callable[[ParsedRecord], None] | None = None,
) -> ScanResult:
    """Stream a source file once, optionally yielding records, and compute anomalies + evidence refs."""
    fmt = _detect_format(physical)
    log_tracker = _LogClusterTracker(logical) if fmt == "log" else None
    metric_tracker = _MetricShiftTracker(logical) if fmt == "metric" else None
    change_anomalies: list[dict[str, object]] = []
    total_lines = 0
    record_count = 0

    for line_number, line in enumerate(iter_normalized_lines(physical), start=1):
        total_lines = line_number
        if fmt == "log":
            record = _parse_log_line(line_number, line)
        elif fmt == "metric":
            record = _parse_metric_line(line_number, line)
        else:
            record = _parse_change_line(line_number, line)
        if record is None:
            continue
        record_count += 1
        if on_record is not None:
            on_record(record)
        if log_tracker is not None:
            log_tracker.add(record)
        if metric_tracker is not None:
            metric_tracker.add(record)
        if (
            fmt == "change"
            and record.change_summary
            and _RISK_CHANGE_RE.search(record.change_summary)
        ):
            commit = record.locator.get("commit")
            change_anomalies.append(
                {
                    "kind": "change_risk",
                    "summary": f"change {commit}: {record.change_summary[:200]}",
                    "windowStart": record.timestamp,
                    "windowEnd": record.timestamp,
                    "evidenceRefs": [record.evidence_ref(logical)],
                }
            )

    anomalies: list[dict[str, object]] = []
    if log_tracker is not None:
        anomalies.extend(log_tracker.finish())
    if metric_tracker is not None:
        anomalies.extend(metric_tracker.finish())
    anomalies.extend(change_anomalies)
    anomalies.sort(
        key=lambda item: (
            item["windowStart"] is None,
            str(item["windowStart"] or ""),
            str(item["kind"]),
            str(item["summary"]),
        )
    )
    unique_refs: dict[tuple[str, str, int], dict[str, object]] = {}
    for anomaly in anomalies:
        refs = anomaly["evidenceRefs"]
        assert isinstance(refs, list)
        for ref in refs:
            assert isinstance(ref, dict)
            locator = ref["locator"]
            line_no: int | None = None
            if isinstance(locator, dict):
                raw_line = locator.get("line")
                if isinstance(raw_line, int):
                    line_no = raw_line
            key = (str(ref["kind"]), str(ref["source"]), line_no if line_no is not None else -1)
            unique_refs.setdefault(key, ref)

    return ScanResult(
        format=fmt,
        total_lines=total_lines,
        record_count=record_count,
        anomalies=anomalies,
        evidence_refs=list(unique_refs.values()),
    )


def _request_hash(payload: DiagnosticRequest) -> str:
    canonical = json.dumps(
        {
            "caseToken": payload.caseToken,
            "path": payload.path,
            "runId": payload.runId,
            "idempotencyKey": payload.idempotencyKey,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_response(scan: ScanResult, source: str) -> dict[str, object]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "found": scan.record_count > 0,
        "source": source,
        "format": scan.format,
        "totalLines": scan.total_lines,
        "recordCount": scan.record_count,
        "anomalies": scan.anomalies,
        "evidenceRefs": scan.evidence_refs,
    }


def _anomaly_response(scan: ScanResult, source: str) -> dict[str, object]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "found": bool(scan.anomalies),
        "source": source,
        "anomalies": scan.anomalies,
        "evidenceRefs": scan.evidence_refs,
    }


@router.post("/parse")
def parse_endpoint(payload: DiagnosticRequest, request: Request) -> dict[str, object]:
    """Parse a case source file, persist records/idempotency, and return anomalies + evidence."""
    config = request.app.state.config
    database: Database = request.app.state.db
    resolved = resolve_source(config.allowed_root, payload.path)
    request_hash = _request_hash(payload)
    canonical_path = str(resolved.physical)
    created_at = int(time.time() * 1000)

    with database.locked_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            idempotency_row = connection.execute(
                "SELECT request_hash, response_json FROM parse_idempotency "
                "WHERE case_token = ? AND idempotency_key = ?",
                (payload.caseToken, payload.idempotencyKey),
            ).fetchone()
            if idempotency_row is not None:
                if idempotency_row["request_hash"] != request_hash:
                    raise ApiError(409, 4009, "idempotency key conflict")
                response = json.loads(idempotency_row["response_json"])
                connection.commit()
                return response

            batch_row = connection.execute(
                "SELECT response_json FROM parse_batches "
                "WHERE run_id = ? AND case_token = ? AND canonical_path = ? AND options_hash = ?",
                (payload.runId, payload.caseToken, canonical_path, OPTIONS_HASH),
            ).fetchone()
            if batch_row is not None:
                response = json.loads(batch_row["response_json"])
                response_json = json.dumps(
                    response, ensure_ascii=False, separators=(",", ":")
                )
                connection.execute(
                    "INSERT INTO parse_idempotency "
                    "(case_token, idempotency_key, request_hash, response_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (payload.caseToken, payload.idempotencyKey, request_hash, response_json, created_at),
                )
                connection.commit()
                return response

            def on_record(record: ParsedRecord) -> None:
                connection.execute(
                    "INSERT INTO parsed_records "
                    "(run_id, case_token, canonical_path, options_hash, line_number, "
                    "record_type, locator_json, snippet_hash, payload_text, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        payload.runId,
                        payload.caseToken,
                        canonical_path,
                        OPTIONS_HASH,
                        record.line_number,
                        record.kind,
                        json.dumps(
                            record.locator,
                            ensure_ascii=False,
                            separators=(",", ":"),
                            sort_keys=True,
                        ),
                        record.snippet_hash,
                        record.payload_text,
                        created_at,
                    ),
                )

            scan = scan_source(resolved.physical, resolved.logical, on_record=on_record)
            response = _parse_response(scan, resolved.logical)
            response_json = json.dumps(response, ensure_ascii=False, separators=(",", ":"))
            connection.execute(
                "INSERT INTO parse_batches "
                "(run_id, case_token, canonical_path, options_hash, source, format, "
                "total_lines, record_count, response_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    payload.runId,
                    payload.caseToken,
                    canonical_path,
                    OPTIONS_HASH,
                    resolved.logical,
                    scan.format,
                    scan.total_lines,
                    scan.record_count,
                    response_json,
                    created_at,
                ),
            )
            connection.execute(
                "INSERT INTO parse_idempotency "
                "(case_token, idempotency_key, request_hash, response_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (payload.caseToken, payload.idempotencyKey, request_hash, response_json, created_at),
            )
            connection.commit()
            return response
        except BaseException:
            connection.rollback()
            raise


@router.post("/anomaly")
def anomaly_endpoint(payload: DiagnosticRequest, request: Request) -> dict[str, object]:
    """Read-only anomaly scan; never touches SQLite or idempotency state."""
    config = request.app.state.config
    resolved = resolve_source(config.allowed_root, payload.path)
    scan = scan_source(resolved.physical, resolved.logical)
    return _anomaly_response(scan, resolved.logical)
