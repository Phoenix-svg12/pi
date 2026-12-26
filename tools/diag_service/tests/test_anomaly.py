"""Tests for the read-only /anomaly endpoint and deterministic anomaly detection."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from conftest import ServiceLauncher, ServiceProcess


def _db_counts(db_path: Path) -> dict[str, int]:
    connection = sqlite3.connect(db_path)
    try:
        return {
            table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("parsed_records", "parse_batches", "parse_idempotency")
        }
    finally:
        connection.close()


def _assert_anomaly_shape(anomaly: dict) -> None:
    assert set(anomaly.keys()) == {"kind", "summary", "windowStart", "windowEnd", "evidenceRefs"}
    assert isinstance(anomaly["kind"], str) and anomaly["kind"]
    assert isinstance(anomaly["summary"], str) and anomaly["summary"]
    assert anomaly["windowStart"] is None or isinstance(anomaly["windowStart"], str)
    assert anomaly["windowEnd"] is None or isinstance(anomaly["windowEnd"], str)
    assert isinstance(anomaly["evidenceRefs"], list) and anomaly["evidenceRefs"]


def test_anomaly_log_returns_found_and_evidence(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log", idempotency_key="run-test:anomaly-1")
    status, payload = service.post("/anomaly", body)
    assert status == 200
    assert set(payload.keys()) == {"schemaVersion", "found", "source", "anomalies", "evidenceRefs"}
    assert payload["schemaVersion"] == 1
    assert payload["found"] is True
    assert payload["source"] == "app.log"
    assert payload["anomalies"]
    for anomaly in payload["anomalies"]:
        _assert_anomaly_shape(anomaly)
        for ref in anomaly["evidenceRefs"]:
            assert set(ref.keys()) == {"kind", "source", "locator", "snippetHash", "excerpt"}
            assert ref["kind"] == "log"
            assert ref["source"] == "app.log"
    assert payload["evidenceRefs"]
    assert payload["evidenceRefs"] == [
        ref for anomaly in payload["anomalies"] for ref in anomaly["evidenceRefs"]
    ]

    status2, payload2 = service.post("/anomaly", body)
    assert status2 == 200
    assert payload2 == payload


def test_anomaly_does_not_write_db_or_conflict_on_key_reuse(service: ServiceProcess) -> None:
    assert _db_counts(service.db_path) == {
        "parsed_records": 0,
        "parse_batches": 0,
        "parse_idempotency": 0,
    }
    body = service.diagnostic_body("app.log", idempotency_key="same-key")
    status, first = service.post("/anomaly", body)
    assert status == 200

    status, second = service.post("/anomaly", {**body, "path": "metrics.jsonl"})
    assert status == 200
    assert second["source"] == "metrics.jsonl"
    assert second != first

    assert _db_counts(service.db_path) == {
        "parsed_records": 0,
        "parse_batches": 0,
        "parse_idempotency": 0,
    }


def test_anomaly_no_anomaly_is_200_found_false(service: ServiceProcess) -> None:
    stable = service.root / "stable.log"
    stable.write_text(
        "\n".join(
            f"2026-12-20T13:55:{i:02d}.000Z INFO  [svc] request ok seq={i}" for i in range(20)
        )
        + "\n",
        encoding="utf-8",
    )
    status, payload = service.post(
        "/anomaly",
        service.diagnostic_body("stable.log", idempotency_key="stable-1"),
    )
    assert status == 200
    assert payload == {
        "schemaVersion": 1,
        "found": False,
        "source": "stable.log",
        "anomalies": [],
        "evidenceRefs": [],
    }


def test_anomaly_auth_validation_and_path_errors(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log")
    status, payload = service.post("/anomaly", {**body, "caseToken": "bad"})
    assert status == 401
    assert payload["error"]["code"] == 4003

    status, payload = service.post("/anomaly", {**body, "root": "C:/"})
    assert status == 400
    assert payload["error"]["code"] == 4001

    for bad_path in ("../escape.log", "missing.log"):
        status, payload = service.post(
            "/anomaly",
            service.diagnostic_body(bad_path, idempotency_key="bad"),
        )
        assert status == 400
        assert payload["error"]["code"] == 4001


def test_anomaly_metrics_and_changes_are_detected(service: ServiceProcess) -> None:
    status, metric_payload = service.post(
        "/anomaly",
        service.diagnostic_body("metrics.jsonl", idempotency_key="m-1"),
    )
    assert status == 200
    assert metric_payload["found"] is True
    assert metric_payload["anomalies"]
    assert all(ref["kind"] == "metric" for ref in metric_payload["evidenceRefs"])
    for anomaly in metric_payload["anomalies"]:
        _assert_anomaly_shape(anomaly)

    status, change_payload = service.post(
        "/anomaly",
        service.diagnostic_body("changes.jsonl", idempotency_key="c-1"),
    )
    assert status == 200
    assert change_payload["found"] is True
    assert change_payload["anomalies"]
    assert all(ref["kind"] == "change" for ref in change_payload["evidenceRefs"])

    # Deterministic across repeated calls.
    status, repeat = service.post(
        "/anomaly",
        service.diagnostic_body("changes.jsonl", idempotency_key="c-2"),
    )
    assert status == 200
    assert repeat == change_payload
