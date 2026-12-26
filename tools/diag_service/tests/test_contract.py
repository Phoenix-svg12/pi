"""Contract tests for schemaVersion 1 response and error shapes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import REPO_ROOT, ServiceProcess

from app.config import ConfigError, load_config


EVIDENCE_REF_KEYS = {"kind", "source", "locator", "snippetHash", "excerpt"}
ANOMALY_KEYS = {"kind", "summary", "windowStart", "windowEnd", "evidenceRefs"}
PARSE_KEYS = {
    "schemaVersion",
    "found",
    "source",
    "format",
    "totalLines",
    "recordCount",
    "anomalies",
    "evidenceRefs",
}
ANOMALY_RESPONSE_KEYS = {"schemaVersion", "found", "source", "anomalies", "evidenceRefs"}


def test_parse_contract_shapes_for_all_formats(service: ServiceProcess) -> None:
    expected_locator_keys = {
        "app.log": ("log", {"line"}),
        "metrics.jsonl": ("metric", {"line", "metric", "labels", "ts"}),
        "changes.jsonl": ("change", {"line", "commit"}),
    }
    for index, (filename, (kind, locator_keys)) in enumerate(expected_locator_keys.items()):
        status, payload = service.post(
            "/parse",
            service.diagnostic_body(filename, idempotency_key=f"contract-{index}"),
        )
        assert status == 200
        assert set(payload.keys()) == PARSE_KEYS
        assert payload["schemaVersion"] == 1
        assert payload["source"] == filename
        assert isinstance(payload["totalLines"], int) and payload["totalLines"] >= 0
        assert isinstance(payload["recordCount"], int) and payload["recordCount"] >= 0
        assert isinstance(payload["found"], bool)
        for anomaly in payload["anomalies"]:
            assert set(anomaly.keys()) == ANOMALY_KEYS
            for ref in anomaly["evidenceRefs"]:
                assert set(ref.keys()) == EVIDENCE_REF_KEYS
        for ref in payload["evidenceRefs"]:
            assert set(ref.keys()) == EVIDENCE_REF_KEYS
            assert ref["kind"] == kind
            assert ref["source"] == filename
            assert set(ref["locator"].keys()) == locator_keys
            assert len(ref["snippetHash"]) == 64
            assert ref["snippetHash"] == ref["snippetHash"].lower()
            assert isinstance(ref["excerpt"], str)
            assert not ref["source"].startswith(("/", "\\"))


def test_anomaly_contract_shapes(service: ServiceProcess) -> None:
    status, payload = service.post(
        "/anomaly",
        service.diagnostic_body("app.log", idempotency_key="contract-anomaly"),
    )
    assert status == 200
    assert set(payload.keys()) == ANOMALY_RESPONSE_KEYS
    assert payload["schemaVersion"] == 1
    assert payload["source"] == "app.log"
    for anomaly in payload["anomalies"]:
        assert set(anomaly.keys()) == ANOMALY_KEYS
        for ref in anomaly["evidenceRefs"]:
            assert set(ref.keys()) == EVIDENCE_REF_KEYS
    for ref in payload["evidenceRefs"]:
        assert set(ref.keys()) == EVIDENCE_REF_KEYS


def test_error_contract_shapes(service: ServiceProcess) -> None:
    valid = service.diagnostic_body("app.log")

    status, payload = service.post("/parse", {**valid, "caseToken": "wrong"})
    assert status == 401
    assert set(payload.keys()) == {"error"}
    assert set(payload["error"].keys()) == {"code", "message"}
    assert payload["error"]["code"] == 4003

    status, payload = service.post("/parse", {**valid, "root": "C:/"})
    assert status == 400
    assert payload["error"]["code"] == 4001

    status, payload = service.post("/parse", {**valid, "idempotencyKey": "contract-conflict"})
    assert status == 200
    status, payload = service.post(
        "/parse",
        {**valid, "idempotencyKey": "contract-conflict", "path": "metrics.jsonl"},
    )
    assert status == 409
    assert payload["error"]["code"] == 4009


def test_config_openms_and_p1_branch_b_parity(
    tmp_path: Path,
    service: ServiceProcess,
) -> None:
    """Service config rejects openMs<=0 and P1_ENABLED=false, matching extension config.ts."""
    base = json.loads(service.config_path.read_text(encoding="utf-8"))

    for bad_open in (0, -1):
        raw = json.loads(json.dumps(base))
        raw["diagnostic"]["circuit"]["openMs"] = bad_open
        path = tmp_path / f"bad-open-{bad_open}.json"
        path.write_text(json.dumps(raw), encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(path)

    raw_p1_off = json.loads(json.dumps(base))
    raw_p1_off.setdefault("features", {})["P1_ENABLED"] = False
    p1_off_path = tmp_path / "p1-off.json"
    p1_off_path.write_text(json.dumps(raw_p1_off), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(p1_off_path)

    valid_path = tmp_path / "valid-open.json"
    base["diagnostic"]["circuit"]["openMs"] = 100
    valid_path.write_text(json.dumps(base), encoding="utf-8")
    assert load_config(valid_path).features.p1_enabled is True


def test_p8_error_codes_documented_in_contracts() -> None:
    """Lock P8 HTTP error mapping in code to the single-source contract table."""
    text = (REPO_ROOT / "docs" / "contracts.md").read_text(encoding="utf-8")
    for fragment in (
        "| `4010` | `409` |",
        "| `4011` | `403` |",
        "| `4012` | `404` |",
        '"failedRefs"',
        '"reason"',
        '"gate_rejected"',
        '"invalid_state"',
        '"conflict"',
        '"disabled": true',
    ):
        assert fragment in text
