"""Contract tests for schemaVersion 1 response and error shapes."""

from __future__ import annotations

from conftest import ServiceProcess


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
