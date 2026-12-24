"""Auth-first ordering, validation error mapping, health, and logging checks."""

from __future__ import annotations

from conftest import ServiceLauncher, ServiceProcess


def _assert_error(payload: dict, code: int) -> None:
    assert set(payload.keys()) == {"error"}
    assert set(payload["error"].keys()) == {"code", "message"}
    assert payload["error"]["code"] == code
    assert isinstance(payload["error"]["message"], str) and payload["error"]["message"]


def test_health(service: ServiceProcess) -> None:
    status, payload = service.get_health()
    assert status == 200
    assert payload == {"status": "ok", "schemaVersion": 1}


def test_wrong_and_missing_token_return_401_4003(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log")
    status, payload = service.post("/parse", {**body, "caseToken": "wrong-token"})
    assert status == 401
    _assert_error(payload, 4003)

    missing = {key: value for key, value in body.items() if key != "caseToken"}
    status, payload = service.post("/parse", missing)
    assert status == 401
    _assert_error(payload, 4003)


def test_auth_runs_before_body_validation(service: ServiceProcess) -> None:
    # Wrong token must win even when extra/unknown fields and missing fields are present.
    status, payload = service.post(
        "/parse",
        {"caseToken": "wrong-token", "root": "/tmp", "path": 123},
    )
    assert status == 401
    _assert_error(payload, 4003)

    status, payload = service.post(
        "/anomaly",
        {"caseToken": service.token, "path": "app.log", "root": "C:/"},
    )
    assert status == 400
    _assert_error(payload, 4001)


def test_extra_root_field_returns_400_4001_not_422(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log")
    status, payload = service.post("/parse", {**body, "root": "C:/"})
    assert status == 400
    _assert_error(payload, 4001)

    status, payload = service.post("/anomaly", {**body, "root": "C:/"})
    assert status == 400
    _assert_error(payload, 4001)


def test_wrong_type_and_missing_field_return_400_4001(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log")
    status, payload = service.post("/parse", {**body, "path": 123})
    assert status == 400
    _assert_error(payload, 4001)

    missing = {key: value for key, value in body.items() if key != "runId"}
    status, payload = service.post("/parse", missing)
    assert status == 400
    _assert_error(payload, 4001)

    status, payload = service.post("/parse", {**body, "path": ""})
    assert status == 400
    _assert_error(payload, 4001)


def test_malformed_json_without_valid_token_returns_401(service: ServiceProcess) -> None:
    status, payload = service.post_raw("/parse", b"{not-json")
    assert status == 401
    _assert_error(payload, 4003)

    # With no token in a JSON array body, auth still fails first.
    status, payload = service.post_raw("/parse", b"[]")
    assert status == 401
    _assert_error(payload, 4003)


def test_log_omits_token_and_input_and_records_request_metadata(service: ServiceProcess) -> None:
    status, payload = service.post("/parse", service.diagnostic_body("app.log"))
    assert status == 200
    assert payload["found"] is True

    log_text = service.read_log()
    assert service.token not in log_text
    assert "app.log" not in log_text
    assert "request_id=" in log_text
    assert "status=200" in log_text
    assert "duration_ms=" in log_text
    assert "code=" in log_text


def test_missing_case_token_from_anomaly_returns_401(service_factory: ServiceLauncher) -> None:
    root = service_factory.copy_case("case-01")
    svc = service_factory.start(root=root)
    body = svc.diagnostic_body("app.log")
    body.pop("caseToken")
    status, payload = svc.post("/anomaly", body)
    assert status == 401
    _assert_error(payload, 4003)

    status, payload = svc.post("/anomaly", {**body, "extra": True})
    assert status == 401
    _assert_error(payload, 4003)
