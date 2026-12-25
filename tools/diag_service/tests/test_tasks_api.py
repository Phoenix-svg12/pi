"""P8-2 HTTP adapter tests: create/submit/resume, auth, validation, disabled mode, no confirm route."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from conftest import ServiceLauncher, ServiceProcess

from app.config import load_config
from app.main import create_app
from app.tasks import TASK_FIELDS
from task_support import change_ref, log_ref, make_report, metric_ref


def task_db_path(service: ServiceProcess) -> Path:
    return service.db_path.parent / "tasks.db"


def fetch_task_row(service: ServiceProcess, task_id: str) -> dict[str, Any] | None:
    connection = sqlite3.connect(task_db_path(service))
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
        return dict(row) if row is not None else None
    finally:
        connection.close()


def task_row_count(service: ServiceProcess) -> int:
    connection = sqlite3.connect(task_db_path(service))
    try:
        return int(connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
    finally:
        connection.close()


def set_task_state(service: ServiceProcess, task_id: str, state: str) -> None:
    connection = sqlite3.connect(task_db_path(service))
    try:
        connection.execute("UPDATE tasks SET state = ? WHERE taskId = ?", (state, task_id))
        connection.commit()
    finally:
        connection.close()


def create_body(service: ServiceProcess, **overrides: object) -> dict[str, Any]:
    body: dict[str, Any] = {
        "caseToken": service.token,
        "taskId": "task-run-test",
        "runId": "run-test",
        "caseId": "case-01",
    }
    body.update(overrides)
    return body


def submit_body(
    service: ServiceProcess,
    report: object,
    *,
    token: str | None = None,
) -> dict[str, Any]:
    return {"caseToken": service.token if token is None else token, "report": report}


def assert_error(payload: dict[str, Any], code: int) -> dict[str, Any]:
    assert set(payload.keys()) == {"error"}
    error = payload["error"]
    assert error["code"] == code
    assert isinstance(error["message"], str) and error["message"]
    return error


def test_tasks_create_idempotent_and_response_contract(service: ServiceProcess) -> None:
    body = create_body(
        service,
        sessionId="session-1",
        sessionFile="C:/sessions/original.jsonl",
    )
    status, payload = service.post("/tasks", body)
    assert status == 200
    assert set(payload.keys()) == {"schemaVersion", "task"}
    assert payload["schemaVersion"] == 1
    task = payload["task"]
    assert set(task.keys()) == set(TASK_FIELDS)
    assert task["taskId"] == "task-run-test"
    assert task["runId"] == "run-test"
    assert task["caseId"] == "case-01"
    assert task["state"] == "running"
    assert task["sessionId"] == "session-1"
    assert task["sessionFile"] == "C:/sessions/original.jsonl"
    assert isinstance(task["createdAt"], int) and task["createdAt"] > 0
    assert task["updatedAt"] == task["createdAt"]
    assert task["reportJson"] is None
    assert task["verificationJson"] is None
    assert task["confirmedAt"] is None
    assert task["confirmedBy"] is None
    assert task["confirmationNote"] is None
    assert task["confirmationSource"] is None
    assert task_row_count(service) == 1

    status, repeated = service.post("/tasks", body)
    assert status == 200
    assert repeated["task"] == task
    assert task_row_count(service) == 1

    status, generated = service.post(
        "/tasks",
        {"caseToken": service.token, "runId": "run-generated", "caseId": "case-01"},
    )
    assert status == 200
    assert str(generated["task"]["taskId"]).startswith("task-")
    assert generated["task"]["taskId"] != task["taskId"]
    assert task_row_count(service) == 2

    status, conflict = service.post(
        "/tasks",
        create_body(service, caseId="case-other"),
    )
    assert status == 409
    error = assert_error(conflict, 4010)
    assert error["reason"] == "conflict"
    assert error["state"] == "running"

    status, task_id_conflict = service.post(
        "/tasks",
        create_body(service, taskId="task-run-test", runId="run-other"),
    )
    assert status == 409
    assert assert_error(task_id_conflict, 4010)["reason"] == "conflict"
    assert task_row_count(service) == 2
    assert service.token not in service.read_log()


def test_tasks_api_auth_runs_before_validation_and_extra_fields_rejected(
    service: ServiceProcess,
) -> None:
    status, payload = service.post("/tasks", {**create_body(service), "caseToken": "wrong"})
    assert status == 401
    assert set(assert_error(payload, 4003).keys()) == {"code", "message"}

    status, payload = service.post(
        "/tasks",
        {"caseToken": "wrong", "root": "C:/", "runId": 5},
    )
    assert status == 401
    assert_error(payload, 4003)

    status, payload = service.post_raw("/tasks", b"{not-json")
    assert status == 401
    assert_error(payload, 4003)

    invalid_create_bodies: list[dict[str, Any]] = [
        {"caseToken": service.token, "runId": "run-x", "caseId": "case-01", "root": "C:/"},
        {**create_body(service), "root": "C:/"},
        {**create_body(service), "confirmedAt": 123},
        {**create_body(service), "runId": 5},
        {**create_body(service), "runId": ""},
        {**create_body(service), "caseId": ""},
        {**create_body(service), "taskId": 5},
        {**create_body(service), "taskId": ""},
        {**create_body(service), "sessionId": ""},
        {**create_body(service), "sessionFile": ""},
        {key: value for key, value in create_body(service).items() if key != "runId"},
        {key: value for key, value in create_body(service).items() if key != "caseId"},
    ]
    for body in invalid_create_bodies:
        status, payload = service.post("/tasks", body)
        assert status == 400, body
        assert assert_error(payload, 4001) == {"code": 4001, "message": "request validation failed"}
    assert task_row_count(service) == 0

    status, created = service.post("/tasks", create_body(service))
    assert status == 200
    task_id = str(created["task"]["taskId"])

    valid_report = make_report([log_ref(service.root)])
    invalid_submit_bodies: list[dict[str, Any]] = [
        {"caseToken": service.token},
        {"caseToken": service.token, "report": "not-an-object"},
        {"caseToken": service.token, "report": []},
        {"caseToken": service.token, "report": valid_report, "root": "C:/"},
        {"caseToken": service.token, "report": valid_report, "runId": "run-test"},
    ]
    for body in invalid_submit_bodies:
        status, payload = service.post(f"/tasks/{task_id}/submit-for-review", body)
        assert status == 400, body
        assert assert_error(payload, 4001) == {"code": 4001, "message": "request validation failed"}

    malformed_report = make_report([])
    del malformed_report["candidates"]
    status, payload = service.post(
        f"/tasks/{task_id}/submit-for-review",
        submit_body(service, malformed_report),
    )
    assert status == 400
    assert assert_error(payload, 4001) == {"code": 4001, "message": "invalid report"}

    status, payload = service.post(
        f"/tasks/{task_id}/submit-for-review",
        submit_body(service, {"schemaVersion": 1, "candidates": []}, token="wrong"),
    )
    assert status == 401
    assert_error(payload, 4003)

    invalid_resume_bodies: list[dict[str, Any]] = [
        {"caseToken": service.token, "root": "C:/"},
        {"caseToken": service.token, "sessionId": ""},
        {"caseToken": service.token, "sessionId": 5},
        {"caseToken": service.token, "sessionFile": 5},
    ]
    for body in invalid_resume_bodies:
        status, payload = service.post(f"/tasks/{task_id}/resume", body)
        assert status == 400, body
        assert_error(payload, 4001)
    status, payload = service.post(
        f"/tasks/{task_id}/resume",
        {"caseToken": "wrong", "root": "C:/"},
    )
    assert status == 401
    assert_error(payload, 4003)
    row = fetch_task_row(service, task_id)
    assert row is not None and row["state"] == "running"


def test_tasks_submit_gate_rejected_and_accepted(service: ServiceProcess) -> None:
    status, created = service.post("/tasks", create_body(service))
    assert status == 200
    task_id = str(created["task"]["taskId"])
    initial_row = fetch_task_row(service, task_id)
    assert initial_row is not None

    gate_cases: list[tuple[dict[str, object], list[int]]] = [
        (make_report([{**log_ref(service.root), "snippetHash": "0" * 64}]), [0]),
        (
            make_report([log_ref(service.root), {**log_ref(service.root, 99999), "verifiedExcerpt": "fake"}]),
            [1],
        ),
        (make_report([]), []),
        (make_report([{**log_ref(service.root), "source": "../outside.log"}]), [0]),
    ]
    for report, expected_failed in gate_cases:
        status, payload = service.post(
            f"/tasks/{task_id}/submit-for-review",
            submit_body(service, report),
        )
        assert status == 409
        error = assert_error(payload, 4010)
        assert error["reason"] == "gate_rejected"
        assert error["state"] == "running"
        assert error["failedRefs"] == expected_failed
        row = fetch_task_row(service, task_id)
        assert row == initial_row
        assert row["reportJson"] is None
        assert row["verificationJson"] is None
        assert row["confirmedAt"] is None

    valid_report = make_report([log_ref(service.root), metric_ref(service.root), change_ref(service.root)])
    status, payload = service.post(
        f"/tasks/{task_id}/submit-for-review",
        submit_body(service, valid_report),
    )
    assert status == 200
    assert set(payload.keys()) == {"schemaVersion", "task"}
    task = payload["task"]
    assert task["state"] == "awaiting_confirm"
    assert task["updatedAt"] >= task["createdAt"]
    assert task["confirmedAt"] is None
    assert json.loads(task["reportJson"]) == valid_report
    verification = json.loads(task["verificationJson"])
    assert verification["mainRootCauseVerified"] is True
    assert verification["candidates"][0]["allVerified"] is True
    submitted_row = fetch_task_row(service, task_id)
    assert submitted_row is not None

    status, payload = service.post(
        f"/tasks/{task_id}/submit-for-review",
        submit_body(service, valid_report),
    )
    assert status == 409
    error = assert_error(payload, 4010)
    assert error["reason"] == "invalid_state"
    assert error["state"] == "awaiting_confirm"
    assert fetch_task_row(service, task_id) == submitted_row

    status, payload = service.post(
        "/tasks/task-missing/submit-for-review",
        submit_body(service, valid_report),
    )
    assert status == 404
    assert assert_error(payload, 4012) == {"code": 4012, "message": "task not found"}

    # No confirmation route exists: neither path can move the task to completed.
    for confirm_path in (f"/tasks/{task_id}/confirm", "/confirm"):
        status, _payload = service.post(
            confirm_path,
            {"caseToken": service.token, "taskId": task_id, "note": "should not work"},
        )
        assert status in (404, 405)
    assert fetch_task_row(service, task_id)["state"] == "awaiting_confirm"

    app = create_app(load_config(service.config_path))

    def walk_paths(routes: Any) -> list[str]:
        paths: list[str] = []
        for route in routes:
            path = getattr(route, "path", None)
            if isinstance(path, str):
                paths.append(path)
            nested = getattr(route, "original_router", None)
            if nested is not None:
                paths.extend(walk_paths(nested.routes))
        return paths

    paths = walk_paths(app.routes)
    assert not any("confirm" in path.lower() for path in paths)
    assert {
        "/tasks",
        "/tasks/{taskId}/submit-for-review",
        "/tasks/{taskId}/resume",
    }.issubset(set(paths))

    log_text = service.read_log()
    assert service.token not in log_text
    assert "POOL_EXHAUSTED" not in log_text


def test_tasks_resume_http_keeps_run_id_and_original_session_file(service: ServiceProcess) -> None:
    status, created = service.post(
        "/tasks",
        create_body(
            service,
            taskId="task-resume",
            runId="run-resume",
            sessionId="session-orig",
            sessionFile="C:/sessions/orig.jsonl",
        ),
    )
    assert status == 200
    original_row = fetch_task_row(service, "task-resume")
    assert original_row is not None
    # The HTTP contract has no fail/abort endpoint; put the row into failed state directly.
    set_task_state(service, "task-resume", "failed")

    status, payload = service.post(
        "/tasks/task-resume/resume",
        {
            "caseToken": service.token,
            "sessionId": "session-new",
            "sessionFile": "C:/sessions/new.jsonl",
        },
    )
    assert status == 200
    assert set(payload.keys()) == {"schemaVersion", "task"}
    resumed = payload["task"]
    assert resumed["state"] == "running"
    assert resumed["runId"] == "run-resume"
    assert resumed["sessionId"] == "session-new"
    assert resumed["sessionFile"] == "C:/sessions/orig.jsonl"
    assert resumed["createdAt"] == original_row["createdAt"]
    assert resumed["updatedAt"] >= original_row["updatedAt"]
    running_row = fetch_task_row(service, "task-resume")
    assert running_row is not None

    status, payload = service.post("/tasks/task-resume/resume", {"caseToken": service.token})
    assert status == 409
    error = assert_error(payload, 4010)
    assert error["reason"] == "invalid_state"
    assert error["state"] == "running"
    assert fetch_task_row(service, "task-resume") == running_row

    service.post(
        "/tasks",
        create_body(
            service,
            taskId="task-interrupted",
            runId="run-interrupted",
            sessionId="session-keep",
        ),
    )
    set_task_state(service, "task-interrupted", "interrupted")
    status, payload = service.post("/tasks/task-interrupted/resume", {"caseToken": service.token})
    assert status == 200
    assert payload["task"]["state"] == "running"
    assert payload["task"]["sessionId"] == "session-keep"

    service.post(
        "/tasks",
        create_body(service, taskId="task-awaiting", runId="run-awaiting"),
    )
    status, payload = service.post(
        "/tasks/task-awaiting/submit-for-review",
        submit_body(service, make_report([log_ref(service.root)])),
    )
    assert status == 200
    assert payload["task"]["state"] == "awaiting_confirm"
    awaiting_row = fetch_task_row(service, "task-awaiting")
    status, payload = service.post("/tasks/task-awaiting/resume", {"caseToken": service.token})
    assert status == 409
    assert assert_error(payload, 4010)["state"] == "awaiting_confirm"
    assert fetch_task_row(service, "task-awaiting") == awaiting_row

    status, payload = service.post("/tasks/task-missing/resume", {"caseToken": service.token})
    assert status == 404
    assert assert_error(payload, 4012) == {"code": 4012, "message": "task not found"}


def test_tasks_api_disabled_returns_403_4011_without_creating_task_db(
    service_factory: ServiceLauncher,
) -> None:
    root = service_factory.copy_case("case-01")
    disabled = service_factory.start(
        root=root,
        feature_overrides={
            "P8_TASK_STATE_ENABLED": False,
            "P8_COMPLETION_GATE_ENABLED": False,
        },
    )
    expected = {
        "error": {
            "code": 4011,
            "message": "P8 task state disabled",
            "disabled": True,
        }
    }
    valid_report = make_report([log_ref(disabled.root)])

    status, payload = disabled.post("/tasks", create_body(disabled))
    assert status == 403
    assert payload == expected

    status, payload = disabled.post(
        "/tasks/task-x/submit-for-review",
        submit_body(disabled, valid_report),
    )
    assert status == 403
    assert payload == expected

    status, payload = disabled.post("/tasks/task-x/resume", {"caseToken": disabled.token})
    assert status == 403
    assert payload == expected

    status, payload = disabled.post("/tasks", {**create_body(disabled), "caseToken": "wrong"})
    assert status == 401
    assert_error(payload, 4003)

    assert not task_db_path(disabled).exists()
    assert disabled.token not in disabled.read_log()


def test_tasks_submit_gate_does_not_depend_on_p2_enabled(service_factory: ServiceLauncher) -> None:
    root = service_factory.copy_case("case-01")
    service = service_factory.start(root=root, feature_overrides={"P2_ENABLED": False})

    status, _payload = service.post("/tasks", create_body(service, taskId="task-bad", runId="run-bad"))
    assert status == 200
    bad_report = make_report([{**log_ref(root), "snippetHash": "0" * 64}])
    status, payload = service.post(
        "/tasks/task-bad/submit-for-review",
        submit_body(service, bad_report),
    )
    assert status == 409
    error = assert_error(payload, 4010)
    assert error["reason"] == "gate_rejected"
    assert error["state"] == "running"
    row = fetch_task_row(service, "task-bad")
    assert row is not None and row["state"] == "running" and row["reportJson"] is None

    status, _payload = service.post("/tasks", create_body(service, taskId="task-good", runId="run-good"))
    assert status == 200
    status, payload = service.post(
        "/tasks/task-good/submit-for-review",
        submit_body(service, make_report([log_ref(root)])),
    )
    assert status == 200
    assert payload["task"]["state"] == "awaiting_confirm"
    verification = json.loads(payload["task"]["verificationJson"])
    assert verification["mainRootCauseVerified"] is True


def test_tasks_submit_persists_cleaned_report_without_model_excerpts(service: ServiceProcess) -> None:
    """Direct HTTP submit must store the cleaned report, never model-supplied verifiedExcerpt."""
    status, created = service.post("/tasks", create_body(service))
    assert status == 200
    task_id = str(created["task"]["taskId"])

    ref0 = {**log_ref(service.root), "verifiedExcerpt": "FORGED_MODEL_EXCERPT_SHOULD_NOT_PERSIST"}
    ref1 = {**metric_ref(service.root), "verifiedExcerpt": "FORGED_MODEL_EXCERPT_SHOULD_NOT_PERSIST"}
    report = make_report(
        [ref0, ref1],
        candidates=[
            {
                "module": "payment-svc",
                "causeCode": "POOL_EXHAUSTED",
                "confidence": "speculative",
                "evidenceRefs": [ref0, ref1],
            },
            {
                "module": "other-svc",
                "causeCode": "SECONDARY",
                "confidence": "bogus-label",
                "evidenceRefs": [],
            },
        ],
    )
    status, payload = service.post(
        f"/tasks/{task_id}/submit-for-review",
        submit_body(service, report),
    )
    assert status == 200
    assert payload["task"]["state"] == "awaiting_confirm"

    row = fetch_task_row(service, task_id)
    assert row is not None
    stored_raw = row["reportJson"]
    assert stored_raw is not None
    assert "FORGED_MODEL_EXCERPT_SHOULD_NOT_PERSIST" not in stored_raw
    assert "verifiedExcerpt" not in stored_raw

    stored = json.loads(stored_raw)
    assert json.loads(payload["task"]["reportJson"]) == stored
    # P2-disabled label rules on stored report: valid labels kept, invalid normalized to unchecked.
    assert stored["candidates"][0]["confidence"] == "speculative"
    assert stored["candidates"][1]["confidence"] == "unchecked"
    assert len(stored["candidates"][0]["evidenceRefs"]) == 2
