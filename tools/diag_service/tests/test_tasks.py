"""P8-1 unit tests: task store, state machine matrix, evidence gate, confirmation, heartbeat, resume."""

from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace
from pathlib import Path
from typing import Any

import pytest

from app.db import TaskDatabase
from app.tasks import TASK_FIELDS, TaskError, TaskService
from task_support import change_ref, copy_case, line_at, log_ref, make_report, metric_ref, run

START_MS = 1_700_000_000_000


class FakeClock:
    def __init__(self, now: int = START_MS) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now

    def advance(self, ms: int) -> int:
        self.now += ms
        return self.now


def make_service(
    tmp_path: Path,
    *,
    enabled: bool = True,
    clock: FakeClock | None = None,
) -> tuple[TaskService, TaskDatabase, Path, FakeClock]:
    root = copy_case(tmp_path / "case")
    db = TaskDatabase(tmp_path / "tasks.db")
    fake_clock = clock or FakeClock()
    service = TaskService(db, root, task_state_enabled=enabled, clock_ms=fake_clock)
    return service, db, root, fake_clock


def task_rows(db: TaskDatabase) -> list[dict[str, Any]]:
    connection = sqlite3.connect(db.path)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute("SELECT * FROM tasks ORDER BY taskId").fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def task_count(db: TaskDatabase) -> int:
    return len(task_rows(db))


def set_updated_at(db: TaskDatabase, task_id: str, value: int) -> None:
    connection = sqlite3.connect(db.path)
    try:
        connection.execute("UPDATE tasks SET updatedAt = ? WHERE taskId = ?", (value, task_id))
        connection.commit()
    finally:
        connection.close()


def expect_error(
    fn: Any,
    *,
    http_status: int,
    code: int,
    reason: str | None = None,
    state: str | None = None,
) -> TaskError:
    with pytest.raises(TaskError) as exc_info:
        fn()
    exc = exc_info.value
    assert exc.http_status == http_status
    assert exc.code == code
    if reason is not None:
        assert exc.reason == reason
    if state is not None:
        assert exc.state == state
    return exc


def make_ready_task(
    service: TaskService,
    root: Path,
    *,
    task_id: str,
    run_id: str,
) -> tuple[dict[str, object], dict[str, object]]:
    service.create_task(run_id, "case-01", task_id=task_id)
    report = make_report([log_ref(root)])
    task = run(service.submit_for_review(task_id, {"report": report}))
    assert task["state"] == "awaiting_confirm"
    return task, report


def test_create_task_defaults_serialization_and_idempotency(tmp_path: Path) -> None:
    service, db, _root, clock = make_service(tmp_path)

    created = service.create_task(
        "run-1",
        "case-01",
        session_id="sess-1",
        session_file="C:/sessions/s1.jsonl",
    )
    assert set(created.keys()) == set(TASK_FIELDS)
    assert str(created["taskId"]).startswith("task-")
    assert created["runId"] == "run-1"
    assert created["caseId"] == "case-01"
    assert created["state"] == "running"
    assert created["sessionId"] == "sess-1"
    assert created["sessionFile"] == "C:/sessions/s1.jsonl"
    assert created["reportJson"] is None
    assert created["verificationJson"] is None
    assert created["createdAt"] == START_MS
    assert created["updatedAt"] == START_MS
    assert created["confirmedAt"] is None
    assert created["confirmedBy"] is None
    assert created["confirmationNote"] is None
    assert created["confirmationSource"] is None
    assert task_count(db) == 1

    clock.advance(5_000)
    repeated = service.create_task(
        "run-1",
        "case-01",
        task_id=str(created["taskId"]),
        session_id="sess-1",
        session_file="C:/sessions/s1.jsonl",
    )
    assert repeated == created
    assert task_count(db) == 1

    # Omitted optional metadata is not treated as a conflict and still returns the existing row.
    assert service.create_task("run-1", "case-01") == created

    second = service.create_task("run-2", "case-01")
    assert second["taskId"] != created["taskId"]
    assert task_count(db) == 2

    for conflicting in (
        lambda: service.create_task("run-1", "case-other", task_id=str(created["taskId"])),
        lambda: service.create_task("run-1", "case-01", task_id="task-different"),
        lambda: service.create_task("run-1", "case-01", session_id="sess-other"),
        lambda: service.create_task("run-1", "case-01", session_file="C:/sessions/other.jsonl"),
        lambda: service.create_task("run-3", "case-01", task_id=str(created["taskId"])),
    ):
        expect_error(conflicting, http_status=409, code=4010, reason="conflict")
    assert task_count(db) == 2

    expect_error(
        lambda: service.create_task("", "case-01"),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: service.create_task("run-4", ""),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: service.create_task("run-4", "case-01", task_id=""),
        http_status=400,
        code=4001,
    )


def test_transition_task_matrix_and_completed_terminal(tmp_path: Path) -> None:
    service, _db, root, clock = make_service(tmp_path)
    failed = service.create_task("run-failed", "case-01", task_id="task-failed")
    interrupted = service.create_task("run-interrupted", "case-01", task_id="task-interrupted")
    running = service.create_task("run-running", "case-01", task_id="task-running")

    clock.advance(100)
    failed_after = service.transition_task("task-failed", "failed")
    assert failed_after["state"] == "failed"
    assert failed_after["updatedAt"] == clock.now
    clock.advance(100)
    interrupted_after = service.transition_task("task-interrupted", "interrupted")
    assert interrupted_after["state"] == "interrupted"
    assert interrupted_after["updatedAt"] == clock.now
    del failed, interrupted, running

    before = service.get_task("task-running")
    clock.advance(100)
    for next_state in ("running", "awaiting_confirm", "completed"):
        expect_error(
            lambda next_state=next_state: service.transition_task("task-running", next_state),
            http_status=409,
            code=4010,
            reason="invalid_state",
            state="running",
        )
    after = service.get_task("task-running")
    assert after == before
    assert after["reportJson"] is None

    for source_id, source_state in (
        ("task-failed", "failed"),
        ("task-interrupted", "interrupted"),
    ):
        for next_state in ("running", "failed", "interrupted", "awaiting_confirm", "completed"):
            expect_error(
                lambda source_id=source_id, next_state=next_state: service.transition_task(
                    source_id, next_state
                ),
                http_status=409,
                code=4010,
                reason="invalid_state",
                state=source_state,
            )

    expect_error(
        lambda: service.transition_task("task-running", "bogus"),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: service.transition_task("task-missing", "failed"),
        http_status=404,
        code=4012,
    )

    ready, _report = make_ready_task(service, root, task_id="task-done", run_id="run-done")
    assert ready["state"] == "awaiting_confirm"
    completed = run(
        service.confirm_completion(
            "task-done",
            {"note": "verified by human"},
            lambda _approval: {"approved": True, "confirmedBy": "human-a"},
        )
    )
    assert completed["state"] == "completed"
    completed_snapshot = service.get_task("task-done")
    clock.advance(500)
    for next_state in ("running", "awaiting_confirm", "failed", "interrupted", "completed"):
        expect_error(
            lambda next_state=next_state: service.transition_task("task-done", next_state),
            http_status=409,
            code=4010,
            reason="invalid_state",
            state="completed",
        )
    expect_error(
        lambda: run(service.submit_for_review("task-done", {"report": make_report([log_ref(root)])})),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="completed",
    )
    expect_error(
        lambda: service.resume_task("task-done", {}),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="completed",
    )
    assert service.get_task("task-done") == completed_snapshot


def test_submit_for_review_gate_rejections_leave_running_clean(tmp_path: Path) -> None:
    service, db, root, clock = make_service(tmp_path)
    service.create_task("run-1", "case-01", task_id="task-1")
    initial = service.get_task("task-1")

    invalid_cases: list[tuple[str, dict[str, object], list[int]]] = [
        ("tampered_hash", make_report([{**log_ref(root), "snippetHash": "0" * 64}]), [0]),
        ("missing_line", make_report([log_ref(root, 99999)]), [0]),
        ("empty_refs", make_report([]), []),
        ("path_escape", make_report([{**log_ref(root), "source": "../outside.log"}]), [0]),
        (
            "mixed_refs",
            make_report([log_ref(root), {**log_ref(root, 99999), "verifiedExcerpt": "fake"}]),
            [1],
        ),
    ]
    for label, report, expected_failed in invalid_cases:
        clock.advance(10)
        exc = expect_error(
            lambda report=report: run(service.submit_for_review("task-1", {"report": report})),
            http_status=409,
            code=4010,
            reason="gate_rejected",
            state="running",
        )
        assert exc.extra["failedRefs"] == expected_failed, label
        payload_error = exc.payload()["error"]
        assert payload_error["reason"] == "gate_rejected"
        assert payload_error["state"] == "running"
        assert payload_error["failedRefs"] == expected_failed
        assert service.get_task("task-1") == initial

    clock.advance(10)
    malformed = make_report([])
    del malformed["candidates"]
    expect_error(
        lambda: run(service.submit_for_review("task-1", {"report": malformed})),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: run(service.submit_for_review("task-1", {})),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: run(
            service.submit_for_review(
                "task-1",
                {"report": make_report([log_ref(root)]), "runId": "run-other"},
            )
        ),
        http_status=409,
        code=4010,
        reason="conflict",
        state="running",
    )
    assert service.get_task("task-1") == initial

    # Duplicate submit from awaiting_confirm is rejected without changing stored report/timestamps.
    service.create_task("run-2", "case-01", task_id="task-2")
    first = run(service.submit_for_review("task-2", {"report": make_report([log_ref(root)])}))
    assert first["state"] == "awaiting_confirm"
    clock.advance(10)
    snapshot = service.get_task("task-2")
    expect_error(
        lambda: run(
            service.submit_for_review(
                "task-2",
                {"report": make_report([log_ref(root, 1)], confidence="confirmed")},
            )
        ),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="awaiting_confirm",
    )
    assert service.get_task("task-2") == snapshot

    # Non-running states reject submit-for-review as invalid_state.
    service.create_task("run-3", "case-01", task_id="task-3")
    service.transition_task("task-3", "failed")
    clock.advance(10)
    failed_snapshot = service.get_task("task-3")
    expect_error(
        lambda: run(service.submit_for_review("task-3", {"report": make_report([log_ref(root)])})),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="failed",
    )
    assert service.get_task("task-3") == failed_snapshot

    expect_error(
        lambda: run(service.submit_for_review("task-missing", {"report": make_report([log_ref(root)])})),
        http_status=404,
        code=4012,
    )
    rows = {row["taskId"]: row for row in task_rows(db)}
    assert rows["task-1"]["reportJson"] is None
    assert rows["task-1"]["verificationJson"] is None
    assert rows["task-1"]["confirmedAt"] is None


def test_submit_for_review_success_and_can_complete(tmp_path: Path) -> None:
    service, _db, root, clock = make_service(tmp_path)
    service.create_task("run-1", "case-01", task_id="task-1")
    initial = service.get_task("task-1")
    clock.advance(250)
    report = make_report([log_ref(root), metric_ref(root), change_ref(root)])
    submitted = run(
        service.submit_for_review(
            "task-1",
            {"report": report, "runId": "run-1"},
        )
    )
    assert submitted["state"] == "awaiting_confirm"
    assert submitted["updatedAt"] == clock.now
    assert submitted["updatedAt"] > int(initial["updatedAt"])
    assert submitted["confirmedAt"] is None
    assert submitted["confirmedBy"] is None
    assert submitted["confirmationNote"] is None
    assert submitted["confirmationSource"] is None

    stored_report = json.loads(submitted["reportJson"])  # type: ignore[arg-type]
    assert stored_report == report
    verification = json.loads(submitted["verificationJson"])  # type: ignore[arg-type]
    assert verification["caseId"] == "case-01"
    assert verification["mainRootCauseVerified"] is True
    assert verification["candidates"][0]["allVerified"] is True
    assert [ref["verified"] for ref in verification["candidates"][0]["refs"]] == [True, True, True]
    assert verification["candidates"][0]["refs"][0]["verifiedExcerpt"] == line_at(root, "app.log", 92)

    snapshot = service.get_task("task-1")
    assert run(service.can_complete_task(submitted, verification)) is True
    assert service.get_task("task-1") == snapshot

    running_task = service.create_task("run-2", "case-01", task_id="task-2")
    assert run(service.can_complete_task(running_task, verification)) is False
    assert run(service.can_complete_task(submitted, {"mainRootCauseVerified": False})) is False
    assert run(service.can_complete_task(submitted, "not-an-object")) is False
    tampered_task = {
        **submitted,
        "reportJson": json.dumps(
            make_report([{**log_ref(root), "snippetHash": "0" * 64}])
        ),
    }
    assert run(service.can_complete_task(tampered_task, verification)) is False
    assert run(service.can_complete_task({**submitted, "reportJson": None}, verification)) is False
    assert run(service.can_complete_task({**submitted, "reportJson": "{not-json"}, verification)) is False
    assert service.get_task("task-1") == snapshot


def test_confirm_completion_provider_paths_and_server_timestamp(tmp_path: Path) -> None:
    service, _db, root, clock = make_service(tmp_path)
    running = service.create_task("run-running", "case-01", task_id="task-running")
    provider_calls: list[object] = []

    def counting_provider(approval: object) -> bool:
        provider_calls.append(approval)
        return True

    expect_error(
        lambda: run(
            service.confirm_completion(str(running["taskId"]), {}, counting_provider)
        ),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="running",
    )
    assert provider_calls == []

    ready, _report = make_ready_task(service, root, task_id="task-ready", run_id="run-ready")
    ready_snapshot = service.get_task("task-ready")
    assert ready["state"] == "awaiting_confirm"

    for bad_approval in (
        "not-a-dict",
        None,
        {"confirmedAt": START_MS},
        {"confirmedBy": "caller"},
        {"note": "ok", "confirmedAt": START_MS},
        {"note": 7},
    ):
        expect_error(
            lambda bad_approval=bad_approval: run(
                service.confirm_completion("task-ready", bad_approval, counting_provider)
            ),
            http_status=400,
            code=4001,
        )
    assert provider_calls == []
    expect_error(
        lambda: run(service.confirm_completion("task-ready", {}, counting_provider, "bogus")),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: run(service.confirm_completion("task-ready", {}, counting_provider, confirmed_by="")),
        http_status=400,
        code=4001,
    )

    def raises(_approval: object) -> bool:
        raise RuntimeError("tty closed")

    async def async_false(_approval: object) -> bool:
        return False

    for provider in (
        None,
        lambda _approval: False,
        lambda _approval: None,
        lambda _approval: {"approved": False},
        lambda _approval: SimpleNamespace(approved=False),
        raises,
        async_false,
    ):
        expect_error(
            lambda provider=provider: run(service.confirm_completion("task-ready", {}, provider)),
            http_status=409,
            code=4010,
            reason="approval_rejected",
            state="awaiting_confirm",
        )
        assert service.get_task("task-ready") == ready_snapshot

    # Server-generated confirmedAt and provider-supplied identity; caller note is recorded.
    approved_note: list[object] = []

    async def async_true(approval: object) -> bool:
        approved_note.append(approval)
        return True

    clock.advance(1234)
    completed = run(
        service.confirm_completion(
            "task-ready",
            {"note": "human checked the evidence"},
            async_true,
            "test",
        )
    )
    assert approved_note == [{"note": "human checked the evidence"}]
    assert completed["state"] == "completed"
    assert completed["confirmedAt"] == clock.now
    assert completed["confirmedAt"] != ready["updatedAt"]
    assert completed["updatedAt"] == clock.now
    assert completed["confirmedBy"] == "test"
    assert completed["confirmationNote"] == "human checked the evidence"
    assert completed["confirmationSource"] == "test"

    clock.advance(10_000)
    expect_error(
        lambda: run(service.confirm_completion("task-ready", {}, lambda _approval: True)),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="completed",
    )
    assert service.get_task("task-ready") == completed

    service.create_task("run-alice", "case-01", task_id="task-alice")
    run(service.submit_for_review("task-alice", {"report": make_report([log_ref(root)])}))
    alice = run(
        service.confirm_completion(
            "task-alice",
            {},
            lambda _approval: {"approved": True, "confirmedBy": "alice"},
        )
    )
    assert alice["confirmedBy"] == "alice"

    service.create_task("run-bob", "case-01", task_id="task-bob")
    run(service.submit_for_review("task-bob", {"report": make_report([log_ref(root)])}))
    bob = run(
        service.confirm_completion(
            "task-bob",
            {},
            lambda _approval: SimpleNamespace(approved=True, confirmedBy="bob"),
        )
    )
    assert bob["confirmedBy"] == "bob"

    service.create_task("run-param", "case-01", task_id="task-param")
    run(service.submit_for_review("task-param", {"report": make_report([log_ref(root)])}))
    via_param = run(
        service.confirm_completion(
            "task-param",
            {},
            lambda _approval: True,
            confirmed_by="test-human",
        )
    )
    assert via_param["confirmedBy"] == "test-human"

    service.create_task("run-api", "case-01", task_id="task-api")
    run(service.submit_for_review("task-api", {"report": make_report([log_ref(root)])}))
    via_api = run(
        service.confirm_completion(
            "task-api",
            {},
            lambda _approval: True,
            "api",
        )
    )
    assert via_api["confirmationSource"] == "api"
    assert via_api["confirmedBy"] == "api"


def test_heartbeat_scan_only_running_and_awaiting_immune(tmp_path: Path) -> None:
    service, db, root, clock = make_service(tmp_path)
    service.create_task("run-stale", "case-01", task_id="task-stale")
    service.create_task("run-recent", "case-01", task_id="task-recent")
    service.create_task("run-boundary", "case-01", task_id="task-boundary")
    service.create_task("run-awaiting", "case-01", task_id="task-awaiting")
    run(
        service.submit_for_review(
            "task-awaiting", {"report": make_report([log_ref(root)])}
        )
    )

    ten_days = 10 * 24 * 60 * 60 * 1000
    stale_after = 1_000
    set_updated_at(db, "task-stale", clock.now - ten_days)
    set_updated_at(db, "task-recent", clock.now - 500)
    set_updated_at(db, "task-boundary", clock.now - stale_after)
    set_updated_at(db, "task-awaiting", clock.now - ten_days)
    awaiting_before = service.get_task("task-awaiting")
    assert awaiting_before["updatedAt"] == clock.now - ten_days

    outcome = service.heartbeat_scan(stale_after, now_ms=clock.now)
    assert outcome == {"transitioned": 1, "disabled": False}
    assert service.get_task("task-stale")["state"] == "interrupted"
    assert service.get_task("task-stale")["updatedAt"] == clock.now
    assert service.get_task("task-recent")["state"] == "running"
    assert service.get_task("task-boundary")["state"] == "running"
    assert service.get_task("task-awaiting") == awaiting_before
    assert service.get_task("task-awaiting")["state"] == "awaiting_confirm"
    assert service.get_task("task-awaiting")["updatedAt"] == clock.now - ten_days

    clock.advance(2_000)
    outcome_again = service.heartbeat_scan(stale_after)
    assert outcome_again == {"transitioned": 2, "disabled": False}
    assert service.get_task("task-recent")["state"] == "interrupted"
    assert service.get_task("task-boundary")["state"] == "interrupted"
    assert service.get_task("task-awaiting") == awaiting_before


def test_resume_task_rules(tmp_path: Path) -> None:
    service, _db, root, clock = make_service(tmp_path)
    created = service.create_task(
        "run-resume",
        "case-01",
        task_id="task-resume",
        session_id="sess-orig",
        session_file="C:/sessions/orig.jsonl",
    )
    clock.advance(100)
    service.transition_task("task-resume", "failed")
    failed_snapshot = service.get_task("task-resume")

    expect_error(
        lambda: service.resume_task("task-resume", {"runId": "run-other"}),
        http_status=409,
        code=4010,
        reason="conflict",
        state="failed",
    )
    assert service.get_task("task-resume") == failed_snapshot

    clock.advance(200)
    resumed = service.resume_task(
        "task-resume",
        {
            "runId": "run-resume",
            "sessionId": "sess-new",
            "sessionFile": "C:/sessions/new.jsonl",
        },
    )
    assert resumed["state"] == "running"
    assert resumed["runId"] == "run-resume"
    assert resumed["sessionId"] == "sess-new"
    assert resumed["sessionFile"] == "C:/sessions/orig.jsonl"
    assert resumed["createdAt"] == created["createdAt"]
    assert resumed["updatedAt"] == clock.now
    assert resumed["confirmedAt"] is None
    assert resumed["confirmedBy"] is None
    assert resumed["confirmationNote"] is None
    assert resumed["confirmationSource"] is None

    running_snapshot = service.get_task("task-resume")
    clock.advance(100)
    expect_error(
        lambda: service.resume_task("task-resume", {"sessionId": "sess-again"}),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="running",
    )
    assert service.get_task("task-resume") == running_snapshot

    service.create_task(
        "run-interrupted",
        "case-01",
        task_id="task-interrupted",
        session_id="sess-keep",
    )
    service.transition_task("task-interrupted", "interrupted")
    interrupted_resumed = service.resume_task("task-interrupted", {"sessionId": None})
    assert interrupted_resumed["state"] == "running"
    assert interrupted_resumed["sessionId"] == "sess-keep"

    ready, _report = make_ready_task(
        service, root, task_id="task-awaiting", run_id="run-awaiting"
    )
    expect_error(
        lambda: service.resume_task("task-awaiting", {}),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="awaiting_confirm",
    )
    assert service.get_task("task-awaiting")["state"] == ready["state"]

    completed = run(
        service.confirm_completion("task-awaiting", {}, lambda _approval: True)
    )
    expect_error(
        lambda: service.resume_task("task-awaiting", {}),
        http_status=409,
        code=4010,
        reason="invalid_state",
        state="completed",
    )
    assert service.get_task("task-awaiting") == completed

    expect_error(
        lambda: service.resume_task("task-resume", {"sessionId": ""}),
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: service.resume_task("task-resume", []),  # type: ignore[arg-type]
        http_status=400,
        code=4001,
    )
    expect_error(
        lambda: service.resume_task("task-missing", {}),
        http_status=404,
        code=4012,
    )


def test_task_state_disabled_rejects_every_write_without_db_changes(tmp_path: Path) -> None:
    service, db, root, clock = make_service(tmp_path)
    baseline = service.create_task("run-baseline", "case-01", task_id="task-baseline")
    baseline_before = service.get_task("task-baseline")

    disabled = TaskService(db, root, task_state_enabled=False, clock_ms=clock)
    expected_payload = {
        "error": {
            "code": 4011,
            "message": "P8 task state disabled",
            "disabled": True,
        }
    }

    def assert_disabled_error(fn: Any) -> None:
        exc = expect_error(fn, http_status=403, code=4011)
        assert exc.message == "P8 task state disabled"
        assert exc.payload() == expected_payload

    assert_disabled_error(lambda: disabled.create_task("run-new", "case-01"))
    assert_disabled_error(lambda: disabled.get_task("task-baseline"))
    assert_disabled_error(lambda: disabled.transition_task("task-baseline", "failed"))
    assert_disabled_error(
        lambda: run(
            disabled.submit_for_review(
                "task-baseline", {"report": make_report([log_ref(root)])}
            )
        )
    )
    assert_disabled_error(
        lambda: run(disabled.confirm_completion("task-baseline", {}, lambda _approval: True))
    )
    assert_disabled_error(lambda: disabled.resume_task("task-baseline", {}))
    assert disabled.heartbeat_scan(0) == {"transitioned": 0, "disabled": True}
    assert (
        run(
            disabled.can_complete_task(
                baseline, {"mainRootCauseVerified": True}
            )
        )
        is False
    )
    assert service.get_task("task-baseline") == baseline_before
    assert task_count(db) == 1

    fresh_db = TaskDatabase(tmp_path / "fresh-tasks.db")
    fresh_disabled = TaskService(fresh_db, root, task_state_enabled=False)
    expect_error(
        lambda: fresh_disabled.create_task("run-x", "case-01"),
        http_status=403,
        code=4011,
    )
    assert fresh_disabled.heartbeat_scan(0) == {"transitioned": 0, "disabled": True}
    assert (
        run(
            fresh_disabled.can_complete_task({}, {"mainRootCauseVerified": True})
        )
        is False
    )
    assert task_count(fresh_db) == 0

    no_db_disabled = TaskService(None, root, task_state_enabled=False)
    expect_error(
        lambda: no_db_disabled.create_task("run-y", "case-01"),
        http_status=403,
        code=4011,
    )
    assert no_db_disabled.heartbeat_scan(0) == {"transitioned": 0, "disabled": True}
    assert (
        run(
            no_db_disabled.can_complete_task({}, {"mainRootCauseVerified": True})
        )
        is False
    )

    assert TaskService.createTask is TaskService.create_task
    assert TaskService.getTask is TaskService.get_task
    assert TaskService.transitionTask is TaskService.transition_task
    assert TaskService.submitForReview is TaskService.submit_for_review
    assert TaskService.canCompleteTask is TaskService.can_complete_task
    assert TaskService.confirmCompletion is TaskService.confirm_completion
    assert TaskService.heartbeatScan is TaskService.heartbeat_scan
    assert TaskService.resumeTask is TaskService.resume_task
