"""P8 minimal task state machine: task rows, evidence gate, human confirmation, heartbeat, resume.

All task state lives in the separate `tasks` table defined by contracts.md section 7.2; column names
stay camelCase because the contract names them verbatim. `P2_ENABLED` is deliberately never read here:
`submit_for_review` and `can_complete_task` always run the real P2 pure verification, so evidence
gating is identical whatever report-label rewriting P2 did upstream.

Public lifecycle methods (snake_case) and contract-name aliases:
  create_task / createTask, get_task / getTask, transition_task / transitionTask,
  submit_for_review / submitForReview, can_complete_task / canCompleteTask,
  confirm_completion / confirmCompletion, heartbeat_scan / heartbeatScan, resume_task / resumeTask.

Error mapping (`TaskError`; api_tasks.py returns the payload with its HTTP status):
  - 403 + 4011 `{"error": {"code": 4011, "message": "P8 task state disabled", "disabled": true}}`
    when `P8_TASK_STATE_ENABLED=false`: every task API fails, heartbeat is a no-op, no DB write.
  - 404 + 4012 for an unknown taskId.
  - 409 + 4010 with `reason` and current `state` for `invalid_state` (transition/action not allowed
    from the current state, including completed terminal refusal), `gate_rejected` (primary evidence
    failed P2 verification; extra `failedRefs` lists failing ref indices), `approval_rejected`
    (missing/false/raising confirmation provider), or `conflict` (runId/taskId metadata conflict,
    immutable runId mismatch).
  - 400 + 4001 for malformed caller input (invalid report shape, bad humanApproval keys, etc.).

`P8_COMPLETION_GATE_ENABLED` is not consulted here: it gates the extension hook that creates and
submits tasks so P4 leaves no auto-created tasks behind. These HTTP adapters follow
`P8_TASK_STATE_ENABLED` only, matching contracts.md section 7.1 and the config validation rule.
"""

from __future__ import annotations

import inspect
import json
import sqlite3
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .db import TaskDatabase
from .errors import ApiError
from .evidence import has_verifiable_evidence, rewrite_report, validate_report

TASK_STATES = frozenset({"running", "awaiting_confirm", "completed", "failed", "interrupted"})
CONFIRMATION_SOURCES = frozenset({"tty", "test", "api"})
ALLOWED_HUMAN_APPROVAL_KEYS = frozenset({"note"})
GENERIC_TRANSITIONS = frozenset({("running", "failed"), ("running", "interrupted")})
TASK_FIELDS = (
    "taskId",
    "runId",
    "caseId",
    "state",
    "sessionId",
    "sessionFile",
    "reportJson",
    "verificationJson",
    "createdAt",
    "updatedAt",
    "confirmedAt",
    "confirmedBy",
    "confirmationNote",
    "confirmationSource",
)


class TaskError(Exception):
    """Structured P8 domain error carrying its HTTP mapping and contract error payload fields."""

    def __init__(
        self,
        http_status: int,
        code: int,
        message: str,
        *,
        reason: str | None = None,
        state: str | None = None,
        extra: Mapping[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message
        self.reason = reason
        self.state = state
        self.extra = dict(extra) if extra else {}

    def payload(self) -> dict[str, object]:
        """Build the contract error JSON body for this failure."""
        error: dict[str, object] = {"code": self.code, "message": self.message}
        if self.reason is not None:
            error["reason"] = self.reason
        if self.state is not None:
            error["state"] = self.state
        error.update(self.extra)
        return {"error": error}


ConfirmationProvider = Callable[[Mapping[str, object]], object]


def _disabled_error() -> TaskError:
    return TaskError(403, 4011, "P8 task state disabled", extra={"disabled": True})


def _not_found_error() -> TaskError:
    return TaskError(404, 4012, "task not found")


def _invalid_request(message: str) -> TaskError:
    return TaskError(400, 4001, message)


def _invalid_state(
    state: str,
    message: str,
    *,
    reason: str = "invalid_state",
    extra: Mapping[str, object] | None = None,
) -> TaskError:
    return TaskError(409, 4010, message, reason=reason, state=state, extra=extra)


def _default_clock_ms() -> int:
    return int(time.time() * 1000)


def _row_to_task(row: Any) -> dict[str, object]:
    return {name: row[name] for name in TASK_FIELDS}


def _parse_provider_result(result: object) -> tuple[bool, str | None]:
    """Interpret a confirmation provider result: bool, mapping, or object carrying `approved`."""
    if isinstance(result, bool):
        return result, None
    if isinstance(result, Mapping):
        approved = result.get("approved")
        identity = result.get("confirmedBy")
    else:
        approved = getattr(result, "approved", None)
        identity = getattr(result, "confirmedBy", None)
    if approved is not True:
        return False, None
    return True, identity if isinstance(identity, str) and identity else None


class TaskService:
    """SQLite-backed P8 task service; one instance per diagnostic service process."""

    def __init__(
        self,
        task_db: TaskDatabase | None,
        allowed_root: Path | str,
        *,
        task_state_enabled: bool = True,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if task_state_enabled and task_db is None:
            raise ValueError("TaskDatabase is required when P8 task state is enabled")
        self._db = task_db
        self._allowed_root = Path(allowed_root)
        self._enabled = task_state_enabled
        self._clock = clock_ms or _default_clock_ms

    def _enabled_db(self) -> TaskDatabase:
        if not self._enabled or self._db is None:
            raise _disabled_error()
        return self._db

    def get_task(self, task_id: str) -> dict[str, object]:
        """Return the serialized task row or raise 404 + 4012; disabled when task state is off."""
        db = self._enabled_db()
        if not isinstance(task_id, str) or not task_id:
            raise _invalid_request("taskId must be a non-empty string")
        with db.locked_connection() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
        if row is None:
            raise _not_found_error()
        return _row_to_task(row)

    def create_task(
        self,
        run_id: str,
        case_id: str,
        *,
        task_id: str | None = None,
        session_id: str | None = None,
        session_file: str | None = None,
    ) -> dict[str, object]:
        """Create a `running` task; same runId + same metadata returns the existing row idempotently."""
        db = self._enabled_db()
        for name, value in (("runId", run_id), ("caseId", case_id)):
            if not isinstance(value, str) or not value:
                raise _invalid_request(f"{name} must be a non-empty string")
        for name, value in (("taskId", task_id), ("sessionId", session_id), ("sessionFile", session_file)):
            if value is not None and (not isinstance(value, str) or not value):
                raise _invalid_request(f"{name} must be a non-empty string")
        now = self._clock()
        with db.immediate_transaction() as connection:
            existing = connection.execute("SELECT * FROM tasks WHERE runId = ?", (run_id,)).fetchone()
            if existing is not None:
                metadata_conflict = (
                    existing["caseId"] != case_id
                    or (task_id is not None and existing["taskId"] != task_id)
                    or (session_id is not None and existing["sessionId"] != session_id)
                    or (session_file is not None and existing["sessionFile"] != session_file)
                )
                if metadata_conflict:
                    raise TaskError(
                        409,
                        4010,
                        "task metadata conflicts with existing runId",
                        reason="conflict",
                        state=str(existing["state"]),
                    )
                return _row_to_task(existing)
            new_task_id = task_id if task_id is not None else f"task-{uuid.uuid4().hex[:12]}"
            if task_id is not None:
                collision = connection.execute(
                    "SELECT runId FROM tasks WHERE taskId = ?", (task_id,)
                ).fetchone()
                if collision is not None:
                    raise TaskError(
                        409,
                        4010,
                        "taskId already exists for another runId",
                        reason="conflict",
                    )
            try:
                connection.execute(
                    """
                    INSERT INTO tasks (taskId, runId, caseId, state, sessionId, sessionFile, createdAt, updatedAt)
                    VALUES (?, ?, ?, 'running', ?, ?, ?, ?)
                    """,
                    (new_task_id, run_id, case_id, session_id, session_file, now, now),
                )
            except sqlite3.IntegrityError as exc:
                existing_run = connection.execute(
                    "SELECT * FROM tasks WHERE runId = ?", (run_id,)
                ).fetchone()
                if existing_run is not None:
                    metadata_conflict = (
                        existing_run["caseId"] != case_id
                        or (task_id is not None and existing_run["taskId"] != task_id)
                        or (session_id is not None and existing_run["sessionId"] != session_id)
                        or (session_file is not None and existing_run["sessionFile"] != session_file)
                    )
                    if not metadata_conflict:
                        return _row_to_task(existing_run)
                    raise TaskError(
                        409,
                        4010,
                        "task metadata conflicts with existing runId",
                        reason="conflict",
                        state=str(existing_run["state"]),
                    ) from exc
                raise TaskError(
                    409,
                    4010,
                    "taskId already exists for another runId",
                    reason="conflict",
                ) from exc
            row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (new_task_id,)).fetchone()
            if row is None:
                raise RuntimeError("task row was not created")
            return _row_to_task(row)

    def transition_task(self, task_id: str, next_state: str) -> dict[str, object]:
        """Generic transition helper: only running -> failed/interrupted; never reaches completed."""
        db = self._enabled_db()
        if not isinstance(task_id, str) or not task_id:
            raise _invalid_request("taskId must be a non-empty string")
        if not isinstance(next_state, str) or next_state not in TASK_STATES:
            raise _invalid_request("nextState must be one of the five task states")
        with db.immediate_transaction() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if row is None:
                raise _not_found_error()
            current = str(row["state"])
            if next_state == "completed":
                raise _invalid_state(current, "completed is reachable only through confirmCompletion")
            if current == "completed":
                raise _invalid_state(current, "completed tasks are terminal and cannot transition")
            if (current, next_state) not in GENERIC_TRANSITIONS:
                raise _invalid_state(
                    current,
                    f"transition {current} -> {next_state} requires a protected entry point",
                )
            now = self._clock()
            cursor = connection.execute(
                "UPDATE tasks SET state = ?, updatedAt = ? WHERE taskId = ? AND state = ?",
                (next_state, now, task_id, current),
            )
            if cursor.rowcount != 1:
                latest = connection.execute("SELECT state FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
                state = str(latest["state"]) if latest is not None else current
                raise _invalid_state(
                    state,
                    f"transition {state} -> {next_state} was superseded by a concurrent state change",
                )
            updated = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if updated is None:
                raise _not_found_error()
            return _row_to_task(updated)

    async def submit_for_review(self, task_id: str, ctx: Mapping[str, object]) -> dict[str, object]:
        """Gate the primary root cause through P2 verification and move running -> awaiting_confirm.

        Never reads P2_ENABLED. On any failure the row keeps state `running`, its previous
        `updatedAt`, and null report/verification/confirmation fields.
        """
        db = self._enabled_db()
        if not isinstance(task_id, str) or not task_id:
            raise _invalid_request("taskId must be a non-empty string")
        if not isinstance(ctx, Mapping) or not isinstance(ctx.get("report"), dict):
            raise _invalid_request("ctx.report must be an object")
        report = ctx["report"]
        try:
            validate_report(report)
        except ApiError as exc:
            raise _invalid_request(exc.message) from None
        ctx_run_id = ctx.get("runId")
        if ctx_run_id is not None and (not isinstance(ctx_run_id, str) or not ctx_run_id):
            raise _invalid_request("ctx.runId must be a non-empty string")

        candidates = report["candidates"]
        candidate_zero = candidates[0]
        outcome = rewrite_report(
            report,
            enabled=False,
            allowed_root=self._allowed_root,
            verification_available=True,
        )
        verification = outcome["verification"]
        verification_candidates = verification.get("candidates")
        candidate_context = (
            verification_candidates[0]
            if isinstance(verification_candidates, list) and verification_candidates
            else {}
        )
        ref_results = candidate_context.get("refs", []) if isinstance(candidate_context, dict) else []
        failed_refs = [
            int(item["index"])
            for item in ref_results
            if isinstance(item, dict) and item.get("verified") is not True and isinstance(item.get("index"), int)
        ]
        verified = (
            verification.get("mainRootCauseVerified") is True
            and has_verifiable_evidence(candidate_zero, self._allowed_root)
        )

        with db.immediate_transaction() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if row is None:
                raise _not_found_error()
            current = str(row["state"])
            if ctx_run_id is not None and ctx_run_id != row["runId"]:
                raise TaskError(
                    409,
                    4010,
                    "runId does not match task",
                    reason="conflict",
                    state=current,
                )
            if current != "running":
                raise _invalid_state(current, "submitForReview requires state running")
            if not verified:
                message = (
                    "primary root cause has no verifiable evidence refs"
                    if not ref_results
                    else "primary root cause evidence verification failed"
                )
                raise _invalid_state(
                    "running",
                    message,
                    reason="gate_rejected",
                    extra={"failedRefs": failed_refs},
                )
            now = self._clock()
            cursor = connection.execute(
                """
                UPDATE tasks
                SET state = 'awaiting_confirm', reportJson = ?, verificationJson = ?, updatedAt = ?
                WHERE taskId = ? AND state = 'running'
                """,
                (
                    json.dumps(outcome["report"], ensure_ascii=False),
                    json.dumps(verification, ensure_ascii=False),
                    now,
                    task_id,
                ),
            )
            if cursor.rowcount != 1:
                latest = connection.execute("SELECT state FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
                state = str(latest["state"]) if latest is not None else current
                raise _invalid_state(state, "submitForReview requires state running")
            updated = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if updated is None:
                raise _not_found_error()
            return _row_to_task(updated)

    async def can_complete_task(self, task: object, verification_context: object) -> bool:
        """Pure gate predicate: awaiting_confirm + verified context + P2-verifiable primary evidence.

        Never mutates the task or its state; `completed` is reachable only via confirmCompletion.
        """
        if not self._enabled or self._db is None:
            return False
        if not isinstance(task, dict) or task.get("state") != "awaiting_confirm":
            return False
        if not isinstance(verification_context, dict) or verification_context.get("mainRootCauseVerified") is not True:
            return False
        report_raw = task.get("reportJson")
        if not isinstance(report_raw, str):
            return False
        try:
            report = json.loads(report_raw)
        except json.JSONDecodeError:
            return False
        if not isinstance(report, dict):
            return False
        candidates = report.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            return False
        return has_verifiable_evidence(candidates[0], self._allowed_root)

    async def confirm_completion(
        self,
        task_id: str,
        human_approval: object,
        confirmation_provider: ConfirmationProvider | None = None,
        confirmation_source: str = "test",
        *,
        confirmed_by: str | None = None,
    ) -> dict[str, object]:
        """Move awaiting_confirm -> completed only with a valid injected human confirmation.

        `humanApproval` may contain only `note`; `confirmedAt` is always generated server-side.
        Provider may be sync or async and returns bool or an object carrying `approved` (and
        optionally `confirmedBy`). False, None, or a raised exception leaves the task unchanged.
        """
        db = self._enabled_db()
        if not isinstance(task_id, str) or not task_id:
            raise _invalid_request("taskId must be a non-empty string")
        if not isinstance(human_approval, dict):
            raise _invalid_request("humanApproval must be an object")
        if set(human_approval.keys()) - ALLOWED_HUMAN_APPROVAL_KEYS:
            raise _invalid_request("humanApproval may only contain note")
        note = human_approval.get("note")
        if note is not None and not isinstance(note, str):
            raise _invalid_request("humanApproval.note must be a string")
        if confirmation_source not in CONFIRMATION_SOURCES:
            raise _invalid_request("confirmationSource must be tty, test, or api")
        if confirmed_by is not None and (not isinstance(confirmed_by, str) or not confirmed_by):
            raise _invalid_request("confirmedBy must be a non-empty string")

        task = self.get_task(task_id)
        current = str(task["state"])
        if current != "awaiting_confirm":
            raise _invalid_state(current, "confirmCompletion requires state awaiting_confirm")

        approved = False
        identity: str | None = None
        if confirmation_provider is not None:
            try:
                result = confirmation_provider(dict(human_approval))
                if inspect.isawaitable(result):
                    result = await result
            except Exception:
                approved = False
            else:
                approved, identity = _parse_provider_result(result)
        if not approved:
            raise _invalid_state(current, "human confirmation rejected", reason="approval_rejected")

        confirmed_by_value = identity or confirmed_by or confirmation_source
        with db.immediate_transaction() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if row is None:
                raise _not_found_error()
            latest_state = str(row["state"])
            if latest_state != "awaiting_confirm":
                raise _invalid_state(latest_state, "confirmCompletion requires state awaiting_confirm")
            now = self._clock()
            cursor = connection.execute(
                """
                UPDATE tasks
                SET state = 'completed', updatedAt = ?, confirmedAt = ?, confirmedBy = ?,
                    confirmationNote = ?, confirmationSource = ?
                WHERE taskId = ? AND state = 'awaiting_confirm'
                """,
                (now, now, confirmed_by_value, note, confirmation_source, task_id),
            )
            if cursor.rowcount != 1:
                latest = connection.execute("SELECT state FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
                state = str(latest["state"]) if latest is not None else latest_state
                raise _invalid_state(state, "confirmCompletion requires state awaiting_confirm")
            updated = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if updated is None:
                raise _not_found_error()
            return _row_to_task(updated)

    def heartbeat_scan(self, stale_after_ms: int, now_ms: int | None = None) -> dict[str, object]:
        """Mark only stale `running` tasks `interrupted`; never touches `awaiting_confirm` rows."""
        if not self._enabled or self._db is None:
            return {"transitioned": 0, "disabled": True}
        if not isinstance(stale_after_ms, int) or isinstance(stale_after_ms, bool) or stale_after_ms < 0:
            raise _invalid_request("staleAfterMs must be a non-negative integer")
        now = self._clock() if now_ms is None else now_ms
        if not isinstance(now, int) or isinstance(now, bool):
            raise _invalid_request("nowMs must be an integer")
        with self._db.immediate_transaction() as connection:
            rows = connection.execute(
                "SELECT taskId, updatedAt FROM tasks WHERE state = 'running'"
            ).fetchall()
            stale_ids = [
                str(row["taskId"])
                for row in rows
                if now - int(row["updatedAt"]) > stale_after_ms
            ]
            transitioned = 0
            for task_id in stale_ids:
                cursor = connection.execute(
                    "UPDATE tasks SET state = 'interrupted', updatedAt = ? WHERE taskId = ? AND state = 'running'",
                    (now, task_id),
                )
                if cursor.rowcount != 1:
                    latest = connection.execute(
                        "SELECT state FROM tasks WHERE taskId = ?", (task_id,)
                    ).fetchone()
                    state = str(latest["state"]) if latest is not None else "unknown"
                    raise _invalid_state(
                        state,
                        "heartbeat stale transition was superseded by a concurrent state change",
                    )
                transitioned += 1
        return {"transitioned": transitioned, "disabled": False}

    def resume_task(
        self,
        task_id: str,
        ctx: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        """Resume interrupted/failed -> running; `runId` and `sessionFile` stay immutable."""
        db = self._enabled_db()
        if not isinstance(task_id, str) or not task_id:
            raise _invalid_request("taskId must be a non-empty string")
        context: Mapping[str, object] = {} if ctx is None else ctx
        if not isinstance(context, Mapping):
            raise _invalid_request("ctx must be an object")
        ctx_run_id = context.get("runId")
        if ctx_run_id is not None and (not isinstance(ctx_run_id, str) or not ctx_run_id):
            raise _invalid_request("ctx.runId must be a non-empty string")
        session_id = context.get("sessionId")
        if session_id is not None and (not isinstance(session_id, str) or not session_id):
            raise _invalid_request("ctx.sessionId must be a non-empty string")

        with db.immediate_transaction() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if row is None:
                raise _not_found_error()
            current = str(row["state"])
            if ctx_run_id is not None and ctx_run_id != row["runId"]:
                raise TaskError(409, 4010, "runId is immutable", reason="conflict", state=current)
            if current not in ("interrupted", "failed"):
                raise _invalid_state(current, "resumeTask requires state interrupted or failed")
            now = self._clock()
            next_session_id = session_id if session_id is not None else row["sessionId"]
            # sessionFile is intentionally not updated: the original session file is immutable.
            cursor = connection.execute(
                "UPDATE tasks SET state = 'running', sessionId = ?, updatedAt = ? WHERE taskId = ? AND state = ?",
                (next_session_id, now, task_id, current),
            )
            if cursor.rowcount != 1:
                latest = connection.execute("SELECT state FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
                state = str(latest["state"]) if latest is not None else current
                raise _invalid_state(state, "resumeTask requires state interrupted or failed")
            updated = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
            if updated is None:
                raise _not_found_error()
            return _row_to_task(updated)

    createTask = create_task
    getTask = get_task
    transitionTask = transition_task
    submitForReview = submit_for_review
    canCompleteTask = can_complete_task
    confirmCompletion = confirm_completion
    heartbeatScan = heartbeat_scan
    resumeTask = resume_task
