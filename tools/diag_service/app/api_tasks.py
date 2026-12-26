"""P8 HTTP adapters: create, submit-for-review, and resume tasks; never exposes confirmation.

Every route uses AuthFirstRoute (caseToken checked before body validation) and Pydantic
`extra="forbid"` bodies. Error codes are fixed as follows and must not collide with the existing
diagnostic codes 4001/4003/4009:

  - 403 + 4011: `P8_TASK_STATE_ENABLED=false`
    `{"error": {"code": 4011, "message": "P8 task state disabled", "disabled": true}}`
  - 404 + 4012: unknown taskId
  - 409 + 4010: `reason` is `gate_rejected` (primary evidence failed P2) or `invalid_state`
    (action not allowed from current state) or `conflict` (runId/taskId metadata conflict),
    with the current `state`; gate rejections also carry `failedRefs`.
  - 400 + 4001: request validation / malformed report shape.
  - 401 + 4003: wrong or missing caseToken.

There is deliberately no `/tasks/{taskId}/confirm` or `/confirm` route: contracts.md section 7.2
defers the human confirmation CLI and requires confirmCompletion to be invoked only by a local
confirmation provider/CLI, never by an HTTP adapter or an Agent tool. P8_COMPLETION_GATE_ENABLED
is enforced by the extension hook (no requests at all when false), so these management adapters
depend only on P8_TASK_STATE_ENABLED.
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .auth import AuthFirstRoute
from .evidence import SCHEMA_VERSION
from .models import TaskCreateRequest, TaskResumeRequest, TaskSubmitRequest
from .tasks import TaskError, TaskService

router = APIRouter(route_class=AuthFirstRoute)


def _task_error_response(request: Request, exc: TaskError) -> JSONResponse:
    request.state.error_code = exc.code
    return JSONResponse(status_code=exc.http_status, content=exc.payload())


@router.post("/tasks", response_model=None)
def create_task_endpoint(
    payload: TaskCreateRequest,
    request: Request,
) -> dict[str, object] | JSONResponse:
    """Create a running task; repeated identical metadata for the same runId returns it idempotently."""
    service: TaskService = request.app.state.task_service
    try:
        task = service.create_task(
            payload.runId,
            payload.caseId,
            task_id=payload.taskId,
            session_id=payload.sessionId,
            session_file=payload.sessionFile,
        )
    except TaskError as exc:
        return _task_error_response(request, exc)
    return {"schemaVersion": SCHEMA_VERSION, "task": task}


@router.post("/tasks/{taskId}/submit-for-review", response_model=None)
async def submit_for_review_endpoint(
    taskId: str,
    payload: TaskSubmitRequest,
    request: Request,
) -> dict[str, object] | JSONResponse:
    """Verify the primary root cause through P2 and move running -> awaiting_confirm."""
    service: TaskService = request.app.state.task_service
    try:
        task = await service.submit_for_review(taskId, {"report": payload.report})
    except TaskError as exc:
        return _task_error_response(request, exc)
    return {"schemaVersion": SCHEMA_VERSION, "task": task}


@router.post("/tasks/{taskId}/resume", response_model=None)
def resume_task_endpoint(
    taskId: str,
    payload: TaskResumeRequest,
    request: Request,
) -> dict[str, object] | JSONResponse:
    """Resume an interrupted/failed task with a possibly changed sessionId; sessionFile stays original."""
    service: TaskService = request.app.state.task_service
    context: dict[str, object] = {}
    if payload.sessionId is not None:
        context["sessionId"] = payload.sessionId
    if payload.sessionFile is not None:
        context["sessionFile"] = payload.sessionFile
    try:
        task = service.resume_task(taskId, context)
    except TaskError as exc:
        return _task_error_response(request, exc)
    return {"schemaVersion": SCHEMA_VERSION, "task": task}
