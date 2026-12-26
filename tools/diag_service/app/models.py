"""Pydantic request models for the diagnostic HTTP endpoints."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictStr


class DiagnosticRequest(BaseModel):
    """Wrapper-to-Python diagnostic body; all four fields are required and extras are forbidden."""

    model_config = ConfigDict(extra="forbid")

    caseToken: StrictStr = Field(min_length=1)
    path: StrictStr = Field(min_length=1)
    runId: StrictStr = Field(min_length=1)
    idempotencyKey: StrictStr = Field(min_length=1)


class ReportVerifyRequest(BaseModel):
    """Wrapper-to-Python report verification body; extras and non-string identifiers are rejected."""

    model_config = ConfigDict(extra="forbid")

    caseToken: StrictStr = Field(min_length=1)
    runId: StrictStr = Field(min_length=1)
    report: dict[str, Any]


class TaskCreateRequest(BaseModel):
    """P8 POST /tasks body: creates a running task, idempotent on runId with identical metadata."""

    model_config = ConfigDict(extra="forbid")

    caseToken: StrictStr = Field(min_length=1)
    taskId: StrictStr | None = Field(default=None, min_length=1)
    runId: StrictStr = Field(min_length=1)
    caseId: StrictStr = Field(min_length=1)
    sessionId: StrictStr | None = Field(default=None, min_length=1)
    sessionFile: StrictStr | None = Field(default=None, min_length=1)


class TaskSubmitRequest(BaseModel):
    """P8 POST /tasks/{taskId}/submit-for-review body; report shape is validated separately."""

    model_config = ConfigDict(extra="forbid")

    caseToken: StrictStr = Field(min_length=1)
    report: dict[str, Any]


class TaskResumeRequest(BaseModel):
    """P8 POST /tasks/{taskId}/resume body; sessionFile is accepted but never overwrites the original."""

    model_config = ConfigDict(extra="forbid")

    caseToken: StrictStr = Field(min_length=1)
    sessionId: StrictStr | None = Field(default=None, min_length=1)
    sessionFile: StrictStr | None = Field(default=None, min_length=1)
