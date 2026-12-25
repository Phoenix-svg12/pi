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
