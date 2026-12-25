"""P2 read-only /report/verify endpoint: verify evidence and rewrite report labels."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from .auth import AuthFirstRoute
from .evidence import SCHEMA_VERSION, rewrite_report
from .errors import ApiError
from .models import ReportVerifyRequest

router = APIRouter(route_class=AuthFirstRoute)


def _validate_report(report: dict[str, Any]) -> None:
    schema_version = report.get("schemaVersion")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != SCHEMA_VERSION:
        raise ApiError(400, 4001, "invalid report")
    case_id = report.get("caseId")
    if not isinstance(case_id, str) or not case_id:
        raise ApiError(400, 4001, "invalid report")
    candidates = report.get("candidates")
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 5:
        raise ApiError(400, 4001, "invalid report")
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ApiError(400, 4001, "invalid report")
        module = candidate.get("module")
        cause_code = candidate.get("causeCode")
        if not isinstance(module, str) or not module:
            raise ApiError(400, 4001, "invalid report")
        if not isinstance(cause_code, str) or not cause_code:
            raise ApiError(400, 4001, "invalid report")
        if "summary" in candidate and not isinstance(candidate["summary"], str):
            raise ApiError(400, 4001, "invalid report")
        evidence_refs = candidate.get("evidenceRefs")
        if not isinstance(evidence_refs, list):
            raise ApiError(400, 4001, "invalid report")


@router.post("/report/verify")
def report_verify_endpoint(payload: ReportVerifyRequest, request: Request) -> dict[str, object]:
    """Verify report evidence and rewrite labels according to P2_ENABLED.

    The VerificationContext always reflects the real three-layer check even when P2_ENABLED=false;
    only report label rewriting and verifiedExcerpt emission depend on the flag.
    """
    config = request.app.state.config
    _validate_report(payload.report)
    outcome = rewrite_report(
        payload.report,
        enabled=config.features.p2_enabled,
        allowed_root=config.allowed_root,
        verification_available=True,
    )
    return {
        "schemaVersion": SCHEMA_VERSION,
        "report": outcome["report"],
        "verification": outcome["verification"],
    }
