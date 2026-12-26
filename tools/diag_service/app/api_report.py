"""P2 read-only /report/verify endpoint: verify evidence and rewrite report labels."""

from __future__ import annotations

from fastapi import APIRouter, Request

from .auth import AuthFirstRoute
from .evidence import SCHEMA_VERSION, rewrite_report, validate_report
from .models import ReportVerifyRequest

router = APIRouter(route_class=AuthFirstRoute)


@router.post("/report/verify")
def report_verify_endpoint(payload: ReportVerifyRequest, request: Request) -> dict[str, object]:
    """Verify report evidence and rewrite labels according to P2_ENABLED.

    The VerificationContext always reflects the real three-layer check even when P2_ENABLED=false;
    only report label rewriting and verifiedExcerpt emission depend on the flag.
    """
    config = request.app.state.config
    validate_report(payload.report)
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
