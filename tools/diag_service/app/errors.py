"""Structured API errors and FastAPI exception handlers."""

from __future__ import annotations

import logging

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

logger = logging.getLogger("diag_service")


class ApiError(Exception):
    """Business error mapped to a fixed HTTP status and contract error code."""

    def __init__(self, http_status: int, code: int, message: str) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message


def error_payload(code: int, message: str) -> dict[str, object]:
    """Build the contract error JSON body."""
    return {"error": {"code": code, "message": message}}


def error_response(status_code: int, code: int, message: str) -> JSONResponse:
    """Build a JSONResponse with the contract error body."""
    return JSONResponse(status_code=status_code, content=error_payload(code, message))


async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
    """Handle ApiError with its contract status and business code."""
    request.state.error_code = exc.code
    return error_response(exc.http_status, exc.code, exc.message)


async def request_validation_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Convert FastAPI/Pydantic validation failures from 422 into 400 + 4001."""
    request.state.error_code = 4001
    return error_response(400, 4001, "request validation failed")


async def unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a safe 500 + 5000 body without source contents or secrets."""
    request.state.error_code = 5000
    logger.error(
        "unhandled error request_id=%s type=%s",
        getattr(request.state, "request_id", "-"),
        type(exc).__name__,
    )
    return error_response(500, 5000, "internal server error")
