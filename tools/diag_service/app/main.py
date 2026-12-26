"""FastAPI app factory and uvicorn loopback entrypoint for the diagnostic service."""

from __future__ import annotations

import argparse
import logging
import sys
import time
import uuid
from pathlib import Path
from typing import Sequence

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError

from .api_report import router as report_router
from .api_tasks import router as tasks_router
from .config import ConfigError, ServiceConfig, config_port, load_config
from .db import Database, TaskDatabase
from .diag import router as diag_router
from .errors import (
    ApiError,
    api_error_handler,
    request_validation_handler,
    unexpected_error_handler,
)
from .tasks import TaskService

logger = logging.getLogger("diag_service")


def create_app(config: ServiceConfig | str | Path) -> FastAPI:
    """Create the diagnostic service app bound to a static config or config path."""
    if not isinstance(config, ServiceConfig):
        config = load_config(config)
    app = FastAPI(title="Incident Diagnostic Service", version="1.0.0")
    app.state.config = config
    app.state.db = Database(config.parse_db_path)
    # TaskDatabase is created lazily only when P8 task state is enabled: disabled services must
    # answer every task API with 403 + 4011 without creating or touching any task DB file.
    if config.features.p8_task_state_enabled:
        task_db = TaskDatabase(config.task_db_path or config.parse_db_path)
        app.state.task_db = task_db
        app.state.task_service = TaskService(task_db, config.allowed_root, task_state_enabled=True)
    else:
        app.state.task_db = None
        app.state.task_service = TaskService(None, config.allowed_root, task_state_enabled=False)

    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(RequestValidationError, request_validation_handler)
    app.add_exception_handler(Exception, unexpected_error_handler)

    @app.middleware("http")
    async def request_metadata_logging(request: Request, call_next):
        request_id = uuid.uuid4().hex[:12]
        request.state.request_id = request_id
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception as exc:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.info(
                "request_id=%s method=%s path=%s status=500 code=5000 duration_ms=%s error_type=%s",
                request_id,
                request.method,
                request.url.path,
                duration_ms,
                type(exc).__name__,
            )
            raise
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        business_code = getattr(request.state, "error_code", None)
        logger.info(
            "request_id=%s method=%s path=%s status=%s code=%s duration_ms=%s",
            request_id,
            request.method,
            request.url.path,
            response.status_code,
            business_code if business_code is not None else 0,
            duration_ms,
        )
        return response

    @app.get("/health")
    async def health() -> dict[str, object]:
        return {"status": "ok", "schemaVersion": 1}

    app.include_router(diag_router)
    app.include_router(report_router)
    app.include_router(tasks_router)
    return app


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint: load static config and run uvicorn on 127.0.0.1 only."""
    parser = argparse.ArgumentParser(description="Incident diagnostic service")
    parser.add_argument("--config", required=True, help="path to runtime-config JSON")
    parser.add_argument("--port", type=int, default=None, help="loopback port override")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    port = args.port if args.port is not None else (config_port(config) or 8000)
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    app = create_app(config)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
