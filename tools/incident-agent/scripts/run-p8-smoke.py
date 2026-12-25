"""P8 local service smoke: create task, gate-reject fake report, accept real report, no confirm route.

Starts two real uvicorn diagnostic services on ephemeral loopback ports:
1. P8 enabled: /health -> POST /tasks -> fake report submit rejected (state stays running) ->
   real-evidence report submit enters awaiting_confirm -> no confirm HTTP route can complete it.
2. P8 task state disabled: POST /tasks returns 403 + 4011 and no task SQLite file is created.

Run from the repository root:
  .venv/Scripts/python.exe tools/incident-agent/scripts/run-p8-smoke.py
Artifacts: artifacts/raw/p8/smoke-summary.json, smoke-enabled-service.log,
smoke-disabled-service.log. Temporary case/DB directories are always removed.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
DIAG_DIR = REPO_ROOT / "tools" / "diag_service"
PYTHON = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
if not PYTHON.exists():
    PYTHON = Path(sys.executable)
CASE_SOURCE = REPO_ROOT / "fixtures" / "incidents" / "case-01"
RAW_DIR = REPO_ROOT / "artifacts" / "raw" / "p8"
if str(DIAG_DIR) not in sys.path:
    sys.path.insert(0, str(DIAG_DIR))
from app.config import load_config
from app.main import create_app


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def write_config(
    path: Path,
    *,
    root: Path,
    scratch: Path,
    parse_db: Path,
    task_db: Path,
    token: str,
    port: int,
    p8_task_state: bool,
    p8_completion_gate: bool,
) -> None:
    config = {
        "schemaVersion": 1,
        "runId": "run-smoke",
        "caseId": "case-01",
        "allowedReadRoot": str(root.resolve()),
        "allowedWriteScratchRoot": str(scratch.resolve()),
        "diagnostic": {
            "baseUrl": f"http://127.0.0.1:{port}",
            "parseDbPath": str(parse_db.resolve()),
            "caseToken": token,
            "timeoutMs": 3000,
            "maxRetries": 1,
            "circuit": {"failureThreshold": 3, "failureWindowMs": 60000, "openMs": 30000},
        },
        "trace": {
            "rawRunJsonlPath": str((parse_db.parent / "trace.jsonl").resolve()),
            "policyAuditPath": str((parse_db.parent / "policy-audit.jsonl").resolve()),
        },
        "tasks": {"dbPath": str(task_db.resolve())},
        "features": {
            "P1_ENABLED": True,
            "P2_ENABLED": True,
            "P7_ENABLED": True,
            "P8_TASK_STATE_ENABLED": p8_task_state,
            "P8_COMPLETION_GATE_ENABLED": p8_completion_gate,
            "P3_RETRY_ENABLED": True,
            "P3_CIRCUIT_BREAKER_ENABLED": True,
        },
        "shell": {"dialect": "git-bash", "verified": True},
    }
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")


def request_json(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"detail": raw}
        return exc.code, payload


def wait_for_health(port: int, proc: subprocess.Popen[bytes], log_path: Path) -> None:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"service exited early rc={proc.returncode}: {log_path.read_text(errors='replace')}")
        try:
            status, payload = request_json(port, "GET", "/health", timeout=2.0)
            if status == 200 and payload == {"status": "ok", "schemaVersion": 1}:
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
            time.sleep(0.1)
    raise RuntimeError(f"service did not become healthy: {log_path.read_text(errors='replace')}")


def stop_service(proc: subprocess.Popen[bytes], log_file: Any) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    log_file.close()


def fetch_task(task_db: Path, task_id: str) -> dict[str, Any] | None:
    connection = sqlite3.connect(task_db)
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute("SELECT * FROM tasks WHERE taskId = ?", (task_id,)).fetchone()
        return dict(row) if row is not None else None
    finally:
        connection.close()


def line_at(root: Path, source: str, line_number: int) -> str:
    lines = (root / source).read_text(encoding="utf-8").splitlines()
    return lines[line_number - 1]


def make_report(root: Path, *, tamper_hash: bool) -> dict[str, Any]:
    line = line_at(root, "app.log", 92)
    snippet_hash = "0" * 64 if tamper_hash else hashlib.sha256(line.encode("utf-8")).hexdigest()
    return {
        "schemaVersion": 1,
        "caseId": "case-01",
        "candidates": [
            {
                "module": "payment-svc",
                "causeCode": "POOL_EXHAUSTED",
                "confidence": "confirmed",
                "summary": "connection pool exhausted",
                "evidenceRefs": [
                    {
                        "kind": "log",
                        "source": "app.log",
                        "locator": {"line": 92},
                        "snippetHash": snippet_hash,
                        "excerpt": line[:80],
                    }
                ],
            }
        ],
    }


def collect_route_paths(routes: Any) -> list[str]:
    paths: list[str] = []
    for route in routes:
        path = getattr(route, "path", None)
        if isinstance(path, str):
            paths.append(path)
        nested = getattr(route, "original_router", None)
        if nested is not None:
            paths.extend(collect_route_paths(nested.routes))
    return paths


def run_enabled_scenario(token: str, checks: dict[str, bool], summary: dict[str, Any]) -> None:
    workdir = Path(tempfile.mkdtemp(prefix="p8-smoke-enabled-"))
    proc: subprocess.Popen[bytes] | None = None
    log_file: Any = None
    log_path = RAW_DIR / "smoke-enabled-service.log"
    try:
        root = workdir / "case"
        shutil.copytree(CASE_SOURCE, root)
        scratch = workdir / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        task_db = workdir / "tasks.db"
        parse_db = workdir / "parse.db"
        config_path = workdir / "runtime-enabled.json"
        port = free_port()
        write_config(
            config_path,
            root=root,
            scratch=scratch,
            parse_db=parse_db,
            task_db=task_db,
            token=token,
            port=port,
            p8_task_state=True,
            p8_completion_gate=True,
        )
        log_file = log_path.open("wb")
        proc = subprocess.Popen(
            [str(PYTHON), "-m", "app.main", "--config", str(config_path), "--port", str(port)],
            cwd=str(DIAG_DIR),
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        wait_for_health(port, proc, log_path)
        summary["enabled"] = {"port": port, "pid": proc.pid}

        health_status, health_payload = request_json(port, "GET", "/health")
        checks["enabled_health_ok"] = health_status == 200 and health_payload == {
            "status": "ok",
            "schemaVersion": 1,
        }

        create_status, create_payload = request_json(
            port,
            "POST",
            "/tasks",
            {
                "caseToken": token,
                "taskId": "task-run-smoke",
                "runId": "run-smoke",
                "caseId": "case-01",
                "sessionId": "session-smoke",
                "sessionFile": "C:/sessions/smoke.jsonl",
            },
        )
        created_task = create_payload.get("task", {}) if isinstance(create_payload, dict) else {}
        checks["create_task_200_running"] = (
            create_status == 200
            and create_payload.get("schemaVersion") == 1
            and created_task.get("taskId") == "task-run-smoke"
            and created_task.get("state") == "running"
            and created_task.get("runId") == "run-smoke"
        )
        summary["enabled"]["create"] = {
            "status": create_status,
            "taskId": created_task.get("taskId"),
            "state": created_task.get("state"),
        }

        fake_status, fake_payload = request_json(
            port,
            "POST",
            "/tasks/task-run-smoke/submit-for-review",
            {"caseToken": token, "report": make_report(root, tamper_hash=True)},
        )
        fake_error = fake_payload.get("error", {}) if isinstance(fake_payload, dict) else {}
        row_after_fake = fetch_task(task_db, "task-run-smoke")
        checks["fake_report_gate_rejected_state_running"] = (
            fake_status == 409
            and fake_error.get("code") == 4010
            and fake_error.get("reason") == "gate_rejected"
            and fake_error.get("state") == "running"
            and fake_error.get("failedRefs") == [0]
            and row_after_fake is not None
            and row_after_fake["state"] == "running"
            and row_after_fake["reportJson"] is None
            and row_after_fake["verificationJson"] is None
            and row_after_fake["confirmedAt"] is None
        )
        summary["enabled"]["fake_submit"] = {
            "status": fake_status,
            "error": fake_error,
            "row_state": row_after_fake["state"] if row_after_fake else None,
            "row_reportJson": row_after_fake["reportJson"] if row_after_fake else None,
        }

        valid_status, valid_payload = request_json(
            port,
            "POST",
            "/tasks/task-run-smoke/submit-for-review",
            {"caseToken": token, "report": make_report(root, tamper_hash=False)},
        )
        valid_task = valid_payload.get("task", {}) if isinstance(valid_payload, dict) else {}
        row_after_valid = fetch_task(task_db, "task-run-smoke")
        verification: dict[str, Any] = {}
        if row_after_valid and row_after_valid.get("verificationJson"):
            verification = json.loads(row_after_valid["verificationJson"])
        checks["valid_report_submitted_awaiting_confirm"] = (
            valid_status == 200
            and valid_task.get("state") == "awaiting_confirm"
            and row_after_valid is not None
            and row_after_valid["state"] == "awaiting_confirm"
            and row_after_valid["reportJson"] is not None
            and verification.get("mainRootCauseVerified") is True
            and row_after_valid["confirmedAt"] is None
        )
        summary["enabled"]["valid_submit"] = {
            "status": valid_status,
            "state": valid_task.get("state"),
            "mainRootCauseVerified": verification.get("mainRootCauseVerified"),
            "confirmedAt": row_after_valid["confirmedAt"] if row_after_valid else None,
        }

        confirm_statuses: dict[str, int] = {}
        for confirm_path in ("/tasks/task-run-smoke/confirm", "/confirm"):
            status, _payload = request_json(
                port,
                "POST",
                confirm_path,
                {"caseToken": token, "taskId": "task-run-smoke", "note": "must not complete"},
            )
            confirm_statuses[confirm_path] = status
        row_after_confirm_attempts = fetch_task(task_db, "task-run-smoke")
        checks["no_confirm_http_route"] = (
            all(status in (404, 405) for status in confirm_statuses.values())
            and row_after_confirm_attempts is not None
            and row_after_confirm_attempts["state"] == "awaiting_confirm"
            and row_after_confirm_attempts["confirmedAt"] is None
        )
        summary["enabled"]["confirm_attempts"] = {
            "statuses": confirm_statuses,
            "row_state": row_after_confirm_attempts["state"] if row_after_confirm_attempts else None,
        }

        # In-process route inspection against the same config confirms no confirm path is mounted.
        app = create_app(load_config(config_path))
        paths = collect_route_paths(app.routes)
        checks["no_confirm_route_in_app_routes"] = (
            not any("confirm" in path.lower() for path in paths)
            and {"/tasks", "/tasks/{taskId}/submit-for-review", "/tasks/{taskId}/resume"}.issubset(
                set(paths)
            )
        )
        summary["enabled"]["routes"] = paths
        checks["enabled_log_has_no_token"] = token not in log_path.read_text(encoding="utf-8", errors="replace")
    finally:
        if proc is not None and log_file is not None:
            stop_service(proc, log_file)
        shutil.rmtree(workdir, ignore_errors=True)


def run_disabled_scenario(token: str, checks: dict[str, bool], summary: dict[str, Any]) -> None:
    workdir = Path(tempfile.mkdtemp(prefix="p8-smoke-disabled-"))
    proc: subprocess.Popen[bytes] | None = None
    log_file: Any = None
    log_path = RAW_DIR / "smoke-disabled-service.log"
    try:
        root = workdir / "case"
        shutil.copytree(CASE_SOURCE, root)
        scratch = workdir / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        task_db = workdir / "tasks-disabled.db"
        parse_db = workdir / "parse.db"
        config_path = workdir / "runtime-disabled.json"
        port = free_port()
        write_config(
            config_path,
            root=root,
            scratch=scratch,
            parse_db=parse_db,
            task_db=task_db,
            token=token,
            port=port,
            p8_task_state=False,
            p8_completion_gate=False,
        )
        log_file = log_path.open("wb")
        proc = subprocess.Popen(
            [str(PYTHON), "-m", "app.main", "--config", str(config_path), "--port", str(port)],
            cwd=str(DIAG_DIR),
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        wait_for_health(port, proc, log_path)
        summary["disabled"] = {"port": port, "pid": proc.pid}

        status, payload = request_json(
            port,
            "POST",
            "/tasks",
            {
                "caseToken": token,
                "taskId": "task-disabled",
                "runId": "run-disabled",
                "caseId": "case-01",
            },
        )
        expected = {
            "error": {
                "code": 4011,
                "message": "P8 task state disabled",
                "disabled": True,
            }
        }
        checks["disabled_returns_403_4011"] = status == 403 and payload == expected
        checks["disabled_does_not_create_task_db"] = not task_db.exists()
        wrong_status, wrong_payload = request_json(
            port,
            "POST",
            "/tasks",
            {
                "caseToken": "wrong-token",
                "runId": "run-disabled",
                "caseId": "case-01",
            },
        )
        wrong_error = wrong_payload.get("error", {}) if isinstance(wrong_payload, dict) else {}
        checks["disabled_auth_checked_first"] = wrong_status == 401 and wrong_error.get("code") == 4003
        checks["disabled_log_has_no_token"] = token not in log_path.read_text(encoding="utf-8", errors="replace")
        summary["disabled"].update(
            {
                "status": status,
                "payload": payload,
                "task_db_exists": task_db.exists(),
                "wrong_token_status": wrong_status,
            }
        )
    finally:
        if proc is not None and log_file is not None:
            stop_service(proc, log_file)
        shutil.rmtree(workdir, ignore_errors=True)


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    token = f"smoke-{time.time_ns()}"
    checks: dict[str, bool] = {}
    summary: dict[str, Any] = {"generatedAtMs": int(time.time() * 1000)}
    run_enabled_scenario(token, checks, summary)
    run_disabled_scenario(token, checks, summary)
    failures = [name for name, ok in checks.items() if not ok]
    summary["checks"] = checks
    summary["failures"] = failures
    summary["tokenLeakedInSummary"] = token in json.dumps(summary)
    summary["passed"] = not failures and not summary["tokenLeakedInSummary"]
    summary_path = RAW_DIR / "smoke-summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"summary": str(summary_path), "passed": summary["passed"], "failures": failures}, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
