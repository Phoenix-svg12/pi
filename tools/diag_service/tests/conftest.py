"""Shared fixtures for diagnostic service tests: real uvicorn subprocesses on loopback."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

DIAG_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = DIAG_DIR.parents[1]
PYTHON = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
if not PYTHON.exists():
    PYTHON = Path(sys.executable)
if str(DIAG_DIR) not in sys.path:
    sys.path.insert(0, str(DIAG_DIR))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def write_runtime_config(
    path: Path,
    *,
    root: Path,
    scratch: Path,
    db_path: Path,
    token: str,
    port: int,
    feature_overrides: dict[str, bool] | None = None,
) -> None:
    features = {
        "P1_ENABLED": True,
        "P2_ENABLED": True,
        "P7_ENABLED": True,
        "P8_TASK_STATE_ENABLED": True,
        "P8_COMPLETION_GATE_ENABLED": True,
        "P3_RETRY_ENABLED": True,
        "P3_CIRCUIT_BREAKER_ENABLED": True,
    }
    if feature_overrides:
        features.update(feature_overrides)
    config = {
        "schemaVersion": 1,
        "runId": "run-test",
        "caseId": "case-test",
        "allowedReadRoot": str(root.resolve()),
        "allowedWriteScratchRoot": str(scratch.resolve()),
        "diagnostic": {
            "baseUrl": f"http://127.0.0.1:{port}",
            "parseDbPath": str(db_path.resolve()),
            "caseToken": token,
            "timeoutMs": 3000,
            "maxRetries": 1,
            "circuit": {
                "failureThreshold": 3,
                "failureWindowMs": 60000,
                "openMs": 30000,
            },
        },
        "trace": {
            "rawRunJsonlPath": str((db_path.parent / "trace.jsonl").resolve()),
            "policyAuditPath": str((db_path.parent / "policy-audit.jsonl").resolve()),
        },
        "tasks": {"dbPath": str((db_path.parent / "tasks.db").resolve())},
        "features": features,
        "shell": {"dialect": "git-bash", "verified": True},
    }
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")


@dataclass
class ServiceProcess:
    root: Path
    scratch: Path
    db_path: Path
    log_path: Path
    config_path: Path
    token: str
    port: int
    base_url: str
    proc: subprocess.Popen[bytes]
    log_file: Any
    stopped: bool = False

    def post_raw(self, path: str, body: bytes, timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            return exc.code, json.loads(raw)

    def post(self, path: str, body: dict[str, Any], timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
        return self.post_raw(path, json.dumps(body).encode("utf-8"), timeout=timeout)

    def get_health(self, timeout: float = 5.0) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(f"{self.base_url}/health", method="GET")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def diagnostic_body(
        self,
        path: str,
        *,
        run_id: str = "run-test",
        idempotency_key: str = "run-test:call-1",
        token: str | None = None,
    ) -> dict[str, Any]:
        return {
            "caseToken": self.token if token is None else token,
            "path": path,
            "runId": run_id,
            "idempotencyKey": idempotency_key,
        }

    def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.log_file.close()

    def read_log(self) -> str:
        return self.log_path.read_text(encoding="utf-8", errors="replace") if self.log_path.exists() else ""


class ServiceLauncher:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.counter = 0
        self.services: list[ServiceProcess] = []

    def copy_case(self, case_id: str, *, name: str = "case") -> Path:
        source = REPO_ROOT / "fixtures" / "incidents" / case_id
        target = self.tmp_path / name
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(source, target)
        return target

    def start(
        self,
        *,
        root: Path | None = None,
        token: str = "case-token-test",
        db_path: Path | None = None,
        feature_overrides: dict[str, bool] | None = None,
    ) -> ServiceProcess:
        self.counter += 1
        base = self.tmp_path / f"svc-{self.counter}"
        base.mkdir(parents=True, exist_ok=True)
        case_root = root if root is not None else (self.tmp_path / "case")
        if not case_root.exists():
            case_root.mkdir(parents=True, exist_ok=True)
        scratch = base / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        db_file = db_path if db_path is not None else (base / "parse.db")
        db_file.parent.mkdir(parents=True, exist_ok=True)
        config_path = base / "runtime-config.json"
        log_path = base / "service.log"
        port = free_port()
        write_runtime_config(
            config_path,
            root=case_root,
            scratch=scratch,
            db_path=db_file,
            token=token,
            port=port,
            feature_overrides=feature_overrides,
        )
        log_file = log_path.open("wb")
        proc = subprocess.Popen(
            [str(PYTHON), "-m", "app.main", "--config", str(config_path), "--port", str(port)],
            cwd=str(DIAG_DIR),
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        service = ServiceProcess(
            root=case_root,
            scratch=scratch,
            db_path=db_file,
            log_path=log_path,
            config_path=config_path,
            token=token,
            port=port,
            base_url=f"http://127.0.0.1:{port}",
            proc=proc,
            log_file=log_file,
        )
        self.services.append(service)
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                service.stop()
                raise AssertionError(f"service exited early rc={proc.returncode}:\n{service.read_log()}")
            try:
                status, payload = service.get_health(timeout=2.0)
                if status == 200 and payload == {"status": "ok", "schemaVersion": 1}:
                    return service
            except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
                time.sleep(0.1)
        service.stop()
        raise AssertionError(f"service did not become healthy:\n{service.read_log()}")


@pytest.fixture
def service_factory(tmp_path: Path):
    launcher = ServiceLauncher(tmp_path)
    try:
        yield launcher
    finally:
        for service in reversed(launcher.services):
            service.stop()


@pytest.fixture
def service(service_factory: ServiceLauncher) -> ServiceProcess:
    root = service_factory.copy_case("case-01")
    return service_factory.start(root=root)
