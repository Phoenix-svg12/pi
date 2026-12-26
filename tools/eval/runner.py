"""Isolated per-run evaluation wrapper: case copy, diagnostic service lifecycle, pi streaming, limits."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[2]
PI_CLI_PACKAGE_REL = (
    Path("node_modules")
    / "@earendil-works"
    / "pi-coding-agent"
    / "dist"
    / "bundle"
    / "cli.js"
)


def resolve_node_exe(explicit: Path | str | None = None) -> Path | None:
    """Resolve node executable: explicit arg > INCIDENT_NODE_EXE > pi install dir node > PATH node.

    Never hardcodes a machine-specific user profile path so the wrapper is portable across hosts.
    """
    if explicit is not None and str(explicit).strip():
        return Path(explicit)
    env_value = os.environ.get("INCIDENT_NODE_EXE")
    if env_value:
        return Path(env_value)
    pi_bin = shutil.which("pi")
    if pi_bin:
        pi_dir = Path(pi_bin).resolve().parent
        for name in ("node.exe", "node"):
            candidate = pi_dir / name
            if candidate.is_file():
                return candidate
    found = shutil.which("node")
    return Path(found) if found else None


def resolve_cli_js(explicit: Path | str | None = None) -> Path | None:
    """Resolve pi dist/bundle/cli.js: explicit arg > INCIDENT_CLI_JS > standard global npm layouts."""
    if explicit is not None and str(explicit).strip():
        return Path(explicit)
    env_value = os.environ.get("INCIDENT_CLI_JS")
    if env_value:
        return Path(env_value)
    candidates: list[Path] = []
    pi_bin = shutil.which("pi")
    if pi_bin:
        pi_dir = Path(pi_bin).resolve().parent
        candidates.append(pi_dir / PI_CLI_PACKAGE_REL)
        candidates.append(pi_dir.parent / "lib" / PI_CLI_PACKAGE_REL)
    node_path = resolve_node_exe()
    if node_path is not None:
        node_dir = node_path.resolve().parent
        candidates.append(node_dir / PI_CLI_PACKAGE_REL)
        candidates.append(node_dir.parent / "lib" / PI_CLI_PACKAGE_REL)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None
EXTENSION_REL = "tools/incident-agent/src/index.ts"
DIAG_SERVICE_REL = "tools/diag_service"
FIXTURES_REL = "fixtures/incidents"
REQUIRED_CASE_FILES = ("app.log", "metrics.jsonl", "changes.jsonl")
TOOLS = "read,grep,bash,log_search,log_parse,log_anomaly"
DEFAULT_MAX_TURNS = 24
DEFAULT_TOTAL_TIMEOUT_MS = 300_000
DEFAULT_SERVICE_START_TIMEOUT_S = 20.0
DEFAULT_SERVICE_START_ATTEMPTS = 5
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_DIAGNOSTIC_TAIL = 8192

PROMPT_TEMPLATE = (
    "Investigate the production incident in the current case directory (caseId: {case_id}). "
    "Inspect the case files under the current directory using the available tools. "
    "Use search and pagination to locate relevant lines, verify exact line numbers and snippetHash values from tool outputs, "
    "and follow the task contract to return the final report. Reply with exactly one ```json fenced code block and no prose outside it, "
    "with schemaVersion=1, caseId='{case_id}', and candidates (1..5 ranked items, each with module, causeCode, "
    "confidence 'confirmed' or 'speculative', and evidenceRefs with exact 1-based locator line and snippetHash from tool results). "
    "For causeCode, choose exactly one code from the allowed cause taxonomy provided in your task instructions."
)

_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@dataclass
class RunOptions:
    experiment_id: str
    run_id: str
    case_id: str
    fixtures_root: Path
    repo_root: Path
    work_root: Path
    node_exe: Path
    cli_js: Path
    api_key: str
    python_exe: Path = field(default_factory=lambda: Path(sys.executable))
    p7_enabled: bool = True
    max_turns: int = DEFAULT_MAX_TURNS
    total_timeout_ms: int = DEFAULT_TOTAL_TIMEOUT_MS
    keep_workdirs: bool = False
    shell_verified: bool = True
    git_bash_path: str | None = None
    service_start_timeout_s: float = DEFAULT_SERVICE_START_TIMEOUT_S
    service_start_attempts: int = DEFAULT_SERVICE_START_ATTEMPTS
    poll_interval_s: float = 0.1
    service_command_factory: Callable[[Path, int], list[str]] | None = None
    service_cwd: Path | None = None


@dataclass
class RunOutcome:
    run_id: str
    case_id: str
    termination_reason: str
    exit_code: int | None
    latency_ms: int
    turn_count: int
    non_json_stdout_lines: int
    run_dir: str
    case_dir: str
    scratch_dir: str
    sessions_dir: str
    config_path: str
    case_token: str
    port: int
    raw_trace_path: str
    policy_audit_path: str
    pi_stdout_path: str
    pi_stderr_path: str
    service_log_path: str
    service_pid: int | None
    service_stopped: bool
    stderr_tail: str
    kept_workdir: bool
    archive_dir: str | None


def validate_identifiers(*, experiment_id: str, run_id: str, case_id: str) -> None:
    for name, value in (
        ("experiment_id", experiment_id),
        ("run_id", run_id),
        ("case_id", case_id),
    ):
        if not isinstance(value, str) or not IDENTIFIER_RE.match(value) or value in (".", ".."):
            raise ValueError(f"{name} must match [A-Za-z0-9._-]+")


def build_prompt(case_id: str) -> str:
    """The same generic prompt template for every case and config; only caseId changes."""
    return PROMPT_TEMPLATE.format(case_id=case_id)


def build_runtime_config(
    *,
    run_id: str,
    case_id: str,
    case_dir: Path,
    scratch_dir: Path,
    run_dir: Path,
    port: int,
    case_token: str,
    p7_enabled: bool,
    shell_verified: bool,
) -> dict[str, object]:
    """Build the runtime config written outside allowedReadRoot (never contains the API key)."""
    return {
        "schemaVersion": 1,
        "runId": run_id,
        "caseId": case_id,
        "allowedReadRoot": str(case_dir.resolve()),
        "allowedWriteScratchRoot": str(scratch_dir.resolve()),
        "diagnostic": {
            "baseUrl": f"http://127.0.0.1:{port}",
            "parseDbPath": str((run_dir / "parse.db").resolve()),
            "caseToken": case_token,
            "timeoutMs": 3000,
            "maxRetries": 1,
            "circuit": {"failureThreshold": 3, "failureWindowMs": 60_000, "openMs": 30_000},
        },
        "trace": {
            "rawRunJsonlPath": str((run_dir / "raw-terminal.jsonl").resolve()),
            "policyAuditPath": str((run_dir / "policy-audit.jsonl").resolve()),
        },
        "tasks": {"dbPath": str((run_dir / "tasks.db").resolve())},
        "features": {
            "P1_ENABLED": True,
            "P2_ENABLED": True,
            "P7_ENABLED": bool(p7_enabled),
            "P8_TASK_STATE_ENABLED": True,
            "P8_COMPLETION_GATE_ENABLED": False,
            "P3_RETRY_ENABLED": True,
            "P3_CIRCUIT_BREAKER_ENABLED": True,
        },
        "limits": {"maxToolResultLines": 60, "maxToolResultBytes": 8192, "grepMaxHits": 100},
        "shell": {"dialect": "git-bash", "verified": bool(shell_verified)},
    }


def build_pi_args(
    *,
    node_exe: Path | str,
    cli_js: Path | str,
    repo_root: Path | str,
    sessions_dir: Path | str,
    agent_dir: Path | str,
    config_path: Path | str,
    prompt: str,
) -> list[str]:
    extension = str(Path(repo_root) / EXTENSION_REL).replace("\\", "/")
    return [
        str(node_exe),
        str(cli_js),
        "-p",
        "--mode",
        "json",
        "--provider",
        "deepseek",
        "--model",
        "deepseek-flash",
        "--thinking",
        "low",
        "-e",
        extension,
        "--no-extensions",
        "--session-dir",
        str(sessions_dir),
        "--agent-dir",
        str(agent_dir),
        "--tools",
        TOOLS,
        "--incident-config",
        str(config_path),
        prompt,
    ]


def _is_forbidden_env_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in {
        "incident_ground_truth_dir",
        "ground_truth_dir",
        "private_eval_dir",
        "private-eval-dir",
        "answer_dir",
    }:
        return True
    return (
        "ground_truth" in lowered
        or "ground-truth" in lowered
        or "private_eval" in lowered
        or "private-eval" in lowered
    )


def sanitize_env(
    base_env: dict[str, str] | os._Environ[str],
    *,
    api_key: str | None = None,
) -> dict[str, str]:
    """Copy an environment, stripping private-answer variables and API keys, then add the key if asked."""
    cleaned: dict[str, str] = {}
    for name, value in base_env.items():
        if name == "DEEPSEEK_API_KEY":
            continue
        if _is_forbidden_env_name(name):
            continue
        cleaned[name] = value
    if api_key is not None:
        cleaned["DEEPSEEK_API_KEY"] = api_key
    return cleaned


def read_deepseek_api_key() -> str:
    """Read DEEPSEEK_API_KEY from Windows HKCU\\Environment, falling back to the process environment."""
    if os.name == "nt" and winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                value, _kind = winreg.QueryValueEx(key, "DEEPSEEK_API_KEY")
            if isinstance(value, str) and value:
                return value
        except OSError:
            pass
    value = os.environ.get("DEEPSEEK_API_KEY", "")
    if value:
        return value
    raise RuntimeError("DEEPSEEK_API_KEY not found in HKCU\\Environment or environment")


def resolve_git_bash() -> str | None:
    """Locate Git for Windows Bash using `git var GIT_SHELL_PATH` and standard install paths."""
    candidates: list[str] = []
    try:
        result = subprocess.run(
            ["git", "var", "GIT_SHELL_PATH"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.returncode == 0:
            shell_path = result.stdout.strip().replace("\\", "/")
            match = re.match(r"^(.*)/usr/bin/(?:sh|bash)\.exe$", shell_path, re.IGNORECASE)
            if match:
                candidates.append(f"{match.group(1)}/bin/bash.exe")
    except (OSError, subprocess.SubprocessError):
        pass
    for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_name)
        if base:
            candidates.append(str(Path(base) / "Git" / "bin" / "bash.exe"))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _session_popen_kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


def terminate_process_tree(proc: subprocess.Popen[Any]) -> bool:
    """Force-kill only this process's tree and wait for it; never matches by name."""
    if proc.poll() is None:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (OSError, ProcessLookupError):
                try:
                    proc.kill()
                except OSError:
                    pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return proc.poll() is not None


def copy_case_inputs(source_case_dir: Path | str, case_dir: Path | str) -> dict[str, str]:
    """Copy the case fixture directory and assert the three input hashes match the originals."""
    source = Path(source_case_dir)
    destination = Path(case_dir)
    if not source.is_dir():
        raise RuntimeError(f"case fixture directory not found: {source}")
    for name in REQUIRED_CASE_FILES:
        if not (source / name).is_file():
            raise RuntimeError(f"missing required case input: {name}")
    source_hashes: dict[str, str] = {}
    for name in REQUIRED_CASE_FILES:
        data = (source / name).read_bytes()
        source_hashes[name] = hashlib.sha256(data).hexdigest()
    shutil.copytree(source, destination)
    # A project `.pi/settings.json` inside the case would override the wrapper's isolated agent
    # settings (including shellPath), so refuse any fixture that carries one.
    if (destination / ".pi").exists():
        raise RuntimeError("case input must not contain a .pi directory or settings.json")
    for name in REQUIRED_CASE_FILES:
        copied = (destination / name).read_bytes()
        if hashlib.sha256(copied).hexdigest() != source_hashes[name]:
            raise RuntimeError(f"copied case input hash mismatch: {name}")
    return source_hashes


def _read_text_tail(path: Path, limit: int = MAX_DIAGNOSTIC_TAIL) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace")
    return text[-limit:]


def _looks_like_bind_conflict(log_text: str) -> bool:
    lowered = log_text.lower()
    for marker in (
        "address already in use",
        "address in use",
        "10048",
        "eaddrinuse",
        "error while attempting to bind",
    ):
        if marker in lowered:
            return True
    return False


def _spawn_service(
    options: RunOptions,
    config_path: Path,
    port: int,
    service_log_handle: Any,
) -> subprocess.Popen[Any]:
    if options.service_command_factory is not None:
        command = options.service_command_factory(config_path, port)
    else:
        command = [
            str(options.python_exe),
            "-m",
            "app.main",
            "--config",
            str(config_path),
            "--port",
            str(port),
        ]
    cwd = (
        Path(options.service_cwd)
        if options.service_cwd is not None
        else Path(options.repo_root) / DIAG_SERVICE_REL
    )
    env = sanitize_env(os.environ)
    return subprocess.Popen(
        command,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=service_log_handle,
        stderr=subprocess.STDOUT,
        **_session_popen_kwargs(),
    )


def _wait_for_health(proc: subprocess.Popen[Any], port: int, timeout_s: float) -> str:
    url = f"http://127.0.0.1:{port}/health"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return "exited"
        try:
            with _LOCAL_OPENER.open(url, timeout=0.5) as response:
                if response.status == 200:
                    payload = json.loads(response.read().decode("utf-8"))
                    if isinstance(payload, dict) and payload.get("status") == "ok":
                        return "healthy"
        except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError):
            pass
        time.sleep(0.05)
    return "timeout"


def _archive_run_files(run_dir: Path, archive_dir: Path) -> dict[str, Path]:
    if archive_dir.exists():
        shutil.rmtree(archive_dir)
    archive_dir.mkdir(parents=True, exist_ok=True)
    sources = {
        "raw_trace_path": run_dir / "raw-terminal.jsonl",
        "policy_audit_path": run_dir / "policy-audit.jsonl",
        "pi_stdout_path": run_dir / "logs" / "pi-stdout.jsonl",
        "pi_stderr_path": run_dir / "logs" / "pi-stderr.log",
        "service_log_path": run_dir / "logs" / "service.log",
    }
    archived: dict[str, Path] = {}
    for key, source in sources.items():
        destination = archive_dir / source.name
        if source.exists():
            shutil.copy2(source, destination)
        else:
            destination.touch()
        archived[key] = destination
    return archived


def run_once(options: RunOptions) -> RunOutcome:
    """Run one isolated case evaluation and always stop its service/pi process trees.

    `maxTurns` counts `turn_end` events; exceeding the limit (observing more than
    `maxTurns` turn_end events) terminates the pi process tree with reason `max_turns`.
    Exceeding `totalTimeoutMs` of pi wall time terminates with `total_timeout`.
    """
    validate_identifiers(
        experiment_id=options.experiment_id,
        run_id=options.run_id,
        case_id=options.case_id,
    )
    work_root = Path(options.work_root)
    run_dir = work_root / options.experiment_id / options.run_id
    if run_dir.exists():
        shutil.rmtree(run_dir)
    case_dir = run_dir / "case"
    scratch_dir = run_dir / "scratch"
    sessions_dir = run_dir / "sessions"
    agent_dir = run_dir / "agent"
    logs_dir = run_dir / "logs"
    for directory in (run_dir, scratch_dir, sessions_dir, agent_dir, logs_dir):
        directory.mkdir(parents=True, exist_ok=True)
    copy_case_inputs(Path(options.fixtures_root) / options.case_id, case_dir)

    # Isolate pi's global settings (including shellPath) in <runDir>/agent via --agent-dir. The
    # shellPath is written only when the preflight-verified Git Bash path is available; otherwise
    # the runtime config stays shell.verified=false so every bash call fails closed.
    git_bash_path: str | None = None
    effective_shell_verified = False
    if options.shell_verified:
        candidate_bash = options.git_bash_path if options.git_bash_path is not None else resolve_git_bash()
        if not candidate_bash or not Path(candidate_bash).is_file():
            raise RuntimeError("Git Bash not found; cannot set shell.verified=true")
        git_bash_path = str(Path(candidate_bash).resolve())
        effective_shell_verified = True
        (agent_dir / "settings.json").write_text(
            json.dumps({"shellPath": git_bash_path}, indent=2) + "\n",
            encoding="utf-8",
        )

    raw_trace_path = run_dir / "raw-terminal.jsonl"
    policy_audit_path = run_dir / "policy-audit.jsonl"
    config_path = run_dir / "runtime-config.json"
    pi_stdout_path = logs_dir / "pi-stdout.jsonl"
    pi_stderr_path = logs_dir / "pi-stderr.log"
    service_log_path = logs_dir / "service.log"
    case_token = secrets.token_hex(16)

    service_proc: subprocess.Popen[Any] | None = None
    service_log_handle: Any = None
    pi_proc: subprocess.Popen[Any] | None = None
    stdout_handle: Any = None
    stderr_handle: Any = None
    port = 0
    completed = False
    outcome: RunOutcome | None = None

    termination_reason = "process_error"
    exit_code: int | None = None
    latency_ms = 0
    turn_count = 0
    non_json_stdout_lines = 0
    stderr_tail = ""
    lock = threading.Lock()
    stderr_chunks: list[str] = []
    stderr_total = 0

    try:
        service_log_handle = open(service_log_path, "wb")
        attempts = max(1, int(options.service_start_attempts))
        last_state = "timeout"
        last_log_tail = ""
        for attempt in range(attempts):
            port = free_port()
            config = build_runtime_config(
                run_id=options.run_id,
                case_id=options.case_id,
                case_dir=case_dir,
                scratch_dir=scratch_dir,
                run_dir=run_dir,
                port=port,
                case_token=case_token,
                p7_enabled=options.p7_enabled,
                shell_verified=effective_shell_verified,
            )
            config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
            proc = _spawn_service(options, config_path, port, service_log_handle)
            state = _wait_for_health(proc, port, options.service_start_timeout_s)
            if state == "healthy":
                service_proc = proc
                break
            last_state = state
            if proc.poll() is None:
                terminate_process_tree(proc)
            try:
                service_log_handle.flush()
            except (OSError, ValueError):
                pass
            last_log_tail = _read_text_tail(service_log_path, 2000)
            if (
                state == "exited"
                and _looks_like_bind_conflict(last_log_tail)
                and attempt + 1 < attempts
            ):
                continue
            raise RuntimeError(
                f"diagnostic service failed to start ({state}): {last_log_tail}"
            )
        if service_proc is None:
            raise RuntimeError(f"diagnostic service failed to start ({last_state})")

        prompt = build_prompt(options.case_id)
        pi_args = build_pi_args(
            node_exe=options.node_exe,
            cli_js=options.cli_js,
            repo_root=options.repo_root,
            sessions_dir=sessions_dir,
            agent_dir=agent_dir,
            config_path=config_path,
            prompt=prompt,
        )
        child_env = sanitize_env(os.environ, api_key=options.api_key)
        stdout_handle = open(pi_stdout_path, "w", encoding="utf-8", newline="\n")
        stderr_handle = open(pi_stderr_path, "w", encoding="utf-8", newline="\n")

        started = time.monotonic()
        try:
            pi_proc = subprocess.Popen(
                pi_args,
                cwd=str(case_dir),
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **_session_popen_kwargs(),
            )
        except OSError as exc:
            pi_proc = None
            exit_code = None
            termination_reason = "process_error"
            stderr_tail = f"{type(exc).__name__}: {exc}"
            if stderr_handle is not None:
                stderr_handle.write(stderr_tail + "\n")
                stderr_handle.flush()
            latency_ms = int(round((time.monotonic() - started) * 1000))

        if pi_proc is not None:
            def pump_stdout() -> None:
                nonlocal turn_count, non_json_stdout_lines
                stream = pi_proc.stdout
                if stream is None:
                    return
                try:
                    for line in stream:
                        cleaned = line.rstrip("\r\n")
                        if stdout_handle is not None:
                            stdout_handle.write(cleaned + "\n")
                            stdout_handle.flush()
                        stripped = cleaned.strip()
                        if not stripped:
                            continue
                        try:
                            event = json.loads(stripped)
                        except json.JSONDecodeError:
                            with lock:
                                non_json_stdout_lines += 1
                            continue
                        if isinstance(event, dict) and event.get("type") == "turn_end":
                            with lock:
                                turn_count += 1
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        stream.close()
                    except OSError:
                        pass

            def pump_stderr() -> None:
                nonlocal stderr_total
                stream = pi_proc.stderr
                if stream is None:
                    return
                try:
                    for line in stream:
                        if stderr_handle is not None:
                            stderr_handle.write(line)
                            stderr_handle.flush()
                        with lock:
                            stderr_chunks.append(line)
                            stderr_total += len(line)
                            while stderr_total > MAX_DIAGNOSTIC_TAIL and stderr_chunks:
                                removed = stderr_chunks.pop(0)
                                stderr_total -= len(removed)
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        stream.close()
                    except OSError:
                        pass

            stdout_thread = threading.Thread(target=pump_stdout, daemon=True)
            stderr_thread = threading.Thread(target=pump_stderr, daemon=True)
            stdout_thread.start()
            stderr_thread.start()

            termination_reason = "completed"
            while True:
                returncode = pi_proc.poll()
                if returncode is not None:
                    termination_reason = "completed" if returncode == 0 else "process_error"
                    break
                with lock:
                    observed_turns = turn_count
                if observed_turns > options.max_turns:
                    termination_reason = "max_turns"
                    terminate_process_tree(pi_proc)
                    break
                if (time.monotonic() - started) * 1000.0 >= options.total_timeout_ms:
                    termination_reason = "total_timeout"
                    terminate_process_tree(pi_proc)
                    break
                time.sleep(max(0.01, options.poll_interval_s))

            stdout_thread.join(timeout=5)
            stderr_thread.join(timeout=5)
            if pi_proc.poll() is None:
                terminate_process_tree(pi_proc)
            exit_code = pi_proc.poll()
            latency_ms = int(round((time.monotonic() - started) * 1000))
            with lock:
                turn_count_final = turn_count
                non_json_final = non_json_stdout_lines
                stderr_tail = "".join(stderr_chunks)[-MAX_DIAGNOSTIC_TAIL:]
            turn_count = turn_count_final
            non_json_stdout_lines = non_json_final
            for handle in (stdout_handle, stderr_handle):
                if handle is not None:
                    try:
                        handle.flush()
                    except (OSError, ValueError):
                        pass
            for stream in (pi_proc.stdout, pi_proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        pass

        if not raw_trace_path.exists():
            raw_trace_path.touch()
        if not policy_audit_path.exists():
            policy_audit_path.touch()
        completed = True
    finally:
        if pi_proc is not None and pi_proc.poll() is None:
            terminate_process_tree(pi_proc)
        service_stopped = False
        if service_proc is not None:
            if service_proc.poll() is None:
                terminate_process_tree(service_proc)
            service_stopped = service_proc.poll() is not None
        for handle in (stdout_handle, stderr_handle, service_log_handle):
            if handle is not None:
                try:
                    handle.flush()
                    handle.close()
                except (OSError, ValueError):
                    pass
        if completed:
            kept = bool(options.keep_workdirs)
            local_paths = {
                "raw_trace_path": raw_trace_path,
                "policy_audit_path": policy_audit_path,
                "pi_stdout_path": pi_stdout_path,
                "pi_stderr_path": pi_stderr_path,
                "service_log_path": service_log_path,
            }
            archive_dir: Path | None = None
            if not kept:
                archive_dir = work_root / "raw-archive" / options.experiment_id / options.run_id
                local_paths = _archive_run_files(run_dir, archive_dir)
                shutil.rmtree(run_dir, ignore_errors=True)
            outcome = RunOutcome(
                run_id=options.run_id,
                case_id=options.case_id,
                termination_reason=termination_reason,
                exit_code=exit_code,
                latency_ms=latency_ms,
                turn_count=turn_count,
                non_json_stdout_lines=non_json_stdout_lines,
                run_dir=str(run_dir),
                case_dir=str(case_dir),
                scratch_dir=str(scratch_dir),
                sessions_dir=str(sessions_dir),
                config_path=str(config_path),
                case_token=case_token,
                port=port,
                raw_trace_path=str(local_paths["raw_trace_path"]),
                policy_audit_path=str(local_paths["policy_audit_path"]),
                pi_stdout_path=str(local_paths["pi_stdout_path"]),
                pi_stderr_path=str(local_paths["pi_stderr_path"]),
                service_log_path=str(local_paths["service_log_path"]),
                service_pid=service_proc.pid if service_proc is not None else None,
                service_stopped=service_stopped,
                stderr_tail=stderr_tail[:MAX_DIAGNOSTIC_TAIL],
                kept_workdir=kept,
                archive_dir=str(archive_dir) if archive_dir is not None else None,
            )
        elif not options.keep_workdirs and run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
    if outcome is None:
        raise RuntimeError("evaluation run ended without an outcome")
    return outcome
