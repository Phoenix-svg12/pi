"""Tests for the P4 wrapper isolation, process limits, service lifecycle, secrets, and manifest schema."""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

EVAL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import manifest  # noqa: E402
import run_eval  # noqa: E402
import runner  # noqa: E402
import scorer  # noqa: E402

FAKE_KEY = "sk-test-fake-secret-123"
FAKE_ANSWER_DIR = "Z:/fake-answer-dir-secret"

FAKE_PI_SCRIPT = r'''import json
import os
import sys
import time
from pathlib import Path

def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=True) + "\n")
    sys.stdout.flush()

def emit_normal():
    case_id = os.environ.get("FAKE_PI_CASE_ID", "case-test")
    emit({"type": "session", "id": "fake-session"})
    emit({"type": "agent_start"})
    emit({"type": "turn_start"})
    emit({"type": "message_start", "message": {"role": "assistant"}})
    report = {
        "schemaVersion": 1,
        "caseId": case_id,
        "candidates": [
            {
                "module": "mod-a",
                "causeCode": "CAUSE_A",
                "confidence": "confirmed",
                "evidenceRefs": [],
            }
        ],
    }
    text = "```json\n" + json.dumps(report) + "\n```"
    emit({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": text}],
            "usage": {"input": 100, "cacheRead": 20, "cacheWrite": 5, "output": 10},
            "timestamp": 1700000000000,
        },
    })
    emit({"type": "turn_end", "message": {"role": "assistant"}})
    emit({"type": "agent_settled", "aborted": False})

argv = sys.argv[1:]
dump_path = os.environ.get("FAKE_PI_DUMP")
if dump_path:
    Path(dump_path).write_text(
        json.dumps({"argv": argv, "cwd": os.getcwd(), "env": dict(os.environ)}),
        encoding="utf-8",
    )
mode = os.environ.get("FAKE_PI_MODE", "normal")
if mode == "normal":
    emit_normal()
elif mode == "nonjson":
    sys.stdout.write("not a json line\n")
    sys.stdout.flush()
    emit_normal()
elif mode == "max_turns":
    emit({"type": "session", "id": "fake-session"})
    emit({"type": "turn_start"})
    for index in range(100):
        emit({"type": "turn_end", "message": {"role": "assistant"}, "index": index})
        time.sleep(0.1)
elif mode == "long_sleep":
    emit({"type": "session", "id": "fake-session"})
    emit({"type": "turn_start"})
    time.sleep(60)
elif mode == "crash":
    emit({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": "partial"}],
            "usage": {"input": 10, "output": 2},
            "timestamp": 1700000000001,
        },
    })
    sys.stderr.write("fake crash stderr\n")
    sys.stderr.flush()
    sys.exit(2)
elif mode == "leak_trace":
    config_path = None
    for index, value in enumerate(argv):
        if value == "--incident-config" and index + 1 < len(argv):
            config_path = argv[index + 1]
    if config_path:
        config = json.loads(Path(config_path).read_text(encoding="utf-8"))
        raw = Path(config["trace"]["rawRunJsonlPath"])
        token = config["diagnostic"]["caseToken"]
        key = os.environ.get("DEEPSEEK_API_KEY", "")
        raw.write_text(
            json.dumps({"leakedToken": token}) + "\n" + json.dumps({"leakedKey": key}) + "\n",
            encoding="utf-8",
        )
    emit({"type": "agent_settled", "aborted": False})
'''

FAKE_SERVICE_SCRIPT = r'''import argparse
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--config", required=True)
parser.add_argument("--port", type=int, required=True)
args = parser.parse_args()

info_path = os.environ.get("FAKE_SERVICE_INFO")
if info_path:
    Path(info_path).write_text(
        json.dumps({
            "pid": os.getpid(),
            "port": args.port,
            "has_api_key": "DEEPSEEK_API_KEY" in os.environ,
            "ground_truth": os.environ.get("INCIDENT_GROUND_TRUTH_DIR"),
        }),
        encoding="utf-8",
    )

mode = os.environ.get("FAKE_SERVICE_MODE", "ok")
if mode == "never_healthy":
    time.sleep(60)
    sys.exit(0)
if mode == "exit_early":
    sys.stderr.write("fake service failed to bind: [Errno 10048] address already in use\n")
    sys.stderr.flush()
    sys.exit(1)

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"status": "ok", "schemaVersion": 1}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *values):
        sys.stderr.write((fmt % values) + "\n")
        sys.stderr.flush()

server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
server.serve_forever()
'''


@pytest.fixture
def fakes(tmp_path: Path) -> dict[str, Path]:
    pi_script = tmp_path / "fake_pi.py"
    service_script = tmp_path / "fake_service.py"
    pi_script.write_text(FAKE_PI_SCRIPT, encoding="utf-8")
    service_script.write_text(FAKE_SERVICE_SCRIPT, encoding="utf-8")
    return {"pi": pi_script, "service": service_script}


def _make_fixtures(tmp_path: Path, case_id: str = "case-test") -> Path:
    fixtures_root = tmp_path / "fixtures"
    case_dir = fixtures_root / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "app.log").write_text(
        "2026-01-01T00:00:00Z INFO start\n2026-01-01T00:00:01Z ERROR boom\n", encoding="utf-8"
    )
    (case_dir / "metrics.jsonl").write_text(
        json.dumps({"metric": "cpu", "labels": {"host": "a"}, "ts": "2026-01-01T00:00:00Z", "value": 1})
        + "\n",
        encoding="utf-8",
    )
    (case_dir / "changes.jsonl").write_text(
        json.dumps({"commit": "abc123", "message": "change"}) + "\n", encoding="utf-8"
    )
    return fixtures_root


def _service_factory(service_script: Path):
    def factory(config_path: Path, port: int) -> list[str]:
        return [sys.executable, str(service_script), "--config", str(config_path), "--port", str(port)]

    return factory


def _options(
    tmp_path: Path,
    fakes: dict[str, Path],
    *,
    experiment_id: str = "exp-wrapper",
    run_id: str = "run-wrapper",
    case_id: str = "case-test",
    keep_workdirs: bool = True,
    **overrides: Any,
) -> runner.RunOptions:
    fixtures_root = _make_fixtures(tmp_path, case_id)
    values: dict[str, Any] = {
        "experiment_id": experiment_id,
        "run_id": run_id,
        "case_id": case_id,
        "fixtures_root": fixtures_root,
        "repo_root": REPO_ROOT,
        "work_root": tmp_path / "work",
        "node_exe": Path(sys.executable),
        "cli_js": fakes["pi"],
        "api_key": FAKE_KEY,
        "python_exe": Path(sys.executable),
        "keep_workdirs": keep_workdirs,
        "git_bash_path": str(fakes["service"]),
        "service_command_factory": _service_factory(fakes["service"]),
        "service_cwd": tmp_path,
        "poll_interval_s": 0.05,
    }
    values.update(overrides)
    return runner.RunOptions(**values)


def _assert_port_closed(port: int, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                pass
        except OSError:
            return
        time.sleep(0.05)
    raise AssertionError(f"port {port} is still accepting connections")


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        completed = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            check=False,
        )
        return str(pid).encode("ascii") in (completed.stdout or b"")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_prompt_is_generic_and_only_varies_by_case_id() -> None:
    prompt_a = runner.build_prompt("case-01")
    prompt_b = runner.build_prompt("case-02")
    assert prompt_a.replace("case-01", "X") == prompt_b.replace("case-02", "X")
    lowered = prompt_a.lower()
    for forbidden in ("payment-svc", "inventory-svc", "gateway-svc", "pool", "timeout", "oom"):
        assert forbidden not in lowered


def test_run_once_isolation_config_env_and_secrets(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_path = tmp_path / "pi-dump.json"
    service_info = tmp_path / "service-info.json"
    monkeypatch.setenv("FAKE_PI_DUMP", str(dump_path))
    monkeypatch.setenv("FAKE_SERVICE_INFO", str(service_info))
    monkeypatch.setenv("FAKE_PI_CASE_ID", "case-test")
    monkeypatch.setenv("INCIDENT_GROUND_TRUTH_DIR", FAKE_ANSWER_DIR)
    monkeypatch.setenv("ANSWER_DIR", "Z:/another-fake-answer-dir")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-env-key-must-not-be-used")

    options = _options(tmp_path, fakes, keep_workdirs=True)
    outcome = runner.run_once(options)

    assert outcome.termination_reason == "completed"
    assert outcome.exit_code == 0
    assert outcome.turn_count == 1
    assert outcome.non_json_stdout_lines == 0
    assert outcome.service_stopped is True
    assert outcome.kept_workdir is True
    _assert_port_closed(outcome.port)

    case_dir = Path(outcome.case_dir)
    source_hashes = manifest.compute_input_file_sha256(Path(options.fixtures_root) / "case-test")
    copied_hashes = manifest.compute_input_file_sha256(case_dir)
    assert copied_hashes == source_hashes
    assert {item.name for item in case_dir.iterdir()} == {"app.log", "metrics.jsonl", "changes.jsonl"}
    assert not (case_dir / ".pi").exists()

    config_path = Path(outcome.config_path)
    assert config_path.is_file()
    assert config_path.parent == Path(outcome.run_dir)
    assert config_path.resolve().is_relative_to(Path(outcome.run_dir).resolve())
    assert not config_path.resolve().is_relative_to(case_dir.resolve())
    config_text = config_path.read_text(encoding="utf-8")
    config = json.loads(config_text)
    assert config["schemaVersion"] == 1
    assert config["runId"] == options.run_id
    assert config["caseId"] == "case-test"
    assert Path(config["allowedReadRoot"]).resolve() == case_dir.resolve()
    assert Path(config["allowedWriteScratchRoot"]).resolve() == Path(outcome.scratch_dir).resolve()
    assert config["diagnostic"]["caseToken"] == outcome.case_token
    assert config["features"] == {
        "P1_ENABLED": True,
        "P2_ENABLED": True,
        "P7_ENABLED": True,
        "P8_TASK_STATE_ENABLED": True,
        "P8_COMPLETION_GATE_ENABLED": False,
        "P3_RETRY_ENABLED": True,
        "P3_CIRCUIT_BREAKER_ENABLED": True,
    }
    assert config["shell"] == {"dialect": "git-bash", "verified": True}
    assert FAKE_KEY not in config_text
    assert FAKE_ANSWER_DIR not in config_text

    dump = json.loads(dump_path.read_text(encoding="utf-8"))
    argv = dump["argv"]
    argv_text = " ".join(argv)
    env = dump["env"]
    assert os.path.normcase(os.path.realpath(dump["cwd"])) == os.path.normcase(
        os.path.realpath(str(case_dir))
    )
    assert "INCIDENT_GROUND_TRUTH_DIR" not in env
    assert "ANSWER_DIR" not in env
    assert all(FAKE_ANSWER_DIR not in str(value) for value in env.values())
    assert env["DEEPSEEK_API_KEY"] == FAKE_KEY
    assert all(outcome.case_token not in str(value) for value in env.values())
    assert FAKE_KEY not in argv_text
    assert outcome.case_token not in argv_text
    assert FAKE_ANSWER_DIR not in argv_text
    assert argv[-1] == runner.build_prompt("case-test")
    assert "--session-dir" in argv
    sessions_value = argv[argv.index("--session-dir") + 1]
    assert Path(sessions_value) == Path(outcome.sessions_dir)
    assert not Path(sessions_value).resolve().is_relative_to(case_dir.resolve())
    assert "--agent-dir" in argv
    agent_dir = Path(argv[argv.index("--agent-dir") + 1])
    assert agent_dir == Path(outcome.run_dir) / "agent"
    assert not agent_dir.resolve().is_relative_to(case_dir.resolve())
    settings = json.loads((agent_dir / "settings.json").read_text(encoding="utf-8"))
    assert settings == {"shellPath": str(Path(fakes["service"]).resolve())}
    assert not (case_dir / ".pi").exists()

    info = json.loads(service_info.read_text(encoding="utf-8"))
    assert info["has_api_key"] is False
    assert info["ground_truth"] is None
    assert not _pid_alive(int(info["pid"]))

    for path_str in (
        outcome.pi_stdout_path,
        outcome.pi_stderr_path,
        outcome.service_log_path,
        outcome.raw_trace_path,
        outcome.policy_audit_path,
    ):
        text = Path(path_str).read_text(encoding="utf-8", errors="replace")
        assert FAKE_KEY not in text, path_str
        assert outcome.case_token not in text, path_str
        assert FAKE_ANSWER_DIR not in text, path_str


def test_case_input_with_pi_settings_directory_is_rejected(tmp_path: Path) -> None:
    fixtures_root = _make_fixtures(tmp_path, "case-with-pi")
    pi_dir = fixtures_root / "case-with-pi" / ".pi"
    pi_dir.mkdir()
    (pi_dir / "settings.json").write_text(json.dumps({"shellPath": "C:/other/bash.exe"}), encoding="utf-8")
    destination = tmp_path / "copy"
    with pytest.raises(RuntimeError, match="must not contain a \\.pi"):
        runner.copy_case_inputs(fixtures_root / "case-with-pi", destination)


def test_unverified_shell_does_not_write_agent_shell_path(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "normal")
    monkeypatch.setenv("FAKE_PI_CASE_ID", "case-test")
    outcome = runner.run_once(
        _options(
            tmp_path,
            fakes,
            run_id="run-shell-unverified",
            keep_workdirs=True,
            shell_verified=False,
            git_bash_path=None,
        )
    )
    config = json.loads(Path(outcome.config_path).read_text(encoding="utf-8"))
    assert config["shell"] == {"dialect": "git-bash", "verified": False}
    agent_dir = Path(outcome.run_dir) / "agent"
    assert agent_dir.is_dir()
    assert not (agent_dir / "settings.json").exists()


def test_run_once_non_json_stdout_lines_are_counted_and_kept(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "nonjson")
    monkeypatch.setenv("FAKE_PI_CASE_ID", "case-test")
    outcome = runner.run_once(_options(tmp_path, fakes, run_id="run-nonjson"))
    assert outcome.termination_reason == "completed"
    assert outcome.non_json_stdout_lines == 1
    stdout_text = Path(outcome.pi_stdout_path).read_text(encoding="utf-8")
    assert "not a json line" in stdout_text


def test_max_turns_kills_process_early(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "max_turns")
    started = time.monotonic()
    outcome = runner.run_once(
        _options(
            tmp_path,
            fakes,
            run_id="run-max-turns",
            max_turns=2,
            total_timeout_ms=30000,
        )
    )
    elapsed = time.monotonic() - started
    assert outcome.termination_reason == "max_turns"
    assert outcome.turn_count > 2
    assert outcome.exit_code is not None
    assert outcome.service_stopped is True
    assert elapsed < 8.0
    assert outcome.latency_ms < 8000
    assert Path(outcome.pi_stdout_path).read_text(encoding="utf-8").strip() != ""
    _assert_port_closed(outcome.port)


def test_total_timeout_kills_process_tree(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "long_sleep")
    started = time.monotonic()
    outcome = runner.run_once(
        _options(
            tmp_path,
            fakes,
            run_id="run-timeout",
            max_turns=100,
            total_timeout_ms=1500,
        )
    )
    elapsed = time.monotonic() - started
    assert outcome.termination_reason == "total_timeout"
    assert 1200 <= outcome.latency_ms < 8000
    assert outcome.exit_code is not None
    assert outcome.service_stopped is True
    assert elapsed < 10.0
    _assert_port_closed(outcome.port)


def test_process_error_path_still_stops_service_and_keeps_stdout(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "crash")
    outcome = runner.run_once(_options(tmp_path, fakes, run_id="run-crash"))
    assert outcome.termination_reason == "process_error"
    assert outcome.exit_code == 2
    assert outcome.service_stopped is True
    assert "partial" in Path(outcome.pi_stdout_path).read_text(encoding="utf-8")
    assert "fake crash stderr" in Path(outcome.pi_stderr_path).read_text(encoding="utf-8")
    assert "fake crash stderr" in outcome.stderr_tail
    _assert_port_closed(outcome.port)


def test_service_start_failure_cleans_up_service_process(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    info_path = tmp_path / "failed-service-info.json"
    monkeypatch.setenv("FAKE_SERVICE_MODE", "never_healthy")
    monkeypatch.setenv("FAKE_SERVICE_INFO", str(info_path))
    options = _options(
        tmp_path,
        fakes,
        run_id="run-start-fail",
        keep_workdirs=True,
        service_start_timeout_s=0.5,
        service_start_attempts=1,
    )
    with pytest.raises(RuntimeError, match="diagnostic service failed to start"):
        runner.run_once(options)
    info = json.loads(info_path.read_text(encoding="utf-8"))
    assert not _pid_alive(int(info["pid"]))
    service_log = Path(options.work_root) / options.experiment_id / options.run_id / "logs" / "service.log"
    assert service_log.exists()


def test_archive_and_cleanup_remove_run_dir_but_keep_raw_trace(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "normal")
    outcome = runner.run_once(
        _options(tmp_path, fakes, run_id="run-archive", keep_workdirs=False)
    )
    assert outcome.kept_workdir is False
    assert outcome.archive_dir is not None
    assert not Path(outcome.run_dir).exists()
    for path_str in (
        outcome.raw_trace_path,
        outcome.policy_audit_path,
        outcome.pi_stdout_path,
        outcome.pi_stderr_path,
        outcome.service_log_path,
    ):
        assert Path(path_str).is_file(), path_str
        assert Path(path_str).is_relative_to(Path(outcome.archive_dir))


def test_leaked_secret_trace_is_refused_by_public_publish(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "leak_trace")
    outcome = runner.run_once(
        _options(tmp_path, fakes, run_id="run-leak", keep_workdirs=False)
    )
    raw_text = Path(outcome.raw_trace_path).read_text(encoding="utf-8")
    assert outcome.case_token in raw_text
    assert FAKE_KEY in raw_text
    destination = tmp_path / "public" / "artifacts" / "traces" / "exp" / "run-leak.jsonl"
    with pytest.raises(manifest.SecretLeakError):
        manifest.publish_repo_trace(
            outcome.raw_trace_path,
            destination,
            forbidden_values=(FAKE_KEY, outcome.case_token),
        )
    assert not destination.exists()


def _sample_manifest(tmp_path: Path) -> tuple[dict[str, Any], Path]:
    fixtures_root = _make_fixtures(tmp_path, "case-test")
    hashes = manifest.compute_input_file_sha256(fixtures_root / "case-test")
    run_entry = {
        "runId": "run-1",
        "caseId": "case-test",
        "repeatIndex": 0,
        "config": "full",
        "repoTracePath": manifest.repo_trace_relpath("exp-1", "run-1"),
        "traceSha256": hashlib.sha256(b'{"seq":1}\n').hexdigest(),
        "inputFileSha256": hashes,
        "contaminated": False,
    }
    params = manifest.default_params(p7_enabled=True, max_turns=24, total_timeout_ms=300000)
    document = manifest.build_manifest(
        experiment_id="exp-1",
        params=params,
        runs=[run_entry],
        git_sha="a" * 40,
        created_at=1234567890,
    )
    return document, tmp_path


def test_manifest_exact_keys_and_no_local_paths(tmp_path: Path) -> None:
    document, _ = _sample_manifest(tmp_path)
    assert set(document.keys()) == set(manifest.MANIFEST_KEYS)
    assert len(document) == 9
    assert set(document["params"].keys()) == set(manifest.PARAMS_KEYS)
    assert len(document["params"]) == 12
    assert set(document["runs"][0].keys()) == set(manifest.RUN_ENTRY_KEYS)
    assert len(document["runs"][0]) == 8
    serialized = json.dumps(document)
    assert "localRawTracePath" not in serialized
    assert "local-manifest-index" not in serialized
    assert FAKE_KEY not in serialized
    assert document["validRepeats"] == {"case-test": 1}
    assert document["p8CompletionGateDisabled"] is True
    assert document["model"] == "deepseek/deepseek-flash"

    contaminated_runs = [dict(document["runs"][0], contaminated=True)]
    contaminated_doc = manifest.build_manifest(
        experiment_id="exp-1",
        params=document["params"],
        runs=contaminated_runs,
        git_sha="a" * 40,
        created_at=1234567890,
    )
    assert contaminated_doc["validRepeats"] == {"case-test": 0}

    with_local = json.loads(json.dumps(document))
    with_local["runs"][0]["localRawTracePath"] = "C:/tmp/raw.jsonl"
    with pytest.raises(manifest.ManifestError):
        manifest.validate_manifest(with_local)
    extra_top = json.loads(json.dumps(document))
    extra_top["extra"] = True
    with pytest.raises(manifest.ManifestError):
        manifest.validate_manifest(extra_top)
    missing_run_key = json.loads(json.dumps(document))
    del missing_run_key["runs"][0]["traceSha256"]
    with pytest.raises(manifest.ManifestError):
        manifest.validate_manifest(missing_run_key)

    git_sha = manifest.git_head_sha(REPO_ROOT)
    assert re.fullmatch(r"[0-9a-f]{40}", git_sha)


def test_public_manifest_refuses_overwrite_and_secret_values(tmp_path: Path) -> None:
    document, _ = _sample_manifest(tmp_path)
    manifest_path = tmp_path / "repo" / "artifacts" / "manifests" / "exp-1.json"
    written = manifest.write_public_manifest(manifest_path, document, forbidden_values=(FAKE_KEY,))
    assert Path(written) == manifest_path
    text = manifest_path.read_text(encoding="utf-8")
    assert json.loads(text) == document
    assert "localRawTracePath" not in text
    assert FAKE_KEY not in text
    with pytest.raises(FileExistsError):
        manifest.write_public_manifest(manifest_path, document)

    blocked_path = tmp_path / "repo" / "artifacts" / "manifests" / "exp-secret.json"
    with pytest.raises(manifest.SecretLeakError):
        manifest.write_public_manifest(blocked_path, document, forbidden_values=("exp-1",))
    assert not blocked_path.exists()


def test_local_manifest_index_merges_by_run_id(tmp_path: Path) -> None:
    index_path = tmp_path / ".trace" / "local-manifest-index.json"
    first = {
        "runId": "run-1",
        "localRawTracePath": "C:/work/raw-1.jsonl",
        "repoTracePath": "artifacts/traces/exp-1/run-1.jsonl",
        "traceSha256": "1" * 64,
        "createdAt": 111,
        "policyAuditLocalPath": "C:/work/audit-1.jsonl",
    }
    second = {
        "runId": "run-2",
        "localRawTracePath": "C:/work/raw-2.jsonl",
        "repoTracePath": "artifacts/traces/exp-1/run-2.jsonl",
        "traceSha256": "2" * 64,
        "createdAt": 222,
    }
    manifest.update_local_manifest_index(index_path, [first])
    manifest.update_local_manifest_index(index_path, [second])
    stored = json.loads(index_path.read_text(encoding="utf-8"))
    assert set(stored.keys()) == {"run-1", "run-2"}
    for run_id in ("run-1", "run-2"):
        assert set(manifest.LOCAL_INDEX_REQUIRED_KEYS).issubset(stored[run_id].keys())
        assert stored[run_id]["runId"] == run_id
    assert stored["run-1"]["policyAuditLocalPath"] == "C:/work/audit-1.jsonl"

    with pytest.raises(manifest.ManifestError):
        manifest.update_local_manifest_index(
            index_path,
            [{"runId": "run-3", "localRawTracePath": "x", "repoTracePath": "y"}],
        )


def test_publish_repo_trace_scans_secrets_size_and_hashes(tmp_path: Path) -> None:
    source = tmp_path / "raw.jsonl"
    data = b'{"seq":1}\n'
    source.write_bytes(data)
    destination = tmp_path / "repo" / "artifacts" / "traces" / "exp-1" / "run-1.jsonl"
    digest = manifest.publish_repo_trace(source, destination, forbidden_values=(FAKE_KEY, "token-value"))
    assert digest == hashlib.sha256(data).hexdigest()
    assert destination.read_bytes() == data
    assert manifest.sha256_file(destination) == digest
    # Idempotent re-publish of identical content is accepted; different content is refused.
    assert manifest.publish_repo_trace(source, destination) == digest
    source.write_bytes(b'{"seq":2}\n')
    with pytest.raises(manifest.TracePublishError):
        manifest.publish_repo_trace(source, destination)

    for secret in (FAKE_KEY, "secret-case-token"):
        bad = tmp_path / f"bad-{secret[:5]}.jsonl"
        bad.write_text('{"x":"' + secret + '"}\n', encoding="utf-8")
        bad_destination = tmp_path / "public" / f"{secret[:5]}.jsonl"
        with pytest.raises(manifest.SecretLeakError):
            manifest.publish_repo_trace(bad, bad_destination, forbidden_values=(secret,))
        assert not bad_destination.exists()

    oversized = tmp_path / "oversized.jsonl"
    oversized.write_bytes(b"x" * (manifest.MAX_REPO_TRACE_BYTES + 1))
    oversized_destination = tmp_path / "public" / "oversized.jsonl"
    with pytest.raises(manifest.TracePublishError):
        manifest.publish_repo_trace(oversized, oversized_destination)
    assert not oversized_destination.exists()


def _sample_published_report() -> dict[str, Any]:
    return {
        "schemaVersion": 1,
        "runId": "run-1",
        "caseId": "case-test",
        "config": "full",
        "repeatIndex": 0,
        "extractionStatus": "ok",
        "terminationReason": "completed",
        "exitCode": 0,
        "turnCount": 4,
        "latencyMsWall": 1234,
        "usageTotals": {"input": 100, "output": 10, "cacheRead": 20, "cacheWrite": 5},
        "auditSummary": {
            "totalLines": 2,
            "blockedCount": 0,
            "reasonCodeCounts": {"allowed": 2},
            "contaminationReasonCounts": {},
            "contaminated": False,
        },
        "report": {
            "schemaVersion": 1,
            "caseId": "case-test",
            "candidates": [
                {
                    "module": "mod-a",
                    "causeCode": "CAUSE_A",
                    "confidence": "confirmed",
                    "evidenceRefs": [],
                }
            ],
        },
    }


def test_publish_repo_report_scans_secrets_paths_and_is_idempotent(tmp_path: Path) -> None:
    destination = tmp_path / "repo" / "artifacts" / "reports" / "exp-1" / "run-1.json"
    report = _sample_published_report()
    digest = manifest.publish_repo_report(destination, report, forbidden_values=(FAKE_KEY, "token-value"))
    assert digest == manifest.sha256_file(destination)
    assert json.loads(destination.read_text(encoding="utf-8")) == report
    # Re-publishing identical content is accepted; different content is refused.
    assert manifest.publish_repo_report(destination, report) == digest
    changed = json.loads(json.dumps(report))
    changed["turnCount"] = 5
    with pytest.raises(manifest.TracePublishError):
        manifest.publish_repo_report(destination, changed)

    with_secret = json.loads(json.dumps(report))
    with_secret["report"]["candidates"][0]["summary"] = f"leaked {FAKE_KEY}"
    secret_destination = tmp_path / "public" / "secret.json"
    with pytest.raises(manifest.SecretLeakError):
        manifest.publish_repo_report(secret_destination, with_secret, forbidden_values=(FAKE_KEY,))
    assert not secret_destination.exists()

    with_local_path = json.loads(json.dumps(report))
    with_local_path["report"]["candidates"][0]["summary"] = r"see C:\Users\someone\case\app.log"
    with pytest.raises(manifest.LocalPathLeakError):
        manifest.publish_repo_report(tmp_path / "public" / "local-path.json", with_local_path)

    with_private_field = json.loads(json.dumps(report))
    with_private_field["localRawTracePath"] = "x"
    with pytest.raises(manifest.ManifestError):
        manifest.publish_repo_report(tmp_path / "public" / "extra.json", with_private_field)


def test_checkpoint_reuse_requires_published_report_file_and_hash(tmp_path: Path) -> None:
    experiment_id = "exp-resume"
    run_id = f"{experiment_id}-case-test-r0"
    repo = tmp_path / "repo"
    fixtures_root = _make_fixtures(tmp_path, "case-test")
    source_trace = tmp_path / "raw.jsonl"
    source_trace.write_text('{"seq":1}\n', encoding="utf-8")
    trace_sha = manifest.publish_repo_trace(
        source_trace,
        repo / "artifacts" / "traces" / experiment_id / f"{run_id}.jsonl",
    )
    report = _sample_published_report()
    report["runId"] = run_id
    report_sha = manifest.publish_repo_report(
        repo / "artifacts" / "reports" / experiment_id / f"{run_id}.json",
        report,
    )
    hashes = manifest.compute_input_file_sha256(fixtures_root / "case-test")
    run_entry = {
        "runId": run_id,
        "caseId": "case-test",
        "repeatIndex": 0,
        "config": "full",
        "repoTracePath": manifest.repo_trace_relpath(experiment_id, run_id),
        "traceSha256": trace_sha,
        "inputFileSha256": hashes,
        "contaminated": False,
    }
    result_row = scorer_row(run_id)
    params = manifest.default_params(p7_enabled=True, max_turns=4, total_timeout_ms=10000)
    checkpoint = {
        "schemaVersion": 1,
        "experimentId": experiment_id,
        "config": "full",
        "params": params,
        "cases": ["case-test"],
        "repeats": 1,
        "runs": [
            {
                "runId": run_id,
                "caseId": "case-test",
                "repeatIndex": 0,
                "createdAt": 123,
                "runEntry": run_entry,
                "resultRow": result_row,
                "reportPath": manifest.repo_report_relpath(experiment_id, run_id),
                "reportSha256": report_sha,
            }
        ],
    }
    checkpoint_path = run_eval.checkpoint_path(repo, experiment_id)
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")

    loaded = run_eval._load_checkpoint(
        repo_root=repo,
        experiment_id=experiment_id,
        config="full",
        params=params,
        cases=["case-test"],
        repeats=1,
    )
    assert list(loaded.keys()) == [run_id]

    report_path = repo / "artifacts" / "reports" / experiment_id / f"{run_id}.json"
    report_path.unlink()
    with pytest.raises(ValueError, match="published report missing"):
        run_eval._load_checkpoint(
            repo_root=repo,
            experiment_id=experiment_id,
            config="full",
            params=params,
            cases=["case-test"],
            repeats=1,
        )

    tampered = dict(report)
    tampered["turnCount"] = 99
    manifest.publish_repo_report(report_path, tampered)
    with pytest.raises(ValueError, match="published report hash mismatch"):
        run_eval._load_checkpoint(
            repo_root=repo,
            experiment_id=experiment_id,
            config="full",
            params=params,
            cases=["case-test"],
            repeats=1,
        )


def scorer_row(run_id: str) -> dict[str, object]:
    return dict(
        scorer.build_result_row(
            run_id=run_id,
            case_id="case-test",
            config="full",
            repeat_index=0,
            top1_hit=1,
            top3_hit=1,
            evidence_verified_rate=0.0,
            input_tokens=125,
            output_tokens=10,
            latency_ms=1234,
            contaminated=False,
        )
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=eval-test",
            "-c",
            "user.email=eval-test@example.com",
            "commit",
            "--allow-empty",
            "-m",
            "init",
            "-q",
        ],
        cwd=str(repo),
        check=True,
        capture_output=True,
    )


def test_run_eval_end_to_end_with_fake_pi_and_service(
    tmp_path: Path, fakes: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_PI_MODE", "normal")
    monkeypatch.setenv("FAKE_PI_CASE_ID", "case-test")
    monkeypatch.setenv("INCIDENT_GROUND_TRUTH_DIR", FAKE_ANSWER_DIR)
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    fixtures_root = _make_fixtures(tmp_path, "case-test")
    ground_truth_dir = tmp_path / "private-answers"
    ground_truth_dir.mkdir(parents=True)
    (ground_truth_dir / "case-test.json").write_text(
        json.dumps(
            {
                "caseId": "case-test",
                "grading": {
                    "moduleMatch": ["mod-a"],
                    "acceptableCauseCodes": ["CAUSE_A"],
                    "keyEvidence": [],
                },
            }
        ),
        encoding="utf-8",
    )
    result = run_eval.run_experiment(
        experiment_id="exp-fake",
        config="full",
        cases=["case-test"],
        repeats=1,
        max_turns=4,
        total_timeout_ms=10000,
        ground_truth_dir=ground_truth_dir,
        fixtures_root=fixtures_root,
        repo_root=repo,
        work_root=tmp_path / "work",
        node_exe=Path(sys.executable),
        cli_js=fakes["pi"],
        api_key=FAKE_KEY,
        git_bash=str(fakes["service"]),
        service_command_factory=_service_factory(fakes["service"]),
        service_cwd=tmp_path,
    )
    assert result["manifestPath"] == "artifacts/manifests/exp-fake.json"
    assert result["resultsPath"] == "artifacts/results/exp-fake/results.jsonl"
    summary = result["summary"]
    assert summary["totalRuns"] == 1
    assert summary["invalidRuns"] == 0
    assert summary["validRuns"] == 1
    assert summary["byConfig"]["full"]["macro"]["meanTop1Hit"] == 1.0
    assert summary["byConfig"]["full"]["macro"]["meanTop3Hit"] == 1.0
    assert summary["byConfig"]["full"]["macro"]["meanEvidenceVerifiedRate"] == 0.0

    manifest_file = repo / "artifacts" / "manifests" / "exp-fake.json"
    manifest_text = manifest_file.read_text(encoding="utf-8")
    manifest_doc = json.loads(manifest_text)
    manifest.validate_manifest(manifest_doc)
    assert manifest_doc["gitSha"] == manifest.git_head_sha(repo)
    assert manifest_doc["params"]["p7Enabled"] is True
    assert manifest_doc["p8CompletionGateDisabled"] is True
    assert "localRawTracePath" not in manifest_text
    assert FAKE_KEY not in manifest_text
    assert len(manifest_doc["runs"]) == 1
    run_entry = manifest_doc["runs"][0]
    assert run_entry["caseId"] == "case-test"
    assert run_entry["contaminated"] is False
    assert run_entry["config"] == "full"
    trace_file = repo.joinpath(*run_entry["repoTracePath"].split("/"))
    assert trace_file.is_file()
    assert manifest.sha256_file(trace_file) == run_entry["traceSha256"]
    assert FAKE_KEY not in trace_file.read_text(encoding="utf-8")

    results_file = repo / "artifacts" / "results" / "exp-fake" / "results.jsonl"
    lines = [line for line in results_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert set(row.keys()) == {
        "runId",
        "caseId",
        "config",
        "repeatIndex",
        "top1Hit",
        "top3Hit",
        "evidenceVerifiedRate",
        "inputTokens",
        "outputTokens",
        "latencyMs",
        "contaminated",
    }
    assert row["top1Hit"] == 1
    assert row["top3Hit"] == 1
    assert row["evidenceVerifiedRate"] == 0.0
    assert row["inputTokens"] == 125
    assert row["outputTokens"] == 10
    assert row["contaminated"] is False
    assert FAKE_KEY not in results_file.read_text(encoding="utf-8")

    run_id = row["runId"]
    report_file = repo / "artifacts" / "reports" / "exp-fake" / f"{run_id}.json"
    assert report_file.is_file()
    report_doc = json.loads(report_file.read_text(encoding="utf-8"))
    manifest.validate_published_report(report_doc)
    assert set(report_doc.keys()) == set(manifest.PUBLISHED_REPORT_KEYS)
    assert report_doc["schemaVersion"] == 1
    assert report_doc["runId"] == run_id
    assert report_doc["caseId"] == "case-test"
    assert report_doc["config"] == "full"
    assert report_doc["repeatIndex"] == 0
    assert report_doc["extractionStatus"] == "ok"
    assert report_doc["terminationReason"] == "completed"
    assert report_doc["exitCode"] == 0
    assert report_doc["turnCount"] == 1
    assert report_doc["latencyMsWall"] == row["latencyMs"]
    assert report_doc["usageTotals"] == {"input": 100, "output": 10, "cacheRead": 20, "cacheWrite": 5}
    assert (
        report_doc["usageTotals"]["input"]
        + report_doc["usageTotals"]["cacheRead"]
        + report_doc["usageTotals"]["cacheWrite"]
        == row["inputTokens"]
    )
    assert report_doc["usageTotals"]["output"] == row["outputTokens"]
    assert report_doc["auditSummary"]["contaminated"] is False
    assert report_doc["auditSummary"]["contaminated"] == row["contaminated"]
    assert report_doc["report"]["caseId"] == "case-test"
    assert report_doc["report"]["candidates"][0]["causeCode"] == "CAUSE_A"
    report_text = report_file.read_text(encoding="utf-8")
    assert FAKE_KEY not in report_text
    assert str(ground_truth_dir) not in report_text

    local_index = json.loads((repo / ".trace" / "local-manifest-index.json").read_text(encoding="utf-8"))
    assert run_id in local_index
    assert set(manifest.LOCAL_INDEX_REQUIRED_KEYS).issubset(local_index[run_id].keys())
    assert Path(local_index[run_id]["localRawTracePath"]).is_file()
    checkpoint_text = (repo / ".trace" / "batch-state-exp-fake.json").read_text(encoding="utf-8")
    assert FAKE_KEY not in checkpoint_text
    assert "caseToken" not in checkpoint_text
    checkpoint = json.loads(checkpoint_text)
    checkpoint_record = checkpoint["runs"][0]
    assert checkpoint_record["reportPath"] == manifest.repo_report_relpath("exp-fake", run_id)
    assert checkpoint_record["reportSha256"] == manifest.sha256_file(report_file)

    with pytest.raises(FileExistsError):
        run_eval.run_experiment(
            experiment_id="exp-fake",
            config="full",
            cases=["case-test"],
            repeats=1,
            max_turns=4,
            total_timeout_ms=10000,
            ground_truth_dir=ground_truth_dir,
            fixtures_root=fixtures_root,
            repo_root=repo,
            work_root=tmp_path / "work",
            node_exe=Path(sys.executable),
            cli_js=fakes["pi"],
            api_key=FAKE_KEY,
            git_bash=str(fakes["service"]),
            service_command_factory=_service_factory(fakes["service"]),
            service_cwd=tmp_path,
        )


def test_no_hardcoded_user_profile_paths_and_auto_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wrapper and smoke scripts must not hardcode a machine user-profile path; env/explicit overrides win."""
    runner_text = (EVAL_DIR / "runner.py").read_text(encoding="utf-8")
    assert "C:/Users/" not in runner_text
    assert "C:\\\\Users\\\\" not in runner_text

    scripts_dir = REPO_ROOT / "tools" / "incident-agent" / "scripts"
    for name in ("run-p1-smoke.mjs", "run-p2-smoke.mjs", "run-p3b-smoke.mjs", "run-p7-smoke.mjs"):
        text = (scripts_dir / name).read_text(encoding="utf-8")
        assert "C:/Users/" not in text
        assert "C:\\\\Users\\\\" not in text

    custom_node = tmp_path / "node.exe"
    custom_cli = tmp_path / "cli.js"
    custom_node.write_text("fake", encoding="utf-8")
    custom_cli.write_text("fake", encoding="utf-8")

    monkeypatch.setenv("INCIDENT_NODE_EXE", str(custom_node))
    monkeypatch.setenv("INCIDENT_CLI_JS", str(custom_cli))
    assert runner.resolve_node_exe() == custom_node
    assert runner.resolve_cli_js() == custom_cli

    explicit_node = tmp_path / "explicit-node.exe"
    assert runner.resolve_node_exe(explicit_node) == explicit_node
    missing = Path("Z:/missing-node-custom-dir/node.exe")
    assert runner.resolve_node_exe(missing) == missing
    assert not missing.is_file()
