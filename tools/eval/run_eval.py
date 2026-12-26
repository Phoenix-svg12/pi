"""P4 experiment driver: run isolated pi evaluations, score offline, and emit artifacts."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

EVAL_DIR = Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import manifest  # noqa: E402
import report_extract  # noqa: E402
import runner  # noqa: E402
import scorer  # noqa: E402
import summarize_results  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURES_ROOT = REPO_ROOT / "fixtures" / "incidents"
DEFAULT_CASES = ("case-01", "case-02", "case-big")
DEFAULT_REPEATS = 3
DEFAULT_MAX_TURNS = 24
DEFAULT_TOTAL_TIMEOUT_MS = 300_000
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
CONFIG_LABELS = ("full", "p7_off")


def parse_cases(raw_values: Sequence[str] | None) -> list[str]:
    if not raw_values:
        return list(DEFAULT_CASES)
    combined: list[str] = []
    for value in raw_values:
        for part in value.split(","):
            name = part.strip()
            if name and name not in combined:
                combined.append(name)
    if not combined:
        raise ValueError("--case must name at least one case")
    for name in combined:
        if not IDENTIFIER_RE.match(name) or name in (".", ".."):
            raise ValueError(f"invalid case id: {name}")
    return combined


def checkpoint_path(repo_root: Path | str, experiment_id: str) -> Path:
    return Path(repo_root) / ".trace" / f"batch-state-{experiment_id}.json"


def local_manifest_index_path(repo_root: Path | str) -> Path:
    return Path(repo_root) / ".trace" / "local-manifest-index.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run P4 Golden Corpus evaluation batches.")
    parser.add_argument("--experiment-id", required=True)
    parser.add_argument("--config", choices=CONFIG_LABELS, default="full")
    parser.add_argument(
        "--case",
        action="append",
        dest="case_values",
        metavar="CASE",
        help="Case id (repeatable or comma-separated); default case-01,case-02,case-big",
    )
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--max-turns", type=int, default=DEFAULT_MAX_TURNS)
    parser.add_argument("--total-timeout-ms", type=int, default=DEFAULT_TOTAL_TIMEOUT_MS)
    parser.add_argument(
        "--ground-truth-dir",
        default=os.environ.get("INCIDENT_GROUND_TRUTH_DIR"),
        help="Private answer directory outside the repository (or set INCIDENT_GROUND_TRUTH_DIR)",
    )
    parser.add_argument(
        "--node-exe",
        default=None,
        help="node executable path (or set INCIDENT_NODE_EXE; otherwise auto-resolved from pi/PATH)",
    )
    parser.add_argument(
        "--cli-js",
        default=None,
        help="pi dist/bundle/cli.js path (or set INCIDENT_CLI_JS; otherwise auto-resolved)",
    )
    parser.add_argument(
        "--work-root",
        default=os.environ.get("INCIDENT_EVAL_WORK_ROOT")
        or str(Path(tempfile.gettempdir()) / "incident-eval-work"),
    )
    parser.add_argument("--fixtures-root", default=str(DEFAULT_FIXTURES_ROOT))
    parser.add_argument("--keep-workdirs", action="store_true")
    return parser


def _atomic_write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = f".{path.name}.tmp-{os.getpid()}"
    temp_path = path.with_name(temp_name)
    try:
        with temp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


def _load_checkpoint(
    *,
    repo_root: Path,
    experiment_id: str,
    config: str,
    params: Mapping[str, object],
    cases: Sequence[str],
    repeats: int,
) -> dict[str, dict[str, object]]:
    path = checkpoint_path(repo_root, experiment_id)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("checkpoint is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("checkpoint root must be an object")
    if data.get("schemaVersion") != 1 or data.get("experimentId") != experiment_id:
        raise ValueError("checkpoint identity mismatch; use a new --experiment-id")
    if data.get("config") != config:
        raise ValueError("checkpoint config mismatch; use a new --experiment-id")
    if data.get("params") != dict(params):
        raise ValueError("checkpoint params mismatch; use a new --experiment-id")
    if data.get("cases") != list(cases) or data.get("repeats") != repeats:
        raise ValueError("checkpoint cases/repeats mismatch; use a new --experiment-id")
    raw_runs = data.get("runs")
    if not isinstance(raw_runs, list):
        raise ValueError("checkpoint runs must be a list")
    existing: dict[str, dict[str, object]] = {}
    for record in raw_runs:
        if not isinstance(record, dict):
            raise ValueError("checkpoint run record must be an object")
        run_id = record.get("runId")
        if not isinstance(run_id, str) or not runner.IDENTIFIER_RE.match(run_id):
            raise ValueError("checkpoint run record has invalid runId")
        run_entry = manifest.validate_run_entry(record.get("runEntry"), experiment_id)
        result_row = scorer.validate_result_row(record.get("resultRow"))
        if (
            run_entry["runId"] != run_id
            or result_row["runId"] != run_id
            or run_entry["caseId"] != result_row["caseId"]
            or run_entry["repeatIndex"] != result_row["repeatIndex"]
            or run_entry["config"] != result_row["config"]
            or run_entry["contaminated"] != result_row["contaminated"]
        ):
            raise ValueError("checkpoint run entry/result row mismatch")
        if run_entry["caseId"] not in cases:
            raise ValueError("checkpoint references an unrequested case")
        if int(run_entry["repeatIndex"]) < 0 or int(run_entry["repeatIndex"]) >= repeats:
            raise ValueError("checkpoint references an unrequested repeatIndex")
        report_rel = record.get("reportPath")
        if report_rel != manifest.repo_report_relpath(experiment_id, run_id):
            raise ValueError("checkpoint reportPath mismatch")
        report_sha = record.get("reportSha256")
        if not isinstance(report_sha, str) or not manifest.SHA256_RE.match(report_sha):
            raise ValueError("checkpoint reportSha256 must be 64 lowercase hex")
        trace_file = repo_root.joinpath(*str(run_entry["repoTracePath"]).split("/"))
        if not trace_file.is_file():
            # A crash after checkpointing but before trace publication (or manual cleanup): rerun.
            continue
        if manifest.sha256_file(trace_file) != run_entry["traceSha256"]:
            raise ValueError(f"published trace hash mismatch for {run_id}")
        report_file = repo_root.joinpath(*str(report_rel).split("/"))
        if not report_file.is_file():
            raise ValueError(f"published report missing for {run_id}")
        if manifest.sha256_file(report_file) != report_sha:
            raise ValueError(f"published report hash mismatch for {run_id}")
        existing[run_id] = record
    return existing


def _build_published_report(
    *,
    run_id: str,
    case_id: str,
    config: str,
    repeat_index: int,
    extraction_status: str,
    extracted_report: object,
    outcome: runner.RunOutcome,
    stdout_text: str,
    audit_text: str,
    contaminated: bool,
) -> dict[str, object]:
    audit_summary = scorer.summarize_audit(audit_text)
    if audit_summary["contaminated"] is not contaminated:
        raise RuntimeError(f"audit contamination summary mismatch for {run_id}")
    artifact: dict[str, object] = {
        "schemaVersion": 1,
        "runId": run_id,
        "caseId": case_id,
        "config": config,
        "repeatIndex": repeat_index,
        "extractionStatus": extraction_status,
        "terminationReason": outcome.termination_reason,
        "exitCode": outcome.exit_code,
        "turnCount": outcome.turn_count,
        "latencyMsWall": outcome.latency_ms,
        "usageTotals": scorer.compute_usage_totals(stdout_text),
        "auditSummary": audit_summary,
        "report": extracted_report if extraction_status == "ok" else None,
    }
    manifest.validate_published_report(artifact)
    return artifact


def _write_results_jsonl(path: Path, rows: Sequence[Mapping[str, object]]) -> None:
    lines: list[str] = []
    for row in rows:
        validated = scorer.validate_result_row(row)
        lines.append(json.dumps(dict(validated), ensure_ascii=False))
    content = "\n".join(lines) + ("\n" if lines else "")
    if path.exists():
        if path.read_text(encoding="utf-8") == content:
            return
        raise FileExistsError(
            f"results file already exists with different content: {path}; use a new --experiment-id"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


def run_experiment(
    *,
    experiment_id: str,
    config: str,
    cases: Sequence[str],
    repeats: int,
    max_turns: int,
    total_timeout_ms: int,
    ground_truth_dir: Path | str,
    fixtures_root: Path | str = DEFAULT_FIXTURES_ROOT,
    repo_root: Path | str = REPO_ROOT,
    work_root: Path | str,
    node_exe: Path | str | None = None,
    cli_js: Path | str | None = None,
    keep_workdirs: bool = False,
    api_key: str | None = None,
    git_bash: str | None = None,
    service_command_factory: Callable[[Path, int], list[str]] | None = None,
    service_cwd: Path | str | None = None,
    service_start_timeout_s: float = runner.DEFAULT_SERVICE_START_TIMEOUT_S,
    service_start_attempts: int = runner.DEFAULT_SERVICE_START_ATTEMPTS,
) -> dict[str, object]:
    """Run all configured repetitions, publish traces/results, and write the immutable manifest."""
    manifest.validate_experiment_id(experiment_id)
    if config not in CONFIG_LABELS:
        raise ValueError(f"config must be one of {CONFIG_LABELS}")
    if not isinstance(repeats, int) or isinstance(repeats, bool) or repeats < 1:
        raise ValueError("repeats must be a positive integer")
    if not isinstance(max_turns, int) or isinstance(max_turns, bool) or max_turns < 1:
        raise ValueError("max_turns must be a positive integer")
    if not isinstance(total_timeout_ms, int) or isinstance(total_timeout_ms, bool) or total_timeout_ms < 1:
        raise ValueError("total_timeout_ms must be a positive integer")
    case_list = list(cases)
    if not case_list:
        raise ValueError("at least one case is required")
    if len(set(case_list)) != len(case_list):
        raise ValueError("duplicate case ids are not allowed")
    for case_id in case_list:
        if not isinstance(case_id, str) or not IDENTIFIER_RE.match(case_id) or case_id in (".", ".."):
            raise ValueError(f"invalid case id: {case_id}")

    repo_root_path = Path(repo_root)
    fixtures_root_path = Path(fixtures_root)
    ground_truth_path = Path(ground_truth_dir)
    resolved_node = runner.resolve_node_exe(node_exe)
    resolved_cli = runner.resolve_cli_js(cli_js)
    if resolved_node is None or not resolved_node.is_file():
        raise RuntimeError("node executable not resolved; pass --node-exe or set INCIDENT_NODE_EXE")
    if resolved_cli is None or not resolved_cli.is_file():
        raise RuntimeError("pi cli.js not resolved; pass --cli-js or set INCIDENT_CLI_JS")
    node_path = resolved_node
    cli_path = resolved_cli
    resolved_git_bash = git_bash if git_bash is not None else runner.resolve_git_bash()
    if not resolved_git_bash or not Path(resolved_git_bash).is_file():
        raise RuntimeError("Git Bash not found; preflight cannot set shell.verified=true")

    input_hashes: dict[str, dict[str, str]] = {}
    for case_id in case_list:
        input_hashes[case_id] = manifest.compute_input_file_sha256(fixtures_root_path / case_id)
        scorer.load_ground_truth(ground_truth_path, case_id, repo_root=repo_root_path)

    manifest_file = repo_root_path / "artifacts" / "manifests" / f"{experiment_id}.json"
    if manifest_file.exists():
        raise FileExistsError(
            f"public manifest already exists: {manifest_file}; use a new --experiment-id"
        )

    params = manifest.default_params(
        p7_enabled=(config == "full"),
        max_turns=max_turns,
        total_timeout_ms=total_timeout_ms,
    )
    resolved_key = api_key if api_key is not None else runner.read_deepseek_api_key()
    if not isinstance(resolved_key, str) or not resolved_key:
        raise RuntimeError("DEEPSEEK_API_KEY is empty")

    existing = _load_checkpoint(
        repo_root=repo_root_path,
        experiment_id=experiment_id,
        config=config,
        params=params,
        cases=case_list,
        repeats=repeats,
    )
    records_by_run: dict[str, dict[str, object]] = dict(existing)
    seen_case_tokens: list[str] = []
    checkpoint_file = checkpoint_path(repo_root_path, experiment_id)
    index_file = local_manifest_index_path(repo_root_path)
    work_root_path = Path(work_root)

    for case_id in case_list:
        for repeat_index in range(repeats):
            run_id = f"{experiment_id}-{case_id}-r{repeat_index}"
            if not runner.IDENTIFIER_RE.match(run_id):
                raise ValueError(f"generated invalid runId: {run_id}")
            if run_id in records_by_run:
                print(f"[eval] reusing completed run {run_id}", file=sys.stderr, flush=True)
                continue
            options = runner.RunOptions(
                experiment_id=experiment_id,
                run_id=run_id,
                case_id=case_id,
                fixtures_root=fixtures_root_path,
                repo_root=repo_root_path,
                work_root=work_root_path,
                node_exe=node_path,
                cli_js=cli_path,
                api_key=resolved_key,
                python_exe=Path(sys.executable),
                p7_enabled=(config == "full"),
                max_turns=max_turns,
                total_timeout_ms=total_timeout_ms,
                keep_workdirs=keep_workdirs,
                shell_verified=True,
                git_bash_path=resolved_git_bash,
                service_start_timeout_s=service_start_timeout_s,
                service_start_attempts=service_start_attempts,
                service_command_factory=service_command_factory,
                service_cwd=Path(service_cwd) if service_cwd is not None else None,
            )
            outcome = runner.run_once(options)
            seen_case_tokens.append(outcome.case_token)
            stdout_text = Path(outcome.pi_stdout_path).read_text(
                encoding="utf-8", errors="replace"
            )
            extraction = report_extract.extract_report_from_stdout(stdout_text)
            report = extraction["report"] if extraction["status"] == "ok" else None
            audit_text = Path(outcome.policy_audit_path).read_text(
                encoding="utf-8", errors="replace"
            )
            repo_trace_rel = manifest.repo_trace_relpath(experiment_id, run_id)
            destination = repo_root_path.joinpath(*repo_trace_rel.split("/"))
            trace_sha = manifest.publish_repo_trace(
                outcome.raw_trace_path,
                destination,
                forbidden_values=(resolved_key, outcome.case_token),
            )
            row = scorer.score_run(
                run_id=run_id,
                case_id=case_id,
                config=config,
                repeat_index=repeat_index,
                report=report,
                stdout_jsonl=stdout_text,
                audit_jsonl=audit_text,
                latency_ms=outcome.latency_ms,
                fixtures_root=fixtures_root_path,
                expected_input_sha256=input_hashes[case_id],
                ground_truth_dir=ground_truth_path,
                repo_root=repo_root_path,
            )
            run_entry: dict[str, object] = {
                "runId": run_id,
                "caseId": case_id,
                "repeatIndex": repeat_index,
                "config": config,
                "repoTracePath": repo_trace_rel,
                "traceSha256": trace_sha,
                "inputFileSha256": dict(input_hashes[case_id]),
                "contaminated": row["contaminated"],
            }
            manifest.validate_run_entry(run_entry, experiment_id)
            report_artifact = _build_published_report(
                run_id=run_id,
                case_id=case_id,
                config=config,
                repeat_index=repeat_index,
                extraction_status=str(extraction["status"]),
                extracted_report=extraction["report"],
                outcome=outcome,
                stdout_text=stdout_text,
                audit_text=audit_text,
                contaminated=bool(row["contaminated"]),
            )
            repo_report_rel = manifest.repo_report_relpath(experiment_id, run_id)
            report_destination = repo_root_path.joinpath(*repo_report_rel.split("/"))
            report_sha = manifest.publish_repo_report(
                report_destination,
                report_artifact,
                forbidden_values=(
                    resolved_key,
                    outcome.case_token,
                    str(ground_truth_path),
                    str(ground_truth_path.resolve()),
                ),
            )
            created_at = int(time.time() * 1000)
            local_entry = {
                "runId": run_id,
                "localRawTracePath": str(Path(outcome.raw_trace_path)),
                "repoTracePath": repo_trace_rel,
                "traceSha256": trace_sha,
                "createdAt": created_at,
                "policyAuditLocalPath": str(Path(outcome.policy_audit_path)),
            }
            manifest.update_local_manifest_index(index_file, [local_entry])
            record: dict[str, object] = {
                "runId": run_id,
                "caseId": case_id,
                "repeatIndex": repeat_index,
                "createdAt": created_at,
                "runEntry": run_entry,
                "resultRow": row,
                "reportPath": repo_report_rel,
                "reportSha256": report_sha,
                "localRawTracePath": local_entry["localRawTracePath"],
                "policyAuditLocalPath": local_entry["policyAuditLocalPath"],
            }
            records_by_run[run_id] = record
            checkpoint_doc = {
                "schemaVersion": 1,
                "experimentId": experiment_id,
                "config": config,
                "params": params,
                "cases": case_list,
                "repeats": repeats,
                "runs": list(records_by_run.values()),
            }
            _atomic_write_json(checkpoint_file, checkpoint_doc)
            print(
                f"[eval] completed {run_id} termination={outcome.termination_reason} "
                f"contaminated={row['contaminated']} traceBytes={destination.stat().st_size}",
                file=sys.stderr,
                flush=True,
            )

    ordered_run_ids = [
        f"{experiment_id}-{case_id}-r{repeat_index}"
        for case_id in case_list
        for repeat_index in range(repeats)
    ]
    run_entries: list[dict[str, object]] = []
    result_rows: list[dict[str, object]] = []
    local_entries: list[dict[str, object]] = []
    trace_paths: list[Path] = []
    for run_id in ordered_run_ids:
        record = records_by_run.get(run_id)
        if record is None:
            raise RuntimeError(f"missing completed run: {run_id}")
        run_entry = dict(manifest.validate_run_entry(record["runEntry"], experiment_id))
        result_row = dict(scorer.validate_result_row(record["resultRow"]))
        trace_path = repo_root_path.joinpath(*str(run_entry["repoTracePath"]).split("/"))
        if not trace_path.is_file():
            raise RuntimeError(f"published trace missing for {run_id}")
        if manifest.sha256_file(trace_path) != run_entry["traceSha256"]:
            raise RuntimeError(f"published trace hash mismatch for {run_id}")
        report_rel = record.get("reportPath")
        if report_rel != manifest.repo_report_relpath(experiment_id, run_id):
            raise RuntimeError(f"published report path mismatch for {run_id}")
        report_path = repo_root_path.joinpath(*str(report_rel).split("/"))
        if not report_path.is_file():
            raise RuntimeError(f"published report missing for {run_id}")
        try:
            published_report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"published report unreadable for {run_id}") from exc
        manifest.validate_published_report(published_report)
        if published_report["runId"] != run_id or published_report["caseId"] != run_entry["caseId"]:
            raise RuntimeError(f"published report identity mismatch for {run_id}")
        if manifest.sha256_file(report_path) != record.get("reportSha256"):
            raise RuntimeError(f"published report hash mismatch for {run_id}")
        trace_paths.append(trace_path)
        run_entries.append(run_entry)
        result_rows.append(result_row)
        local_entries.append(
            {
                "runId": run_id,
                "localRawTracePath": str(record["localRawTracePath"]),
                "repoTracePath": run_entry["repoTracePath"],
                "traceSha256": run_entry["traceSha256"],
                "createdAt": record["createdAt"],
                "policyAuditLocalPath": str(record["policyAuditLocalPath"]),
            }
        )

    total_trace_bytes = manifest.validate_total_trace_size(trace_paths)
    results_file = repo_root_path / "artifacts" / "results" / experiment_id / "results.jsonl"
    _write_results_jsonl(results_file, result_rows)
    manifest_doc = manifest.build_manifest(
        experiment_id=experiment_id,
        params=params,
        runs=run_entries,
        repo_root=repo_root_path,
        created_at=int(time.time() * 1000),
    )
    manifest.write_public_manifest(
        manifest_file,
        manifest_doc,
        forbidden_values=(resolved_key, *seen_case_tokens),
    )
    manifest.update_local_manifest_index(index_file, local_entries)
    summary = summarize_results.summarize(result_rows)
    return {
        "experimentId": experiment_id,
        "manifestPath": str(manifest_file.relative_to(repo_root_path)).replace("\\", "/"),
        "resultsPath": str(results_file.relative_to(repo_root_path)).replace("\\", "/"),
        "traceBytes": total_trace_bytes,
        "summary": summary,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.ground_truth_dir:
        parser.error("--ground-truth-dir or INCIDENT_GROUND_TRUTH_DIR is required")
    try:
        cases = parse_cases(args.case_values)
        result = run_experiment(
            experiment_id=args.experiment_id,
            config=args.config,
            cases=cases,
            repeats=args.repeats,
            max_turns=args.max_turns,
            total_timeout_ms=args.total_timeout_ms,
            ground_truth_dir=args.ground_truth_dir,
            fixtures_root=args.fixtures_root,
            repo_root=REPO_ROOT,
            work_root=args.work_root,
            node_exe=args.node_exe,
            cli_js=args.cli_js,
            keep_workdirs=args.keep_workdirs,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"eval error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
