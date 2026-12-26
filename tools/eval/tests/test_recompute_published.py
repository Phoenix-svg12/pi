"""Tests for offline recomputation of published P4 artifacts against frozen reference answers."""

from __future__ import annotations

import json
import sys
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import manifest  # noqa: E402
import recompute_published  # noqa: E402
import scorer  # noqa: E402

CASE_ID = "case-test"
LOG_LINE_2 = "2026-01-01T00:00:01Z ERROR dependency failed"
REFERENCE = {
    "caseId": CASE_ID,
    "grading": {
        "moduleMatch": ["mod-a"],
        "acceptableCauseCodes": ["CAUSE_A"],
        "keyEvidence": [],
    },
}


def _sha256_text(text: str) -> str:
    return scorer.line_sha256(text)


def _build_synthetic_batch(tmp_path: Path) -> dict[str, Path]:
    fixtures_root = tmp_path / "fixtures"
    case_dir = fixtures_root / CASE_ID
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "app.log").write_text(
        "2026-01-01T00:00:00Z INFO service started\n" + LOG_LINE_2 + "\n",
        encoding="utf-8",
    )
    metric_line = json.dumps(
        {"metric": "cpu", "labels": {"host": "a"}, "ts": "2026-01-01T00:00:00Z", "value": 99}
    )
    change_line = json.dumps({"commit": "abc123", "message": "change"})
    (case_dir / "metrics.jsonl").write_text(metric_line + "\n", encoding="utf-8")
    (case_dir / "changes.jsonl").write_text(change_line + "\n", encoding="utf-8")
    hashes = manifest.compute_input_file_sha256(case_dir)

    report = {
        "schemaVersion": 1,
        "caseId": CASE_ID,
        "candidates": [
            {
                "module": "mod-a",
                "causeCode": "CAUSE_A",
                "confidence": "confirmed",
                "summary": "dependency failed",
                "evidenceRefs": [
                    {
                        "kind": "log",
                        "source": "app.log",
                        "locator": {"line": 2},
                        "snippetHash": _sha256_text(LOG_LINE_2),
                        "excerpt": LOG_LINE_2[:20],
                    }
                ],
            }
        ],
    }
    stdout = "\n".join(
        [
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "timestamp": 1,
                        "content": [{"type": "text", "text": "```json\n" + json.dumps(report) + "\n```"}],
                        "usage": {"input": 100, "cacheRead": 20, "cacheWrite": 5, "output": 10},
                    },
                }
            )
        ]
    )
    usage = scorer.compute_usage_totals(stdout)
    reference_dir = tmp_path / "reference"
    reference_dir.mkdir(parents=True, exist_ok=True)
    (reference_dir / f"{CASE_ID}.json").write_text(json.dumps(REFERENCE), encoding="utf-8")
    truth = scorer.read_ground_truth_file(reference_dir / f"{CASE_ID}.json")
    reader = scorer.CaseSourceReader(fixtures_root, CASE_ID, hashes)
    top1_hit, top3_hit = scorer.score_hits(report, truth)
    verified_rate = scorer.evidence_verified_rate(report, reader)

    experiment_id = "exp-synthetic"
    run_id = f"{experiment_id}-{CASE_ID}-r0"
    repo = tmp_path / "repo"
    trace_rel = manifest.repo_trace_relpath(experiment_id, run_id)
    trace_path = repo.joinpath(*trace_rel.split("/"))
    trace_path.parent.mkdir(parents=True, exist_ok=True)
    trace_bytes = b'{"seq":1}\n'
    trace_path.write_bytes(trace_bytes)
    trace_sha = manifest.sha256_bytes(trace_bytes)

    report_artifact = {
        "schemaVersion": 1,
        "runId": run_id,
        "caseId": CASE_ID,
        "config": "full",
        "repeatIndex": 0,
        "extractionStatus": "ok",
        "terminationReason": "completed",
        "exitCode": 0,
        "turnCount": 2,
        "latencyMsWall": 1234,
        "usageTotals": usage,
        "auditSummary": {
            "totalLines": 1,
            "blockedCount": 0,
            "reasonCodeCounts": {"allowed": 1},
            "contaminationReasonCounts": {},
            "contaminated": False,
        },
        "report": report,
    }
    manifest.publish_repo_report(
        repo.joinpath(*manifest.repo_report_relpath(experiment_id, run_id).split("/")),
        report_artifact,
    )
    run_entry = {
        "runId": run_id,
        "caseId": CASE_ID,
        "repeatIndex": 0,
        "config": "full",
        "repoTracePath": trace_rel,
        "traceSha256": trace_sha,
        "inputFileSha256": hashes,
        "contaminated": False,
    }
    params = manifest.default_params(p7_enabled=True, max_turns=24, total_timeout_ms=300000)
    manifest_doc = manifest.build_manifest(
        experiment_id=experiment_id,
        params=params,
        runs=[run_entry],
        git_sha="a" * 40,
        created_at=1234567890,
    )
    manifest.write_public_manifest(
        repo / "artifacts" / "manifests" / f"{experiment_id}.json", manifest_doc
    )
    row = scorer.build_result_row(
        run_id=run_id,
        case_id=CASE_ID,
        config="full",
        repeat_index=0,
        top1_hit=top1_hit,
        top3_hit=top3_hit,
        evidence_verified_rate=float(verified_rate),
        input_tokens=usage["input"] + usage["cacheRead"] + usage["cacheWrite"],
        output_tokens=usage["output"],
        latency_ms=1234,
        contaminated=False,
    )
    results_file = repo / "artifacts" / "results" / experiment_id / "results.jsonl"
    results_file.parent.mkdir(parents=True, exist_ok=True)
    results_file.write_text(json.dumps(row) + "\n", encoding="utf-8")
    return {
        "repo": repo,
        "fixtures_root": fixtures_root,
        "reference_dir": reference_dir,
        "results_file": results_file,
    }


def _run_main(paths: dict[str, Path], capsys) -> tuple[int, str, str]:
    exit_code = recompute_published.main(
        [
            "exp-synthetic",
            "--repo-root",
            str(paths["repo"]),
            "--fixtures-root",
            str(paths["fixtures_root"]),
            "--reference-dir",
            str(paths["reference_dir"]),
        ]
    )
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def test_recompute_published_matches_synthetic_batch(tmp_path: Path, capsys) -> None:
    paths = _build_synthetic_batch(tmp_path)
    exit_code, stdout, stderr = _run_main(paths, capsys)
    assert exit_code == 0, stderr
    payload = json.loads(stdout)
    assert payload["verified"] is True
    assert payload["runsVerified"] == 1
    assert payload["manifestGitSha"] == "a" * 40
    assert payload["top1ModuleMatch"]["matches"] == 1
    assert payload["top1ModuleMatch"]["total"] == 1
    assert payload["top1ModuleMatch"]["byConfig"]["full"]["cases"][CASE_ID]["matches"] == 1
    assert payload["runs"][0]["top1Hit"] == 1
    assert payload["runs"][0]["top3Hit"] == 1
    assert payload["runs"][0]["evidenceVerifiedRate"] == 1.0
    assert payload["runs"][0]["top1ModuleMatch"] == 1
    assert payload["summary"]["byConfig"]["full"]["macro"]["meanTop1Hit"] == 1.0


def test_recompute_published_rejects_tampered_top1_hit(tmp_path: Path, capsys) -> None:
    paths = _build_synthetic_batch(tmp_path)
    results_file = paths["results_file"]
    row = json.loads(results_file.read_text(encoding="utf-8"))
    row["top1Hit"] = 0
    results_file.write_text(json.dumps(row) + "\n", encoding="utf-8")
    exit_code, _stdout, stderr = _run_main(paths, capsys)
    assert exit_code != 0
    assert "top1Hit mismatch" in stderr


def test_recompute_published_rejects_usage_or_report_tampering(tmp_path: Path, capsys) -> None:
    paths = _build_synthetic_batch(tmp_path)
    results_file = paths["results_file"]
    original = results_file.read_text(encoding="utf-8")

    row = json.loads(original)
    row["inputTokens"] = int(row["inputTokens"]) + 1
    results_file.write_text(json.dumps(row) + "\n", encoding="utf-8")
    exit_code, _stdout, stderr = _run_main(paths, capsys)
    assert exit_code != 0
    assert "input token usage mismatch" in stderr

    results_file.write_text(original, encoding="utf-8")
    report_path = paths["repo"] / "artifacts" / "reports" / "exp-synthetic" / "exp-synthetic-case-test-r0.json"
    report_path.unlink()
    exit_code, _stdout, stderr = _run_main(paths, capsys)
    assert exit_code != 0
    assert "missing published report" in stderr
