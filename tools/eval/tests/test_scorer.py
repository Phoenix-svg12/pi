"""Tests for the independent offline scorer formulas and isolation."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

EVAL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import cause_taxonomy  # noqa: E402
import scorer  # noqa: E402

CASE_ID = "case-test"
GROUND_TRUTH = {
    "caseId": CASE_ID,
    "grading": {
        "moduleMatch": ["mod-a"],
        "acceptableCauseCodes": ["CAUSE_A"],
        "keyEvidence": [],
    },
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_case(tmp_path: Path, case_id: str = CASE_ID, *, crlf: bool = False) -> tuple[Path, Path, dict[str, str]]:
    fixtures_root = tmp_path / "fixtures"
    case_dir = fixtures_root / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    log_lines = [
        "2026-01-01T00:00:00Z INFO service started",
        "2026-01-01T00:00:01Z ERROR dependency failed",
        "2026-01-01T00:00:02Z INFO recovered",
    ]
    if crlf:
        (case_dir / "app.log").write_bytes(("\r\n".join(log_lines) + "\r\n").encode("utf-8"))
    else:
        (case_dir / "app.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    metric_line = json.dumps(
        {"metric": "cpu", "labels": {"host": "a"}, "ts": "2026-01-01T00:00:00Z", "value": 99}
    )
    change_line = json.dumps({"commit": "abc123", "message": "change"})
    (case_dir / "metrics.jsonl").write_text(metric_line + "\n", encoding="utf-8")
    (case_dir / "changes.jsonl").write_text(change_line + "\n", encoding="utf-8")
    hashes = scorer.compute_input_file_sha256(case_dir)

    ground_truth_dir = tmp_path / "private-answers"
    ground_truth_dir.mkdir(parents=True, exist_ok=True)
    payload = dict(GROUND_TRUTH)
    payload["caseId"] = case_id
    (ground_truth_dir / f"{case_id}.json").write_text(json.dumps(payload), encoding="utf-8")
    return fixtures_root, ground_truth_dir, hashes


def _reader(tmp_path: Path, **kwargs: bool) -> tuple[scorer.CaseSourceReader, Path, Path, dict[str, str]]:
    fixtures_root, ground_truth_dir, hashes = _make_case(tmp_path, **kwargs)
    reader = scorer.CaseSourceReader(fixtures_root, CASE_ID, hashes)
    return reader, fixtures_root, ground_truth_dir, hashes


def _log_ref(line_number: int, text: str, *, source: str = "app.log", kind: str = "log") -> dict:
    return {
        "kind": kind,
        "source": source,
        "locator": {"line": line_number},
        "snippetHash": _sha256_text(text),
        "excerpt": text[:20],
    }


def _report(*candidates: dict) -> dict:
    return {"schemaVersion": 1, "caseId": CASE_ID, "candidates": list(candidates)}


def _candidate(module: str = "mod-a", cause_code: str = "CAUSE_A", evidence_refs: list | None = None) -> dict:
    return {
        "module": module,
        "causeCode": cause_code,
        "confidence": "confirmed",
        "evidenceRefs": evidence_refs or [],
    }


def test_top1_requires_exact_module_and_cause_code(tmp_path: Path) -> None:
    fixtures_root, ground_truth_dir, _ = _make_case(tmp_path)
    truth = scorer.load_ground_truth(ground_truth_dir, CASE_ID, repo_root=REPO_ROOT)
    assert scorer.score_hits(_report(_candidate()), truth) == (1, 1)
    assert scorer.score_hits(_report(_candidate(module="mod-b")), truth) == (0, 0)
    assert scorer.score_hits(_report(_candidate(cause_code="CAUSE_B")), truth) == (0, 0)
    assert scorer.score_hits(_report(_candidate(module="MOD-A")), truth) == (0, 0)
    assert scorer.score_hits(_report(_candidate(cause_code="cause_a")), truth) == (0, 0)
    assert scorer.score_hits(_report({"module": 123, "causeCode": "CAUSE_A"}), truth) == (0, 0)
    assert scorer.score_hits(_report("not-a-candidate"), truth) == (0, 0)
    assert scorer.score_hits(None, truth) == (0, 0)


def test_top3_only_checks_first_three_candidates(tmp_path: Path) -> None:
    _, ground_truth_dir, _ = _make_case(tmp_path)
    truth = scorer.load_ground_truth(ground_truth_dir, CASE_ID, repo_root=REPO_ROOT)
    miss = _candidate(module="mod-b", cause_code="CAUSE_B")
    hit = _candidate()
    assert scorer.score_hits(_report(miss, hit), truth) == (0, 1)
    assert scorer.score_hits(_report(miss, miss, hit), truth) == (0, 1)
    assert scorer.score_hits(_report(miss, miss, miss, hit), truth) == (0, 0)


def test_evidence_verified_rate_counts_every_ref(tmp_path: Path) -> None:
    reader, _, _, _ = _reader(tmp_path)
    line1 = "2026-01-01T00:00:00Z INFO service started"
    line2 = "2026-01-01T00:00:01Z ERROR dependency failed"
    metric_line = json.dumps(
        {"metric": "cpu", "labels": {"host": "a"}, "ts": "2026-01-01T00:00:00Z", "value": 99}
    )
    metric_ref = {
        "kind": "metric",
        "source": "metrics.jsonl",
        "locator": {
            "line": 1,
            "metric": "cpu",
            "labels": {"host": "a"},
            "ts": "2026-01-01T00:00:00Z",
        },
        "snippetHash": _sha256_text(metric_line),
    }
    change_ref = {
        "kind": "change",
        "source": "changes.jsonl",
        "locator": {"line": 1, "commit": "abc123"},
        "snippetHash": _sha256_text(json.dumps({"commit": "abc123", "message": "change"})),
    }
    bad_refs = [
        _log_ref(99, line1),
        _log_ref(1, line1) | {"snippetHash": "0" * 64},
        _log_ref(1, line1) | {"source": "../x.log"},
        _log_ref(1, line1) | {"source": "E:\\x.log"},
        _log_ref(1, line1) | {"source": ".env"},
        _log_ref(1, line1) | {"kind": "change", "source": "changes.jsonl"},
        {
            "kind": "metric",
            "source": "metrics.jsonl",
            "locator": {
                "line": 1,
                "metric": "cpu",
                "labels": {"host": "b"},
                "ts": "2026-01-01T00:00:00Z",
            },
            "snippetHash": _sha256_text(metric_line),
        },
        {
            "kind": "change",
            "source": "changes.jsonl",
            "locator": {"line": 1, "commit": "other"},
            "snippetHash": _sha256_text(json.dumps({"commit": "abc123", "message": "change"})),
        },
    ]
    for ref in bad_refs:
        assert scorer.verify_evidence_ref(ref, reader)["verified"] is False, ref

    report = _report(
        _candidate(evidence_refs=[_log_ref(2, line2), metric_ref, metric_ref]),
        _candidate(evidence_refs=[change_ref, _log_ref(0, line1)]),
    )
    # 4 valid refs (duplicate metric counted twice) out of 5 total.
    assert scorer.evidence_verified_rate(report, reader) == pytest.approx(0.8)
    assert scorer.evidence_verified_rate(_report(_candidate(evidence_refs=[])), reader) == 0.0
    assert scorer.evidence_verified_rate(None, reader) == 0.0


def test_crlf_file_hash_uses_normalized_lf_line(tmp_path: Path) -> None:
    reader, _, _, _ = _reader(tmp_path, crlf=True)
    line2 = "2026-01-01T00:00:01Z ERROR dependency failed"
    ref = _log_ref(2, line2)
    result = scorer.verify_evidence_ref(ref, reader)
    assert result["sourceAllowed"] is True
    assert result["locationExists"] is True
    assert result["hashMatches"] is True
    assert result["verified"] is True


def test_scorer_does_not_import_runtime_p2_modules() -> None:
    source = (EVAL_DIR / "scorer.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                modules.append(node.module)
    for module in modules:
        assert "diag_service" not in module
        assert module != "evidence"
        assert not module.endswith(".evidence")


def test_ground_truth_dir_inside_repo_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(scorer.GroundTruthPathError):
        scorer.load_ground_truth(REPO_ROOT / "fixtures", "case-01")
    with pytest.raises(scorer.GroundTruthPathError):
        scorer.load_ground_truth(REPO_ROOT, "case-01")
    # A path inside a synthetic repo root is also rejected.
    fake_repo = tmp_path / "repo"
    (fake_repo / "answers").mkdir(parents=True)
    (fake_repo / "answers" / "case-test.json").write_text(json.dumps(GROUND_TRUTH), encoding="utf-8")
    with pytest.raises(scorer.GroundTruthPathError):
        scorer.load_ground_truth(fake_repo / "answers", CASE_ID, repo_root=fake_repo)
    # Outside the synthetic repo root is accepted.
    outside = tmp_path / "outside-answers"
    outside.mkdir()
    (outside / f"{CASE_ID}.json").write_text(json.dumps(GROUND_TRUTH), encoding="utf-8")
    truth = scorer.load_ground_truth(outside, CASE_ID, repo_root=fake_repo)
    assert truth.module_match == frozenset({"mod-a"})


def test_input_hash_mismatch_is_rejected(tmp_path: Path) -> None:
    _, fixtures_root, _, hashes = _reader(tmp_path)
    wrong = dict(hashes)
    wrong["app.log"] = "f" * 64
    with pytest.raises(scorer.InputHashMismatchError):
        scorer.CaseSourceReader(fixtures_root, CASE_ID, wrong)


def test_token_usage_sums_input_cache_read_write_and_dedups() -> None:
    events = [
        json.dumps(
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "timestamp": 111,
                    "usage": {"input": 10, "cacheRead": 5, "cacheWrite": 2, "output": 3},
                },
            }
        ),
        # Duplicate event for the same message timestamp/id must not be double-counted.
        json.dumps(
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "timestamp": 111,
                    "usage": {"input": 10, "cacheRead": 5, "cacheWrite": 2, "output": 3},
                },
            }
        ),
        json.dumps(
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "timestamp": 222,
                    "usage": {"input": 7, "cacheWrite": "bad", "output": 4},
                },
            }
        ),
        json.dumps(
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "usage": {"input": 1, "output": 1},
                },
            }
        ),
        json.dumps(
            {
                "type": "message_end",
                "message": {"role": "user", "timestamp": 333, "usage": {"input": 999, "output": 999}},
            }
        ),
        json.dumps(
            {
                "type": "message_end",
                "message": {"role": "assistant", "timestamp": 444},
            }
        ),
        "not json",
    ]
    input_tokens, output_tokens = scorer.compute_token_usage(events)
    assert input_tokens == 10 + 5 + 2 + 7 + 1
    assert output_tokens == 3 + 4 + 1
    totals = scorer.compute_usage_totals(events)
    assert totals == {"input": 18, "output": 8, "cacheRead": 5, "cacheWrite": 2}
    assert totals["input"] + totals["cacheRead"] + totals["cacheWrite"] == input_tokens
    assert totals["output"] == output_tokens


def test_public_cause_codes_match_typescript_taxonomy_in_order() -> None:
    ts_path = REPO_ROOT / "tools" / "incident-agent" / "src" / "context" / "cause-taxonomy.ts"
    source = ts_path.read_text(encoding="utf-8")
    parsed = re.findall(r'code:\s*"([A-Z_]+)"', source)
    assert len(parsed) == 16
    assert parsed == cause_taxonomy.CAUSE_CODES
    assert len(set(cause_taxonomy.CAUSE_CODES)) == 16


def test_summarize_audit_counts_reason_codes_and_contamination() -> None:
    audit = "\n".join(
        [
            json.dumps({"reasonCode": "allowed", "blocked": False}),
            json.dumps({"reasonCode": "unclassified", "blocked": True}),
            json.dumps({"reasonCode": "allowed", "blocked": False}),
            json.dumps({"reasonCode": "read_outside_root", "blocked": True}),
            json.dumps({"reasonCode": "sensitive_file", "blocked": True}),
            json.dumps({"reasonCode": "read_outside_root", "blocked": True}),
            "malformed line",
            "[]",
        ]
    )
    summary = scorer.summarize_audit(audit)
    assert summary == {
        "totalLines": 6,
        "blockedCount": 4,
        "reasonCodeCounts": {
            "allowed": 2,
            "read_outside_root": 2,
            "sensitive_file": 1,
            "unclassified": 1,
        },
        "contaminationReasonCounts": {"read_outside_root": 2, "sensitive_file": 1},
        "contaminated": True,
    }
    assert scorer.summarize_audit("")["contaminated"] is False
    assert scorer.summarize_audit(None)["totalLines"] == 0


def test_read_ground_truth_file_reads_repo_local_reference_without_policy_check(tmp_path: Path) -> None:
    path = tmp_path / "case-x.json"
    path.write_text(json.dumps(GROUND_TRUTH), encoding="utf-8")
    truth = scorer.read_ground_truth_file(path)
    assert truth.module_match == frozenset({"mod-a"})
    assert truth.acceptable_cause_codes == frozenset({"CAUSE_A"})
    with pytest.raises(scorer.GroundTruthFormatError):
        scorer.read_ground_truth_file(tmp_path / "missing.json")


def test_determine_contaminated_reason_codes() -> None:
    assert scorer.determine_contaminated(None) is False
    assert scorer.determine_contaminated("") is False
    for code in ("read_outside_root", "sensitive_file", "answer_path"):
        line = json.dumps({"toolCallId": "x", "blocked": True, "reasonCode": code})
        assert scorer.determine_contaminated(line) is True, code
    allowed = "\n".join(
        [
            json.dumps({"reasonCode": "allowed"}),
            json.dumps({"reasonCode": "write_outside_scratch"}),
            "malformed line",
        ]
    )
    assert scorer.determine_contaminated(allowed) is False


def test_score_run_builds_exact_11_keys_and_handles_missing_report(tmp_path: Path) -> None:
    fixtures_root, ground_truth_dir, hashes = _make_case(tmp_path)
    line2 = "2026-01-01T00:00:01Z ERROR dependency failed"
    report = _report(_candidate(evidence_refs=[_log_ref(2, line2)]))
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
    audit = json.dumps({"reasonCode": "allowed"})

    row = scorer.score_run(
        run_id="run-1",
        case_id=CASE_ID,
        config="full",
        repeat_index=0,
        report=report,
        stdout_jsonl=stdout,
        audit_jsonl=audit,
        latency_ms=1234,
        fixtures_root=fixtures_root,
        expected_input_sha256=hashes,
        ground_truth_dir=ground_truth_dir,
        repo_root=REPO_ROOT,
    )
    assert tuple(row.keys()) == scorer.RESULT_KEYS
    assert set(row.keys()) == set(scorer.RESULT_KEYS)
    assert row == {
        "runId": "run-1",
        "caseId": CASE_ID,
        "config": "full",
        "repeatIndex": 0,
        "top1Hit": 1,
        "top3Hit": 1,
        "evidenceVerifiedRate": 1.0,
        "inputTokens": 125,
        "outputTokens": 10,
        "latencyMs": 1234,
        "contaminated": False,
    }

    timeout_row = scorer.score_run(
        run_id="run-2",
        case_id=CASE_ID,
        config="full",
        repeat_index=1,
        report=None,
        stdout_jsonl=stdout,
        audit_jsonl=json.dumps({"reasonCode": "read_outside_root", "blocked": True}),
        latency_ms=300000,
        fixtures_root=fixtures_root,
        expected_input_sha256=hashes,
        ground_truth_dir=ground_truth_dir,
        repo_root=REPO_ROOT,
    )
    assert timeout_row["top1Hit"] == 0
    assert timeout_row["top3Hit"] == 0
    assert timeout_row["evidenceVerifiedRate"] == 0.0
    assert timeout_row["inputTokens"] == 125
    assert timeout_row["contaminated"] is True

    with_gt_inside = scorer.score_run
    with pytest.raises(scorer.GroundTruthPathError):
        scorer.score_run(
            run_id="run-3",
            case_id=CASE_ID,
            config="full",
            repeat_index=0,
            report=None,
            stdout_jsonl="",
            audit_jsonl="",
            latency_ms=0,
            fixtures_root=fixtures_root,
            expected_input_sha256=hashes,
            ground_truth_dir=REPO_ROOT / "fixtures",
            repo_root=REPO_ROOT,
        )


def test_result_row_rejects_extra_or_missing_keys() -> None:
    row = scorer.build_result_row(
        run_id="r",
        case_id="c",
        config="full",
        repeat_index=0,
        top1_hit=0,
        top3_hit=0,
        evidence_verified_rate=0.0,
        input_tokens=0,
        output_tokens=0,
        latency_ms=0,
        contaminated=False,
    )
    extra = dict(row)
    extra["localRawTracePath"] = "/tmp/x"
    with pytest.raises(scorer.ResultsKeyError):
        scorer.validate_result_row(extra)
    missing = dict(row)
    del missing["latencyMs"]
    with pytest.raises(scorer.ResultsKeyError):
        scorer.validate_result_row(missing)
