"""HTTP contract tests for POST /report/verify (auth, validation, P2 rewriting)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from conftest import ServiceLauncher, ServiceProcess

from app.source import snippet_hash


def _line(root: Path, source: str, line_number: int) -> str:
    lines = (root / source).read_text(encoding="utf-8").splitlines()
    return lines[line_number - 1]


def _log_ref(root: Path, line_number: int = 92, **overrides: object) -> dict[str, object]:
    lines = (root / "app.log").read_text(encoding="utf-8").splitlines()
    line = lines[line_number - 1] if 1 <= line_number <= len(lines) else f"missing line {line_number}"
    ref: dict[str, object] = {
        "kind": "log",
        "source": "app.log",
        "locator": {"line": line_number},
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }
    ref.update(overrides)
    return ref


def _metric_ref(root: Path, line_number: int = 1) -> dict[str, object]:
    line = _line(root, "metrics.jsonl", line_number)
    payload = json.loads(line)
    return {
        "kind": "metric",
        "source": "metrics.jsonl",
        "locator": {
            "line": line_number,
            "metric": payload["metric"],
            "labels": payload["labels"],
            "ts": payload["ts"],
        },
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }


def _change_ref(root: Path, line_number: int = 1) -> dict[str, object]:
    line = _line(root, "changes.jsonl", line_number)
    payload = json.loads(line)
    return {
        "kind": "change",
        "source": "changes.jsonl",
        "locator": {"line": line_number, "commit": payload["commit"]},
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }


def _report(
    refs: list[object],
    *,
    confidence: object = "confirmed",
    candidates: list[object] | None = None,
) -> dict[str, object]:
    if candidates is not None:
        return {"schemaVersion": 1, "caseId": "case-01", "candidates": candidates}
    return {
        "schemaVersion": 1,
        "caseId": "case-01",
        "candidates": [
            {
                "module": "payment-svc",
                "causeCode": "POOL_EXHAUSTED",
                "confidence": confidence,
                "summary": "connection pool exhausted",
                "evidenceRefs": refs,
            }
        ],
    }


def _body(
    service: ServiceProcess,
    report: object,
    *,
    run_id: str = "run-test",
    token: str | None = None,
) -> dict[str, Any]:
    return {
        "caseToken": service.token if token is None else token,
        "runId": run_id,
        "report": report,
    }


def _assert_error(payload: dict[str, Any], code: int) -> None:
    assert set(payload.keys()) == {"error"}
    assert set(payload["error"].keys()) == {"code", "message"}
    assert payload["error"]["code"] == code
    assert isinstance(payload["error"]["message"], str) and payload["error"]["message"]


def test_report_verify_valid_evidence_confirmed_and_real_excerpt(service: ServiceProcess) -> None:
    valid = {**_log_ref(service.root), "verifiedExcerpt": "假的引文"}
    status, payload = service.post("/report/verify", _body(service, _report([valid])))
    assert status == 200
    assert set(payload.keys()) == {"schemaVersion", "report", "verification"}
    assert payload["schemaVersion"] == 1
    report = payload["report"]
    assert set(report.keys()) == {"schemaVersion", "caseId", "candidates"}
    candidate = report["candidates"][0]
    assert candidate["confidence"] == "confirmed"
    ref = candidate["evidenceRefs"][0]
    real_line = _line(service.root, "app.log", 92)
    assert ref["verifiedExcerpt"] == real_line
    assert "假的引文" not in json.dumps(payload, ensure_ascii=False)
    assert str(service.root) not in json.dumps(payload, ensure_ascii=False)

    verification = payload["verification"]
    assert set(verification.keys()) == {"caseId", "mainRootCauseVerified", "candidates"}
    assert verification["caseId"] == "case-01"
    assert verification["mainRootCauseVerified"] is True
    candidate_context = verification["candidates"][0]
    assert set(candidate_context.keys()) == {"index", "allVerified", "hasVerified", "refs"}
    assert candidate_context["index"] == 0
    assert candidate_context["allVerified"] is True
    assert candidate_context["hasVerified"] is True
    ref_context = candidate_context["refs"][0]
    assert set(ref_context.keys()) == {
        "index",
        "verified",
        "locationExists",
        "hashMatches",
        "sourceAllowed",
        "verifiedExcerpt",
    }
    assert ref_context == {
        "index": 0,
        "verified": True,
        "locationExists": True,
        "hashMatches": True,
        "sourceAllowed": True,
        "verifiedExcerpt": real_line,
    }


def test_report_verify_accepts_real_metric_and_change_refs(service: ServiceProcess) -> None:
    report = _report([_metric_ref(service.root), _change_ref(service.root)])
    status, payload = service.post("/report/verify", _body(service, report))
    assert status == 200
    assert payload["report"]["candidates"][0]["confidence"] == "confirmed"
    assert payload["verification"]["mainRootCauseVerified"] is True
    refs = payload["report"]["candidates"][0]["evidenceRefs"]
    assert refs[0]["verifiedExcerpt"] == _line(service.root, "metrics.jsonl", 1)
    assert refs[1]["verifiedExcerpt"] == _line(service.root, "changes.jsonl", 1)


def test_report_verify_invalid_evidence_downgrades_to_speculative(service: ServiceProcess) -> None:
    invalid_cases = [
        {**_log_ref(service.root), "snippetHash": "0" * 64},
        _log_ref(service.root, 99999),
        {**_log_ref(service.root), "source": "../outside.log"},
        {**_log_ref(service.root), "kind": "metric", "source": "metrics.jsonl"},
        {**_log_ref(service.root), "locator": {"line": "92"}},
        "not-a-ref",
        None,
    ]
    for invalid in invalid_cases:
        refs: list[object] = (
            invalid if isinstance(invalid, list) else [invalid]
        )
        report = _report(refs)
        status, payload = service.post("/report/verify", _body(service, report))
        assert status == 200, invalid
        candidate = payload["report"]["candidates"][0]
        assert candidate["confidence"] == "speculative", invalid
        assert all("verifiedExcerpt" not in ref for ref in candidate["evidenceRefs"] if isinstance(ref, dict))
        assert payload["verification"]["mainRootCauseVerified"] is False
        assert payload["verification"]["candidates"][0]["allVerified"] is False


def test_report_verify_mixed_refs_marks_candidate_speculative_and_keeps_valid_excerpt(
    service: ServiceProcess,
) -> None:
    valid = _log_ref(service.root)
    invalid = {**_log_ref(service.root, 99999), "verifiedExcerpt": "fake"}
    report = _report([valid, invalid], confidence="confirmed")
    status, payload = service.post("/report/verify", _body(service, report))
    assert status == 200
    candidate = payload["report"]["candidates"][0]
    assert candidate["confidence"] == "speculative"
    assert candidate["evidenceRefs"][0]["verifiedExcerpt"] == _line(service.root, "app.log", 92)
    assert "verifiedExcerpt" not in candidate["evidenceRefs"][1]
    context = payload["verification"]["candidates"][0]
    assert context["allVerified"] is False
    assert context["hasVerified"] is True
    assert context["refs"][0]["verified"] is True
    assert context["refs"][1]["verified"] is False
    assert context["refs"][1]["verifiedExcerpt"] is None


def test_report_verify_empty_evidence_is_speculative_and_main_unverified(
    service: ServiceProcess,
) -> None:
    report = _report([], confidence="confirmed")
    status, payload = service.post("/report/verify", _body(service, report))
    assert status == 200
    assert payload["report"]["candidates"][0]["confidence"] == "speculative"
    assert payload["verification"]["mainRootCauseVerified"] is False
    assert payload["verification"]["candidates"][0] == {
        "index": 0,
        "allVerified": False,
        "hasVerified": False,
        "refs": [],
    }


def test_report_verify_multiple_candidates_preserve_order_and_report_indices(
    service: ServiceProcess,
) -> None:
    candidates = [
        {
            "module": "payment-svc",
            "causeCode": "POOL_EXHAUSTED",
            "confidence": "speculative",
            "summary": "first",
            "evidenceRefs": [_log_ref(service.root)],
        },
        {
            "module": "other-svc",
            "causeCode": "OTHER",
            "confidence": "confirmed",
            "summary": "second",
            "evidenceRefs": [],
        },
    ]
    status, payload = service.post(
        "/report/verify",
        _body(service, _report([], candidates=candidates)),
    )
    assert status == 200
    rewritten = payload["report"]["candidates"]
    assert [(item["module"], item["causeCode"]) for item in rewritten] == [
        ("payment-svc", "POOL_EXHAUSTED"),
        ("other-svc", "OTHER"),
    ]
    assert [item["confidence"] for item in rewritten] == ["confirmed", "speculative"]
    assert [item["index"] for item in payload["verification"]["candidates"]] == [0, 1]
    assert payload["verification"]["mainRootCauseVerified"] is True
    assert payload["verification"]["candidates"][1]["hasVerified"] is False


def test_report_verify_p2_disabled_preserves_labels_and_real_verification(
    service_factory: ServiceLauncher,
) -> None:
    root = service_factory.copy_case("case-01")
    service = service_factory.start(root=root, feature_overrides={"P2_ENABLED": False})
    valid = _log_ref(root)
    invalid = _log_ref(root, 99999)
    report = _report(
        [],
        candidates=[
            {
                "module": "m1",
                "causeCode": "KEEP",
                "confidence": "confirmed",
                "summary": "valid evidence but model label preserved",
                "evidenceRefs": [valid],
            },
            {
                "module": "m2",
                "causeCode": "KEEP2",
                "confidence": "speculative",
                "summary": "invalid evidence but model label preserved",
                "evidenceRefs": [invalid],
            },
            {
                "module": "m3",
                "causeCode": "NORMALIZE",
                "confidence": "foo",
                "evidenceRefs": [valid],
            },
            {
                "module": "m4",
                "causeCode": "MISSING",
                "evidenceRefs": [],
            },
        ],
    )
    report["candidates"][0]["evidenceRefs"] = [{**valid, "verifiedExcerpt": "fake"}]
    status, payload = service.post("/report/verify", _body(service, report))
    assert status == 200
    rewritten = payload["report"]["candidates"]
    assert [item["confidence"] for item in rewritten] == [
        "confirmed",
        "speculative",
        "unchecked",
        "unchecked",
    ]
    for candidate in rewritten:
        for ref in candidate["evidenceRefs"]:
            assert "verifiedExcerpt" not in ref
    verification = payload["verification"]
    assert verification["mainRootCauseVerified"] is True
    assert verification["candidates"][0]["refs"][0]["verified"] is True
    assert verification["candidates"][0]["refs"][0]["verifiedExcerpt"] == _line(root, "app.log", 92)
    assert verification["candidates"][1]["refs"][0]["verified"] is False


def test_report_verify_auth_runs_before_validation(service: ServiceProcess) -> None:
    report = _report([_log_ref(service.root)])
    status, payload = service.post(
        "/report/verify",
        {"caseToken": "wrong-token", "root": "C:/", "report": {"bad": True}},
    )
    assert status == 401
    _assert_error(payload, 4003)

    status, payload = service.post(
        "/report/verify",
        {
            "caseToken": service.token,
            "root": "C:/",
            "report": report,
            "runId": "run-test",
        },
    )
    assert status == 400
    _assert_error(payload, 4001)

    status, payload = service.post_raw("/report/verify", b"{not-json")
    assert status == 401
    _assert_error(payload, 4003)

    status, payload = service.post(
        "/report/verify",
        {"caseToken": 123, "runId": "run-test", "report": report},
    )
    assert status == 401
    _assert_error(payload, 4003)


def test_report_verify_request_validation_errors_return_400_4001(service: ServiceProcess) -> None:
    report = _report([_log_ref(service.root)])
    invalid_bodies: list[dict[str, Any]] = [
        {"caseToken": service.token, "report": report},
        {"caseToken": service.token, "runId": "run-test"},
        {"caseToken": service.token, "runId": "", "report": report},
        {"caseToken": service.token, "runId": 5, "report": report},
        {"caseToken": service.token, "runId": "run-test", "report": []},
        {"caseToken": service.token, "runId": "run-test", "report": report, "root": "C:/"},
    ]
    for body in invalid_bodies:
        status, payload = service.post("/report/verify", body)
        assert status == 400, body
        _assert_error(payload, 4001)


def test_report_verify_rejects_invalid_report_shape(service: ServiceProcess) -> None:
    valid_report = _report([_log_ref(service.root)])
    valid_candidate = valid_report["candidates"][0]  # type: ignore[index]
    invalid_reports: list[object] = [
        {**valid_report, "schemaVersion": 2},
        {key: value for key, value in valid_report.items() if key != "schemaVersion"},
        {**valid_report, "caseId": ""},
        {key: value for key, value in valid_report.items() if key != "caseId"},
        {key: value for key, value in valid_report.items() if key != "candidates"},
        {**valid_report, "candidates": []},
        {**valid_report, "candidates": "not-a-list"},
        {**valid_report, "candidates": [valid_candidate] * 6},
        {**valid_report, "candidates": ["not-a-dict"]},
        {**valid_report, "candidates": [{**valid_candidate, "module": ""}]},  # type: ignore[dict-item]
        {**valid_report, "candidates": [{**valid_candidate, "causeCode": 3}]},  # type: ignore[dict-item]
        {**valid_report, "candidates": [{**valid_candidate, "summary": 3}]},  # type: ignore[dict-item]
        {
            **valid_report,
            "candidates": [
                {key: value for key, value in valid_candidate.items() if key != "evidenceRefs"}  # type: ignore[union-attr]
            ],
        },
        {**valid_report, "candidates": [{**valid_candidate, "evidenceRefs": "not-a-list"}]},  # type: ignore[dict-item]
    ]
    for invalid in invalid_reports:
        status, payload = service.post("/report/verify", _body(service, invalid))
        assert status == 400, invalid
        _assert_error(payload, 4001)


def test_report_verify_malformed_ref_returns_200_with_unverified_ref(
    service: ServiceProcess,
) -> None:
    malformed_ref = {
        "kind": "log",
        "source": "app.log",
        "locator": {"line": "not-int"},
        "snippetHash": 42,
        "excerpt": "bad",
    }
    report = _report([malformed_ref])
    status, payload = service.post("/report/verify", _body(service, report))
    assert status == 200
    candidate = payload["report"]["candidates"][0]
    assert candidate["confidence"] == "speculative"
    assert "verifiedExcerpt" not in candidate["evidenceRefs"][0]
    assert payload["verification"]["candidates"][0]["refs"][0]["verified"] is False


def test_report_verify_is_read_only_and_log_omits_source_contents(
    service: ServiceProcess,
) -> None:
    def table_counts() -> dict[str, int]:
        with sqlite3.connect(service.db_path) as connection:
            names = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            ]
            return {
                name: int(connection.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0])
                for name in names
            }

    before = table_counts()
    report = _report([_log_ref(service.root)])
    status, _payload = service.post("/report/verify", _body(service, report))
    assert status == 200
    assert table_counts() == before
    log_text = service.read_log()
    assert service.token not in log_text
    assert "HikariPool" not in log_text
    assert "POOL_EXHAUSTED" not in log_text
