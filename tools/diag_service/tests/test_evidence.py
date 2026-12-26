"""P2 pure evidence verification, verified excerpts, and report rewrite tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from conftest import REPO_ROOT

from app.config import FeatureFlags, ServiceConfig
from app.evidence import (
    ALLOWED_CASE_SOURCES,
    has_verifiable_evidence,
    make_verified_excerpt,
    rewrite_report,
    verify_evidence,
)
from app.source import snippet_hash

CASE_ROOT = REPO_ROOT / "fixtures" / "incidents" / "case-01"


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


def _metric_ref(root: Path, line_number: int = 1, **locator_overrides: object) -> dict[str, object]:
    line = _line(root, "metrics.jsonl", line_number)
    payload = json.loads(line)
    locator: dict[str, object] = {
        "line": line_number,
        "metric": payload["metric"],
        "labels": payload["labels"],
        "ts": payload["ts"],
    }
    locator.update(locator_overrides)
    return {
        "kind": "metric",
        "source": "metrics.jsonl",
        "locator": locator,
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }


def _change_ref(root: Path, line_number: int = 1, **locator_overrides: object) -> dict[str, object]:
    line = _line(root, "changes.jsonl", line_number)
    payload = json.loads(line)
    locator: dict[str, object] = {"line": line_number, "commit": payload["commit"]}
    locator.update(locator_overrides)
    return {
        "kind": "change",
        "source": "changes.jsonl",
        "locator": locator,
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }


def _candidate(
    refs: list[object],
    *,
    confidence: object = "confirmed",
    module: str = "payment-svc",
    cause_code: str = "POOL_EXHAUSTED",
    summary: str = "connection pool exhausted",
) -> dict[str, object]:
    candidate: dict[str, object] = {
        "module": module,
        "causeCode": cause_code,
        "confidence": confidence,
        "summary": summary,
        "evidenceRefs": refs,
    }
    return candidate


def _report(candidates: list[object]) -> dict[str, object]:
    return {"schemaVersion": 1, "caseId": "case-01", "candidates": candidates}


def test_verify_evidence_accepts_real_log_metric_and_change_lines() -> None:
    for ref in (
        _log_ref(CASE_ROOT),
        _metric_ref(CASE_ROOT),
        _change_ref(CASE_ROOT),
    ):
        result = verify_evidence(ref, CASE_ROOT)
        assert result["index"] == 0
        assert result["verified"] is True
        assert result["sourceAllowed"] is True
        assert result["locationExists"] is True
        assert result["hashMatches"] is True
        assert result["verifiedExcerpt"] == _line(
            CASE_ROOT, str(ref["source"]), int(ref["locator"]["line"])  # type: ignore[index]
        )


def test_verify_evidence_nonexistent_line_fails() -> None:
    result = verify_evidence(_log_ref(CASE_ROOT, 99999), CASE_ROOT)
    assert result["sourceAllowed"] is True
    assert result["locationExists"] is False
    assert result["hashMatches"] is False
    assert result["verified"] is False
    assert result["verifiedExcerpt"] is None


def test_verify_evidence_tampered_text_or_hash_fails() -> None:
    ref = _log_ref(CASE_ROOT)
    tampered = {**ref, "snippetHash": "0" * 64}
    result = verify_evidence(tampered, CASE_ROOT)
    assert result["sourceAllowed"] is True
    assert result["locationExists"] is True
    assert result["hashMatches"] is False
    assert result["verified"] is False
    assert result["verifiedExcerpt"] is None

    # A hash of the tampered text also fails because the real line is unchanged.
    modified = {**ref, "snippetHash": hashlib.sha256(b"tampered line").hexdigest()}
    assert verify_evidence(modified, CASE_ROOT)["verified"] is False


@pytest.mark.parametrize(
    "source",
    [
        "../outside.log",
        "E:/outside.log",
        "/etc/passwd",
        "sub/app.log",
        "app.log/",
        r"sub\app.log",
        ".env",
        "",
        "unknown.log",
    ],
)
def test_verify_evidence_rejects_sources_outside_whitelist(source: str) -> None:
    ref = _log_ref(CASE_ROOT)
    ref["source"] = source
    result = verify_evidence(ref, CASE_ROOT)
    assert result["sourceAllowed"] is False
    assert result["locationExists"] is False
    assert result["hashMatches"] is False
    assert result["verified"] is False
    assert result["verifiedExcerpt"] is None


def test_verify_evidence_rejects_kind_source_mismatch() -> None:
    log_ref = _log_ref(CASE_ROOT)
    metric_ref = _metric_ref(CASE_ROOT)
    change_ref = _change_ref(CASE_ROOT)
    cases = [
        {**log_ref, "kind": "metric"},
        {**metric_ref, "kind": "log"},
        {**change_ref, "kind": "metric"},
        {**log_ref, "kind": "change"},
    ]
    for ref in cases:
        result = verify_evidence(ref, CASE_ROOT)
        assert result["sourceAllowed"] is False
        assert result["verified"] is False


def test_verify_evidence_metric_metadata_mismatches_fail() -> None:
    wrong_metric = _metric_ref(CASE_ROOT, metric="db.pool.other")
    wrong_labels_extra = _metric_ref(
        CASE_ROOT, labels={"service": "payment-svc", "pool": "HikariPool-1", "extra": "x"}
    )
    wrong_labels_missing = _metric_ref(CASE_ROOT, labels={"service": "payment-svc"})
    wrong_ts = _metric_ref(CASE_ROOT, ts="2026-12-20T14:00:00.000Z")

    for ref in (wrong_metric, wrong_labels_extra, wrong_labels_missing, wrong_ts):
        result = verify_evidence(ref, CASE_ROOT)
        assert result["sourceAllowed"] is True
        assert result["locationExists"] is False
        assert result["verified"] is False
        assert result["verifiedExcerpt"] is None


def test_verify_evidence_change_commit_mismatch_fails() -> None:
    ref = _change_ref(CASE_ROOT, commit="deadbee")
    result = verify_evidence(ref, CASE_ROOT)
    assert result["sourceAllowed"] is True
    assert result["locationExists"] is False
    assert result["verified"] is False
    assert result["verifiedExcerpt"] is None


def test_verify_evidence_malformed_refs_never_raise() -> None:
    malformed: list[object] = [
        None,
        "not-a-ref",
        {},
        {**_log_ref(CASE_ROOT), "kind": "unknown"},
        {**_log_ref(CASE_ROOT), "locator": {"line": 0}},
        {**_log_ref(CASE_ROOT), "locator": {"line": True}},
        {**_log_ref(CASE_ROOT), "locator": {"line": "92"}},
        {**_log_ref(CASE_ROOT), "locator": None},
        {**_log_ref(CASE_ROOT), "snippetHash": None},
        {**_log_ref(CASE_ROOT), "snippetHash": "not-hex"},
        {**_log_ref(CASE_ROOT), "snippetHash": "é" * 64},
    ]
    for ref in malformed:
        result = verify_evidence(ref, CASE_ROOT)
        assert result["verified"] is False
        assert result["verifiedExcerpt"] is None


def test_verify_evidence_ignores_model_supplied_excerpt() -> None:
    ref = _log_ref(CASE_ROOT, excerpt="fake", verifiedExcerpt="假的引文")
    result = verify_evidence(ref, CASE_ROOT)
    assert result["verified"] is True
    assert result["verifiedExcerpt"] == _line(CASE_ROOT, "app.log", 92)
    assert "假的引文" not in str(result["verifiedExcerpt"])


def test_make_verified_excerpt_limits_to_240_code_points() -> None:
    exact = "a" * 240
    assert make_verified_excerpt(exact) == exact
    assert len(make_verified_excerpt(exact)) == 240

    longer = "a" * 241
    excerpt = make_verified_excerpt(longer)
    assert len(excerpt) == 240
    assert excerpt.endswith("…")
    assert excerpt == f"{'a' * 239}…"

    unicode_line = "中" * 260
    unicode_excerpt = make_verified_excerpt(unicode_line)
    assert len(unicode_excerpt) == 240
    assert unicode_excerpt.endswith("…")


def test_long_source_line_gets_truncated_verified_excerpt(tmp_path: Path) -> None:
    long_line = "x" * 300
    (tmp_path / "app.log").write_text(f"{long_line}\n", encoding="utf-8")
    ref = {
        "kind": "log",
        "source": "app.log",
        "locator": {"line": 1},
        "snippetHash": snippet_hash(long_line),
        "excerpt": "ignored",
    }
    result = verify_evidence(ref, tmp_path)
    assert result["verified"] is True
    assert len(str(result["verifiedExcerpt"])) == 240
    assert str(result["verifiedExcerpt"]).endswith("…")


def test_crlf_lines_match_normalized_hash(tmp_path: Path) -> None:
    (tmp_path / "app.log").write_bytes(b"first error\r\nsecond error\r\n")
    ref = {
        "kind": "log",
        "source": "app.log",
        "locator": {"line": 2},
        "snippetHash": snippet_hash("second error"),
        "excerpt": "second error",
    }
    result = verify_evidence(ref, tmp_path)
    assert result["verified"] is True
    assert result["verifiedExcerpt"] == "second error"


def test_has_verifiable_evidence_requires_nonempty_and_all_verified() -> None:
    valid = _log_ref(CASE_ROOT)
    invalid = _log_ref(CASE_ROOT, 99999)
    assert has_verifiable_evidence([valid], CASE_ROOT) is True
    assert has_verifiable_evidence([valid, valid], CASE_ROOT) is True
    assert has_verifiable_evidence([valid, invalid], CASE_ROOT) is False
    assert has_verifiable_evidence([], CASE_ROOT) is False
    assert has_verifiable_evidence({"evidenceRefs": [valid]}, CASE_ROOT) is True
    assert has_verifiable_evidence({"evidenceRefs": []}, CASE_ROOT) is False
    assert has_verifiable_evidence({"evidenceRefs": "not-a-list"}, CASE_ROOT) is False
    assert has_verifiable_evidence(None, CASE_ROOT) is False


def test_pure_verification_does_not_read_p2_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P2_ENABLED", "false")
    config = ServiceConfig(
        allowed_root=CASE_ROOT,
        case_token="token",
        parse_db_path=CASE_ROOT / "unused.db",
        task_db_path=None,
        features=FeatureFlags(p2_enabled=False),
    )
    assert config.features.p2_enabled is False
    assert has_verifiable_evidence(_candidate([_log_ref(CASE_ROOT)]), config.allowed_root) is True


def test_verify_evidence_accepts_callable_source_provider() -> None:
    line = "provider line"
    calls: list[str] = []

    def provider(source: str) -> list[str] | None:
        calls.append(source)
        return [line] if source == "app.log" else None

    ref = {
        "kind": "log",
        "source": "app.log",
        "locator": {"line": 1},
        "snippetHash": snippet_hash(line),
        "excerpt": "x",
    }
    result = verify_evidence(ref, provider)
    assert result["verified"] is True
    assert result["verifiedExcerpt"] == line
    assert calls == ["app.log"]

    outside = {**ref, "source": "../app.log"}
    assert verify_evidence(outside, provider)["verified"] is False
    assert calls == ["app.log"]


def test_rewrite_report_enabled_rewrites_labels_and_excerpts() -> None:
    valid = _log_ref(CASE_ROOT)
    valid_with_fake = {
        **valid,
        "verifiedExcerpt": "假的引文",
        "modelOnlyField": "drop-me",
    }
    invalid = {**_log_ref(CASE_ROOT, 99999), "verifiedExcerpt": "fake-2"}
    report = _report(
        [
            _candidate([valid_with_fake], confidence="speculative"),
            _candidate([valid, invalid], confidence="confirmed"),
            _candidate([], confidence="confirmed", module="other-svc", cause_code="OTHER"),
        ]
    )
    outcome = rewrite_report(report, enabled=True, allowed_root=CASE_ROOT)
    rewritten = outcome["report"]
    verification = outcome["verification"]

    candidates = rewritten["candidates"]
    assert isinstance(candidates, list)
    assert candidates[0]["confidence"] == "confirmed"
    first_ref = candidates[0]["evidenceRefs"][0]
    assert first_ref["verifiedExcerpt"] == _line(CASE_ROOT, "app.log", 92)
    assert "假的引文" not in json.dumps(rewritten, ensure_ascii=False)
    assert "modelOnlyField" not in first_ref

    assert candidates[1]["confidence"] == "speculative"
    second_refs = candidates[1]["evidenceRefs"]
    assert second_refs[0]["verifiedExcerpt"] == _line(CASE_ROOT, "app.log", 92)
    assert "verifiedExcerpt" not in second_refs[1]

    assert candidates[2]["confidence"] == "speculative"
    assert candidates[2]["evidenceRefs"] == []

    assert verification["caseId"] == "case-01"
    assert verification["mainRootCauseVerified"] is True
    contexts = verification["candidates"]
    assert contexts[0]["index"] == 0
    assert contexts[0]["allVerified"] is True
    assert contexts[0]["hasVerified"] is True
    assert contexts[0]["refs"][0] == {
        "index": 0,
        "verified": True,
        "locationExists": True,
        "hashMatches": True,
        "sourceAllowed": True,
        "verifiedExcerpt": _line(CASE_ROOT, "app.log", 92),
    }
    assert contexts[1]["allVerified"] is False
    assert contexts[1]["hasVerified"] is True
    assert contexts[1]["refs"][1]["verified"] is False
    assert contexts[1]["refs"][1]["verifiedExcerpt"] is None
    assert contexts[2]["allVerified"] is False
    assert contexts[2]["hasVerified"] is False

    # The input report is not mutated.
    original_first = report["candidates"][0]["evidenceRefs"][0]
    assert "verifiedExcerpt" in original_first
    assert "modelOnlyField" in original_first


def test_rewrite_report_enabled_uses_empty_evidence_as_speculative_and_main_false() -> None:
    report = _report([_candidate([]), _candidate([_log_ref(CASE_ROOT)])])
    outcome = rewrite_report(report, enabled=True, allowed_root=CASE_ROOT)
    candidates = outcome["report"]["candidates"]
    assert candidates[0]["confidence"] == "speculative"
    assert candidates[1]["confidence"] == "confirmed"
    assert outcome["verification"]["mainRootCauseVerified"] is False


def test_rewrite_report_disabled_preserves_valid_labels_and_normalizes_invalid() -> None:
    valid_ref = _log_ref(CASE_ROOT)
    invalid_ref = {**_log_ref(CASE_ROOT, 99999), "verifiedExcerpt": "fake"}
    report = _report(
        [
            _candidate([valid_ref], confidence="confirmed"),
            _candidate([invalid_ref], confidence="speculative", module="m2", cause_code="C2"),
            _candidate([valid_ref], confidence="foo", module="m3", cause_code="C3"),
            _candidate([valid_ref], confidence=None, module="m4", cause_code="C4"),
        ]
    )
    report["candidates"][0]["evidenceRefs"][0]["verifiedExcerpt"] = "fake"
    outcome = rewrite_report(report, enabled=False, allowed_root=CASE_ROOT)
    rewritten = outcome["report"]
    verification = outcome["verification"]
    candidates = rewritten["candidates"]

    assert [candidate["confidence"] for candidate in candidates] == [
        "confirmed",
        "speculative",
        "unchecked",
        "unchecked",
    ]
    for candidate in candidates:
        for ref in candidate["evidenceRefs"]:
            assert "verifiedExcerpt" not in ref
    assert verification["mainRootCauseVerified"] is True
    assert verification["candidates"][0]["refs"][0]["verified"] is True
    assert verification["candidates"][0]["refs"][0]["verifiedExcerpt"] == _line(
        CASE_ROOT, "app.log", 92
    )
    assert verification["candidates"][1]["refs"][0]["verified"] is False


def test_rewrite_report_disabled_without_source_still_preserves_valid_labels() -> None:
    report = _report([_candidate([_log_ref(CASE_ROOT)], confidence="confirmed")])
    outcome = rewrite_report(report, enabled=False)
    candidate = outcome["report"]["candidates"][0]
    assert candidate["confidence"] == "confirmed"
    assert "verifiedExcerpt" not in candidate["evidenceRefs"][0]
    assert outcome["verification"]["mainRootCauseVerified"] is False


def test_rewrite_report_verification_unavailable_marks_all_unchecked() -> None:
    ref = {**_log_ref(CASE_ROOT), "verifiedExcerpt": "fake"}
    report = _report(
        [
            _candidate([ref], confidence="confirmed"),
            _candidate([], confidence="speculative", module="m2", cause_code="C2"),
        ]
    )
    outcome = rewrite_report(
        report,
        enabled=True,
        allowed_root=CASE_ROOT,
        verification_available=False,
    )
    candidates = outcome["report"]["candidates"]
    assert [candidate["confidence"] for candidate in candidates] == ["unchecked", "unchecked"]
    assert "verifiedExcerpt" not in candidates[0]["evidenceRefs"][0]
    verification = outcome["verification"]
    assert verification["mainRootCauseVerified"] is False
    assert verification["candidates"][0]["refs"][0] == {
        "index": 0,
        "verified": False,
        "locationExists": False,
        "hashMatches": False,
        "sourceAllowed": False,
        "verifiedExcerpt": None,
    }


def test_rewrite_report_preserves_top_level_and_candidate_order() -> None:
    report = _report(
        [
            _candidate([_log_ref(CASE_ROOT)], module="first", cause_code="FIRST", summary="one"),
            _candidate([], module="second", cause_code="SECOND", summary="two"),
        ]
    )
    report["schemaVersion"] = 1
    report["caseId"] = "case-01"
    outcome = rewrite_report(report, enabled=True, allowed_root=CASE_ROOT)
    rewritten = outcome["report"]
    assert rewritten["schemaVersion"] == 1
    assert rewritten["caseId"] == "case-01"
    assert [(c["module"], c["causeCode"], c["summary"]) for c in rewritten["candidates"]] == [
        ("first", "FIRST", "one"),
        ("second", "SECOND", "two"),
    ]
    assert isinstance(outcome["verification"]["candidates"], list)
    assert [c["index"] for c in outcome["verification"]["candidates"]] == [0, 1]


def test_allowed_case_sources_is_exact_whitelist() -> None:
    assert ALLOWED_CASE_SOURCES == {"app.log", "metrics.jsonl", "changes.jsonl"}


def test_rewrite_report_is_idempotent_for_cleaned_report() -> None:
    """A cleaned report rewritten again must keep the same labels, excerpts, and verification."""
    report = _report(
        [
            _candidate(
                [
                    {**_log_ref(CASE_ROOT), "verifiedExcerpt": "forged model excerpt"},
                    {**_metric_ref(CASE_ROOT), "verifiedExcerpt": "forged metric excerpt"},
                ],
                confidence="confirmed",
            ),
            _candidate([], confidence="bogus", module="m2", cause_code="C2"),
        ]
    )
    first = rewrite_report(report, enabled=True, allowed_root=CASE_ROOT)
    second = rewrite_report(first["report"], enabled=True, allowed_root=CASE_ROOT)
    assert second["report"] == first["report"]
    assert second["verification"] == first["verification"]
    assert "forged" not in json.dumps(second["report"])
    assert second["report"]["candidates"][0]["confidence"] == "confirmed"
    assert second["report"]["candidates"][1]["confidence"] == "speculative"

    off_first = rewrite_report(report, enabled=False, allowed_root=CASE_ROOT)
    off_second = rewrite_report(off_first["report"], enabled=False, allowed_root=CASE_ROOT)
    assert off_second["report"] == off_first["report"]
    assert off_second["verification"] == off_first["verification"]
