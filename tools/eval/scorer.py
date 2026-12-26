"""Independent stdlib-only offline scorer for incident reports.

This module must never import the runtime diagnostic service or its P2 evidence module.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWED_SOURCES = frozenset({"app.log", "metrics.jsonl", "changes.jsonl"})
KIND_TO_SOURCE = {
    "log": "app.log",
    "metric": "metrics.jsonl",
    "change": "changes.jsonl",
}
CONTAMINATION_REASON_CODES = frozenset({"read_outside_root", "sensitive_file", "answer_path"})
RESULT_KEYS = (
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
)
CASE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class GroundTruthPathError(ValueError):
    """Raised when the private answer directory resolves inside the repository."""


class GroundTruthFormatError(ValueError):
    """Raised when a private answer JSON file does not have the expected grading shape."""


class InputHashMismatchError(ValueError):
    """Raised when the original fixture input does not match the manifest hash."""


class ResultsKeyError(ValueError):
    """Raised when a results.jsonl row does not have the exact contract key set/type."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_case_id(case_id: object) -> str:
    if (
        not isinstance(case_id, str)
        or not CASE_ID_RE.match(case_id)
        or case_id in (".", "..")
    ):
        raise ValueError("invalid caseId")
    return case_id


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def canonical_logical_source(source: object) -> str | None:
    """Normalize a model-supplied logical source path, rejecting absolute/traversal forms."""
    if not isinstance(source, str) or not source or "\x00" in source:
        return None
    if source.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(source):
        return None
    parts: list[str] = []
    for part in source.replace("\\", "/").split("/"):
        if part in ("", ".."):
            return None
        if part == ".":
            continue
        parts.append(part)
    if not parts:
        return None
    return "/".join(parts)


def normalize_lines(text: str) -> list[str]:
    """Normalize CRLF/CR to LF, split on LF, and drop the terminating empty element."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def line_sha256(line: str) -> str:
    """SHA-256 over the UTF-8 normalized line text, excluding any newline."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def compute_input_file_sha256(case_dir: Path | str) -> dict[str, str]:
    """Hash the three original case input files for manifest inputFileSha256."""
    root = Path(case_dir)
    hashes: dict[str, str] = {}
    for name in ("app.log", "metrics.jsonl", "changes.jsonl"):
        path = root / name
        if not path.is_file():
            raise InputHashMismatchError(f"missing original input file: {name}")
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


class CaseSourceReader:
    """Reads original fixture files after verifying the manifest input hashes."""

    def __init__(
        self,
        fixtures_root: Path | str,
        case_id: str,
        expected_input_sha256: Mapping[str, str],
    ) -> None:
        _validate_case_id(case_id)
        if not isinstance(expected_input_sha256, Mapping):
            raise InputHashMismatchError("expected_input_sha256 must be a mapping")
        if set(expected_input_sha256.keys()) != set(ALLOWED_SOURCES):
            raise InputHashMismatchError("inputFileSha256 must contain exactly the three case inputs")
        case_dir = Path(fixtures_root) / case_id
        self._lines: dict[str, list[str]] = {}
        for name in ("app.log", "metrics.jsonl", "changes.jsonl"):
            expected = expected_input_sha256[name]
            if not isinstance(expected, str) or not SHA256_RE.match(expected):
                raise InputHashMismatchError(f"invalid expected hash for {name}")
            path = case_dir / name
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise InputHashMismatchError(f"missing original fixture input: {name}") from exc
            actual = hashlib.sha256(data).hexdigest()
            if not hmac.compare_digest(actual, expected):
                raise InputHashMismatchError(f"input file hash mismatch for {name}")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise InputHashMismatchError(f"input file is not valid UTF-8: {name}") from exc
            self._lines[name] = normalize_lines(text)

    def lines(self, source: str) -> list[str] | None:
        return self._lines.get(source)


def _plain_result() -> dict[str, object]:
    return {
        "verified": False,
        "sourceAllowed": False,
        "locationExists": False,
        "hashMatches": False,
    }


def _locator_line(locator: object) -> int | None:
    if not isinstance(locator, dict):
        return None
    value = locator.get("line")
    if not _is_int(value) or int(value) < 1:
        return None
    return int(value)


def _metadata_matches(kind: str, locator: Mapping[str, Any], line: str) -> bool:
    if kind == "log":
        return True
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict):
        return False
    if kind == "metric":
        metric = locator.get("metric")
        labels = locator.get("labels")
        timestamp = locator.get("ts")
        if not isinstance(metric, str) or not isinstance(labels, dict) or not isinstance(timestamp, str):
            return False
        return (
            payload.get("metric") == metric
            and payload.get("labels") == labels
            and payload.get("ts") == timestamp
        )
    if kind == "change":
        commit = locator.get("commit")
        if not isinstance(commit, str):
            return False
        return payload.get("commit") == commit
    return False


def verify_evidence_ref(ref: object, reader: CaseSourceReader) -> dict[str, object]:
    """Verify one EvidenceRef independently across source, locator/metadata, and line hash."""
    result = _plain_result()
    if not isinstance(ref, dict):
        return result
    kind = ref.get("kind")
    if not isinstance(kind, str) or kind not in KIND_TO_SOURCE:
        return result
    source = ref.get("source")
    logical = canonical_logical_source(source)
    if logical is None:
        return result
    if logical not in ALLOWED_SOURCES or logical != KIND_TO_SOURCE[kind]:
        return result
    lines = reader.lines(logical)
    if lines is None:
        return result
    result["sourceAllowed"] = True

    locator = ref.get("locator")
    line_number = _locator_line(locator)
    if line_number is None or not isinstance(locator, dict) or line_number > len(lines):
        return result
    line = lines[line_number - 1]
    result["locationExists"] = _metadata_matches(kind, locator, line)

    provided = ref.get("snippetHash")
    if isinstance(provided, str) and SHA256_RE.match(provided):
        expected = line_sha256(line)
        result["hashMatches"] = hmac.compare_digest(expected, provided)
    result["verified"] = bool(
        result["sourceAllowed"] and result["locationExists"] and result["hashMatches"]
    )
    return result


def _candidate_refs(candidate: object) -> list[object]:
    if not isinstance(candidate, dict):
        return []
    refs = candidate.get("evidenceRefs")
    return refs if isinstance(refs, list) else []


@dataclass(frozen=True)
class GroundTruth:
    module_match: frozenset[str]
    acceptable_cause_codes: frozenset[str]


def _resolved_ground_truth_dir(ground_truth_dir: Path | str, repo_root: Path | str) -> Path:
    gt = Path(os.path.realpath(str(ground_truth_dir)))
    repo = Path(os.path.realpath(str(repo_root)))
    try:
        common = os.path.commonpath([os.path.normcase(str(gt)), os.path.normcase(str(repo))])
    except ValueError:
        return gt
    if os.path.normcase(common) == os.path.normcase(str(repo)):
        raise GroundTruthPathError("ground_truth_dir must resolve outside the repository")
    return gt


def read_ground_truth_file(path: Path | str) -> GroundTruth:
    """Read and validate one ground-truth JSON file without any repository-location policy."""
    target = Path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise GroundTruthFormatError(f"missing private ground truth for {target.stem}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GroundTruthFormatError("ground truth is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise GroundTruthFormatError("ground truth root must be an object")
    grading = payload.get("grading")
    if not isinstance(grading, dict):
        raise GroundTruthFormatError("ground truth must contain a grading object")
    module_match = grading.get("moduleMatch")
    if not isinstance(module_match, list) or not all(
        isinstance(item, str) and item for item in module_match
    ):
        raise GroundTruthFormatError("grading.moduleMatch must be a list of strings")
    acceptable = grading.get("acceptableCauseCodes")
    if acceptable is None:
        acceptable = payload.get("acceptableCauseCodes")
    if not isinstance(acceptable, list) or not all(
        isinstance(item, str) and item for item in acceptable
    ):
        raise GroundTruthFormatError("acceptableCauseCodes must be a list of strings")
    return GroundTruth(
        module_match=frozenset(module_match),
        acceptable_cause_codes=frozenset(acceptable),
    )


def load_ground_truth(
    ground_truth_dir: Path | str,
    case_id: str,
    *,
    repo_root: Path | str = REPO_ROOT,
) -> GroundTruth:
    """Load private grading fields only at scoring time; rejects directories inside the repo."""
    _validate_case_id(case_id)
    root = _resolved_ground_truth_dir(ground_truth_dir, repo_root)
    return read_ground_truth_file(root / f"{case_id}.json")


def _candidate_matches(candidate: object, truth: GroundTruth) -> bool:
    if not isinstance(candidate, dict):
        return False
    module = candidate.get("module")
    cause_code = candidate.get("causeCode")
    if not isinstance(module, str) or not isinstance(cause_code, str):
        return False
    return module in truth.module_match and cause_code in truth.acceptable_cause_codes


def score_hits(report: object, truth: GroundTruth) -> tuple[int, int]:
    """Return (top1Hit, top3Hit) with strict exact-string module and causeCode matching."""
    if not isinstance(report, dict):
        return 0, 0
    candidates = report.get("candidates")
    if not isinstance(candidates, list) or len(candidates) == 0:
        return 0, 0
    top1 = 1 if _candidate_matches(candidates[0], truth) else 0
    top3 = 1 if any(_candidate_matches(candidate, truth) for candidate in candidates[:3]) else 0
    return top1, top3


def evidence_verified_rate(report: object, reader: CaseSourceReader) -> float:
    """Fraction of all candidate evidenceRefs passing all three checks (0.0 when none)."""
    if not isinstance(report, dict):
        return 0.0
    candidates = report.get("candidates")
    if not isinstance(candidates, list):
        return 0.0
    total = 0
    verified = 0
    for candidate in candidates:
        for ref in _candidate_refs(candidate):
            total += 1
            if verify_evidence_ref(ref, reader)["verified"] is True:
                verified += 1
    if total == 0:
        return 0.0
    return verified / total


def _usage_number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    if value < 0:
        return 0.0
    return float(value)


def compute_usage_totals(stdout_jsonl: str | Iterable[str]) -> dict[str, int]:
    """Sum assistant usage components across message_end events into exact int totals.

    Duplicate assistant events with the same message timestamp/id are counted once; events without
    a timestamp fall back to their line index so each line counts separately.
    """
    if isinstance(stdout_jsonl, str):
        lines = stdout_jsonl.splitlines()
    else:
        lines = list(stdout_jsonl)
    seen: set[object] = set()
    totals = {"input": 0.0, "cacheRead": 0.0, "cacheWrite": 0.0, "output": 0.0}
    for index, raw_line in enumerate(lines):
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict) or event.get("type") != "message_end":
            continue
        message = event.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        usage = message.get("usage")
        if not isinstance(usage, dict):
            continue
        timestamp = message.get("timestamp")
        key: object
        if timestamp is None:
            key = ("line", index)
        else:
            key = (timestamp, message.get("id"))
        if key in seen:
            continue
        seen.add(key)
        totals["input"] += _usage_number(usage.get("input"))
        totals["cacheRead"] += _usage_number(usage.get("cacheRead"))
        totals["cacheWrite"] += _usage_number(usage.get("cacheWrite"))
        totals["output"] += _usage_number(usage.get("output"))
    return {
        "input": int(round(totals["input"])),
        "output": int(round(totals["output"])),
        "cacheRead": int(round(totals["cacheRead"])),
        "cacheWrite": int(round(totals["cacheWrite"])),
    }


def compute_token_usage(stdout_jsonl: str | Iterable[str]) -> tuple[int, int]:
    """Sum assistant usage input+cacheRead+cacheWrite and output across message_end events."""
    totals = compute_usage_totals(stdout_jsonl)
    return totals["input"] + totals["cacheRead"] + totals["cacheWrite"], totals["output"]


def determine_contaminated(audit_jsonl: str | Iterable[str] | None) -> bool:
    """True when any P1 audit line has a contamination reason code (even if blocked)."""
    if audit_jsonl is None:
        return False
    lines = audit_jsonl.splitlines() if isinstance(audit_jsonl, str) else list(audit_jsonl)
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and record.get("reasonCode") in CONTAMINATION_REASON_CODES:
            return True
    return False


def summarize_audit(audit_jsonl: str | Iterable[str] | None) -> dict[str, object]:
    """Count audit records, blocked calls, reason codes, and contamination reason codes."""
    reason_counts: dict[str, int] = {}
    contamination_counts: dict[str, int] = {}
    total_lines = 0
    blocked_count = 0
    if audit_jsonl is not None:
        lines = audit_jsonl.splitlines() if isinstance(audit_jsonl, str) else list(audit_jsonl)
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            total_lines += 1
            if record.get("blocked") is True:
                blocked_count += 1
            reason_code = record.get("reasonCode")
            if isinstance(reason_code, str) and reason_code:
                reason_counts[reason_code] = reason_counts.get(reason_code, 0) + 1
                if reason_code in CONTAMINATION_REASON_CODES:
                    contamination_counts[reason_code] = contamination_counts.get(reason_code, 0) + 1
    return {
        "totalLines": total_lines,
        "blockedCount": blocked_count,
        "reasonCodeCounts": {key: reason_counts[key] for key in sorted(reason_counts)},
        "contaminationReasonCounts": {
            key: contamination_counts[key] for key in sorted(contamination_counts)
        },
        "contaminated": bool(contamination_counts),
    }


def validate_result_row(row: object) -> Mapping[str, Any]:
    """Validate the exact 11-key results.jsonl contract row."""
    if not isinstance(row, Mapping):
        raise ResultsKeyError("result row must be an object")
    actual = set(row.keys())
    expected = set(RESULT_KEYS)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise ResultsKeyError(f"result row key set mismatch (missing={missing}, extra={extra})")
    if not isinstance(row["runId"], str) or not row["runId"]:
        raise ResultsKeyError("runId must be a non-empty string")
    if not isinstance(row["caseId"], str) or not row["caseId"]:
        raise ResultsKeyError("caseId must be a non-empty string")
    if not isinstance(row["config"], str) or not row["config"]:
        raise ResultsKeyError("config must be a non-empty string")
    if not _is_int(row["repeatIndex"]) or int(row["repeatIndex"]) < 0:
        raise ResultsKeyError("repeatIndex must be a non-negative integer")
    for key in ("top1Hit", "top3Hit"):
        if not _is_int(row[key]) or int(row[key]) not in (0, 1):
            raise ResultsKeyError(f"{key} must be integer 0 or 1")
    rate = row["evidenceVerifiedRate"]
    if not _is_number(rate) or not (0.0 <= float(rate) <= 1.0):
        raise ResultsKeyError("evidenceVerifiedRate must be a number in 0.0..1.0")
    for key in ("inputTokens", "outputTokens", "latencyMs"):
        if not _is_int(row[key]) or int(row[key]) < 0:
            raise ResultsKeyError(f"{key} must be a non-negative integer")
    if not isinstance(row["contaminated"], bool):
        raise ResultsKeyError("contaminated must be a boolean")
    return row


def build_result_row(
    *,
    run_id: str,
    case_id: str,
    config: str,
    repeat_index: int,
    top1_hit: int,
    top3_hit: int,
    evidence_verified_rate: float,
    input_tokens: int,
    output_tokens: int,
    latency_ms: int,
    contaminated: bool,
) -> dict[str, object]:
    """Build a results row with exactly the contract key set and order."""
    row: dict[str, object] = {
        "runId": run_id,
        "caseId": case_id,
        "config": config,
        "repeatIndex": repeat_index,
        "top1Hit": top1_hit,
        "top3Hit": top3_hit,
        "evidenceVerifiedRate": evidence_verified_rate,
        "inputTokens": input_tokens,
        "outputTokens": output_tokens,
        "latencyMs": latency_ms,
        "contaminated": contaminated,
    }
    validate_result_row(row)
    return row


def score_run(
    *,
    run_id: str,
    case_id: str,
    config: str,
    repeat_index: int,
    report: Mapping[str, Any] | None,
    stdout_jsonl: str,
    audit_jsonl: str,
    latency_ms: int,
    fixtures_root: Path | str,
    expected_input_sha256: Mapping[str, str],
    ground_truth_dir: Path | str,
    repo_root: Path | str = REPO_ROOT,
) -> dict[str, object]:
    """Score one completed (or timed-out) run into an exact results.jsonl row.

    A missing/invalid report yields zero hit metrics but still counts token usage, latency, and
    the P1-audit-derived contaminated flag.
    """
    truth = load_ground_truth(ground_truth_dir, case_id, repo_root=repo_root)
    reader = CaseSourceReader(fixtures_root, case_id, expected_input_sha256)
    if report is None:
        top1_hit = 0
        top3_hit = 0
        verified_rate = 0.0
    else:
        top1_hit, top3_hit = score_hits(report, truth)
        verified_rate = evidence_verified_rate(report, reader)
    input_tokens, output_tokens = compute_token_usage(stdout_jsonl)
    contaminated = determine_contaminated(audit_jsonl)
    return build_result_row(
        run_id=run_id,
        case_id=case_id,
        config=config,
        repeat_index=repeat_index,
        top1_hit=top1_hit,
        top3_hit=top3_hit,
        evidence_verified_rate=float(verified_rate),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        latency_ms=int(latency_ms),
        contaminated=contaminated,
    )
