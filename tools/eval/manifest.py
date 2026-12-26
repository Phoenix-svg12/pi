"""Public manifest, trace publishing, and local manifest index helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

SCHEMA_VERSION = 1
MODEL = "deepseek/deepseek-flash"
TEMP_LABEL = "not_fixed_cli_unsupported"
EXPERIMENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_CASE_FILES = ("app.log", "metrics.jsonl", "changes.jsonl")
MAX_REPO_TRACE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_TRACE_BYTES = 50 * 1024 * 1024
REPO_TRACE_RE = re.compile(r"^artifacts/traces/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.jsonl$")
REPO_REPORT_RE = re.compile(r"^artifacts/reports/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.json$")
PUBLISHED_REPORT_KEYS = (
    "schemaVersion",
    "runId",
    "caseId",
    "config",
    "repeatIndex",
    "extractionStatus",
    "terminationReason",
    "exitCode",
    "turnCount",
    "latencyMsWall",
    "usageTotals",
    "auditSummary",
    "report",
)
USAGE_TOTAL_KEYS = ("input", "output", "cacheRead", "cacheWrite")
AUDIT_SUMMARY_KEYS = (
    "totalLines",
    "blockedCount",
    "reasonCodeCounts",
    "contaminationReasonCounts",
    "contaminated",
)
EXTRACTION_STATUSES = frozenset({"ok", "none", "multiple_blocks", "invalid_json", "not_report"})
LOCAL_ABS_PATH_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])[A-Za-z]:[\\/]|\\\\[A-Za-z0-9._-]+\\|(?<![\w.])/(?:Users|home|tmp|var/folders)/"
)

MANIFEST_KEYS = (
    "schemaVersion",
    "experimentId",
    "createdAt",
    "gitSha",
    "model",
    "params",
    "p8CompletionGateDisabled",
    "runs",
    "validRepeats",
)
PARAMS_KEYS = (
    "provider",
    "model",
    "thinking",
    "temperature",
    "maxTurns",
    "totalTimeoutMs",
    "p1Enabled",
    "p2Enabled",
    "p7Enabled",
    "p8TaskStateEnabled",
    "p3RetryEnabled",
    "p3CircuitBreakerEnabled",
)
RUN_ENTRY_KEYS = (
    "runId",
    "caseId",
    "repeatIndex",
    "config",
    "repoTracePath",
    "traceSha256",
    "inputFileSha256",
    "contaminated",
)
LOCAL_INDEX_REQUIRED_KEYS = (
    "runId",
    "localRawTracePath",
    "repoTracePath",
    "traceSha256",
    "createdAt",
)
FORBIDDEN_PUBLIC_STRINGS = ("localRawTracePath", "local-manifest-index")


class ManifestError(ValueError):
    """Raised when a public manifest or result artifact violates the contract schema."""


class SecretLeakError(ManifestError):
    """Raised when a public artifact contains a forbidden secret value."""


class TracePublishError(ValueError):
    """Raised when a trace cannot be copied into the public artifact tree."""


class LocalPathLeakError(ManifestError):
    """Raised when a public report artifact contains a local absolute path."""


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_experiment_id(experiment_id: object) -> str:
    if (
        not isinstance(experiment_id, str)
        or not EXPERIMENT_ID_RE.match(experiment_id)
        or experiment_id in (".", "..")
    ):
        raise ManifestError("experimentId must match [A-Za-z0-9._-]+")
    return experiment_id


def compute_input_file_sha256(case_dir: Path | str) -> dict[str, str]:
    """Hash the three unchanged original case inputs in fixed order."""
    root = Path(case_dir)
    hashes: dict[str, str] = {}
    for name in REQUIRED_CASE_FILES:
        path = root / name
        if not path.is_file():
            raise ManifestError(f"missing original input file: {name}")
        hashes[name] = sha256_file(path)
    return hashes


def git_head_sha(repo_root: Path | str | None = None) -> str:
    root = Path(repo_root) if repo_root is not None else default_repo_root()
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    sha = result.stdout.strip()
    if result.returncode != 0 or not GIT_SHA_RE.match(sha):
        raise ManifestError("could not determine 40-hex git commit SHA")
    return sha


def _require_exact_keys(
    value: object, expected: Sequence[str], label: str, error_cls: type[ValueError] = ManifestError
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise error_cls(f"{label} must be an object")
    expected_set = set(expected)
    actual_set = set(value.keys())
    if actual_set != expected_set:
        missing = sorted(expected_set - actual_set)
        extra = sorted(actual_set - expected_set)
        raise error_cls(f"{label} key set mismatch (missing={missing}, extra={extra})")
    return value


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def default_params(*, p7_enabled: bool, max_turns: int, total_timeout_ms: int) -> dict[str, object]:
    """Build the exact 12-key manifest params object."""
    if not _is_int(max_turns) or max_turns <= 0:
        raise ManifestError("maxTurns must be a positive integer")
    if not _is_int(total_timeout_ms) or total_timeout_ms <= 0:
        raise ManifestError("totalTimeoutMs must be a positive integer")
    if not isinstance(p7_enabled, bool):
        raise ManifestError("p7Enabled must be a boolean")
    params: dict[str, object] = {
        "provider": "deepseek",
        "model": "deepseek-flash",
        "thinking": "low",
        "temperature": TEMP_LABEL,
        "maxTurns": max_turns,
        "totalTimeoutMs": total_timeout_ms,
        "p1Enabled": True,
        "p2Enabled": True,
        "p7Enabled": p7_enabled,
        "p8TaskStateEnabled": True,
        "p3RetryEnabled": True,
        "p3CircuitBreakerEnabled": True,
    }
    validate_params(params)
    return params


def validate_params(params: object) -> Mapping[str, Any]:
    checked = _require_exact_keys(params, PARAMS_KEYS, "params")
    if checked["provider"] != "deepseek":
        raise ManifestError("params.provider must be deepseek")
    if checked["model"] != "deepseek-flash":
        raise ManifestError("params.model must be deepseek-flash")
    if checked["thinking"] != "low":
        raise ManifestError("params.thinking must be low")
    if checked["temperature"] != TEMP_LABEL:
        raise ManifestError("params.temperature must be not_fixed_cli_unsupported")
    for key in ("maxTurns", "totalTimeoutMs"):
        if not _is_int(checked[key]) or int(checked[key]) <= 0:
            raise ManifestError(f"params.{key} must be a positive integer")
    for key in (
        "p1Enabled",
        "p2Enabled",
        "p7Enabled",
        "p8TaskStateEnabled",
        "p3RetryEnabled",
        "p3CircuitBreakerEnabled",
    ):
        if not isinstance(checked[key], bool):
            raise ManifestError(f"params.{key} must be a boolean")
    if checked["p1Enabled"] is not True:
        raise ManifestError("params.p1Enabled must be true on branch B")
    return checked


def repo_trace_relpath(experiment_id: str, run_id: str) -> str:
    validate_experiment_id(experiment_id)
    return f"artifacts/traces/{experiment_id}/{run_id}.jsonl"


def repo_report_relpath(experiment_id: str, run_id: str) -> str:
    validate_experiment_id(experiment_id)
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id) or run_id in (".", ".."):
        raise ManifestError("runId must match [A-Za-z0-9._-]+")
    return f"artifacts/reports/{experiment_id}/{run_id}.json"


def validate_published_report(value: object) -> Mapping[str, Any]:
    """Validate the published per-run report artifact (artifacts/reports/<exp>/<runId>.json)."""
    checked = _require_exact_keys(value, PUBLISHED_REPORT_KEYS, "published report")
    if not _is_int(checked["schemaVersion"]) or checked["schemaVersion"] != SCHEMA_VERSION:
        raise ManifestError("published report schemaVersion must be 1")
    run_id = checked["runId"]
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id) or run_id in (".", ".."):
        raise ManifestError("published report runId must match [A-Za-z0-9._-]+")
    if not isinstance(checked["caseId"], str) or not checked["caseId"]:
        raise ManifestError("published report caseId must be a non-empty string")
    if not isinstance(checked["config"], str) or not checked["config"]:
        raise ManifestError("published report config must be a non-empty string")
    if not _is_int(checked["repeatIndex"]) or int(checked["repeatIndex"]) < 0:
        raise ManifestError("published report repeatIndex must be a non-negative integer")
    status = checked["extractionStatus"]
    if not isinstance(status, str) or status not in EXTRACTION_STATUSES:
        raise ManifestError("published report extractionStatus is invalid")
    if not isinstance(checked["terminationReason"], str) or not checked["terminationReason"]:
        raise ManifestError("published report terminationReason must be a non-empty string")
    exit_code = checked["exitCode"]
    if exit_code is not None and (not _is_int(exit_code)):
        raise ManifestError("published report exitCode must be an integer or null")
    for key in ("turnCount", "latencyMsWall"):
        if not _is_int(checked[key]) or int(checked[key]) < 0:
            raise ManifestError(f"published report {key} must be a non-negative integer")
    usage = _require_exact_keys(checked["usageTotals"], USAGE_TOTAL_KEYS, "published report usageTotals")
    for key in USAGE_TOTAL_KEYS:
        if not _is_int(usage[key]) or int(usage[key]) < 0:
            raise ManifestError(f"published report usageTotals.{key} must be a non-negative integer")
    audit = _require_exact_keys(checked["auditSummary"], AUDIT_SUMMARY_KEYS, "published report auditSummary")
    for key in ("totalLines", "blockedCount"):
        if not _is_int(audit[key]) or int(audit[key]) < 0:
            raise ManifestError(f"published report auditSummary.{key} must be a non-negative integer")
    for map_key in ("reasonCodeCounts", "contaminationReasonCounts"):
        counts = audit[map_key]
        if not isinstance(counts, Mapping):
            raise ManifestError(f"published report auditSummary.{map_key} must be an object")
        for code, count in counts.items():
            if not isinstance(code, str) or not code or not _is_int(count) or int(count) < 0:
                raise ManifestError(
                    f"published report auditSummary.{map_key} must map strings to non-negative integers"
                )
    if not isinstance(audit["contaminated"], bool):
        raise ManifestError("published report auditSummary.contaminated must be a boolean")
    contamination_counts = audit["contaminationReasonCounts"]
    if audit["contaminated"] is not bool(contamination_counts):
        raise ManifestError("published report auditSummary.contaminated disagrees with contaminationReasonCounts")
    report = checked["report"]
    if status == "ok":
        if not isinstance(report, Mapping):
            raise ManifestError("published report report must be an object when extractionStatus is ok")
    elif report is not None:
        raise ManifestError("published report report must be null when extractionStatus is not ok")
    return checked


def _iter_json_strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _iter_json_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_json_strings(item)


def publish_repo_report(
    destination_path: Path | str,
    report: Mapping[str, Any],
    *,
    forbidden_values: Iterable[str] = (),
) -> str:
    """Secret/local-path-scan and write one published per-run report JSON; returns its SHA-256.

    Refuses forbidden values (API key, caseToken, private answer path strings) and local absolute
    paths in any string field. Existing identical content is accepted; different content is refused.
    """
    validated = validate_published_report(report)
    serialized = json.dumps(validated, ensure_ascii=False, indent=2) + "\n"
    for literal in FORBIDDEN_PUBLIC_STRINGS:
        if literal in serialized:
            raise ManifestError(f"public report must not contain {literal!r}")
    forbidden_list = [secret for secret in forbidden_values if isinstance(secret, str) and secret]
    for text in _iter_json_strings(validated):
        for secret in forbidden_list:
            if secret in text:
                raise SecretLeakError("public report contains a forbidden secret value")
        if LOCAL_ABS_PATH_RE.search(text):
            raise LocalPathLeakError("public report contains a local absolute path")
    data = serialized.encode("utf-8")
    digest = sha256_bytes(data)
    destination = Path(destination_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if destination.read_bytes() == data:
            return digest
        raise TracePublishError("destination report already exists with different content")
    temp_name: str | None = None
    try:
        fd, temp_name = tempfile.mkstemp(dir=str(destination.parent), prefix=".report-", suffix=".tmp")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, destination)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return sha256_file(destination)


def validate_run_entry(entry: object, experiment_id: str | None = None) -> Mapping[str, Any]:
    checked = _require_exact_keys(entry, RUN_ENTRY_KEYS, "run entry")
    run_id = checked["runId"]
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id) or run_id in (".", ".."):
        raise ManifestError("runId must match [A-Za-z0-9._-]+")
    if not isinstance(checked["caseId"], str) or not checked["caseId"]:
        raise ManifestError("caseId must be a non-empty string")
    if not _is_int(checked["repeatIndex"]) or int(checked["repeatIndex"]) < 0:
        raise ManifestError("repeatIndex must be a non-negative integer")
    if not isinstance(checked["config"], str) or not checked["config"]:
        raise ManifestError("config must be a non-empty string")
    repo_trace_path = checked["repoTracePath"]
    if not isinstance(repo_trace_path, str) or not REPO_TRACE_RE.match(repo_trace_path):
        raise ManifestError("repoTracePath must be a forward-slash relative path under artifacts/traces")
    if experiment_id is not None:
        expected_path = repo_trace_relpath(experiment_id, run_id)
        if repo_trace_path != expected_path:
            raise ManifestError("repoTracePath does not match experimentId/runId")
    trace_sha = checked["traceSha256"]
    if not isinstance(trace_sha, str) or not SHA256_RE.match(trace_sha):
        raise ManifestError("traceSha256 must be 64 lowercase hex")
    input_hashes = _require_exact_keys(
        checked["inputFileSha256"], REQUIRED_CASE_FILES, "inputFileSha256"
    )
    for name in REQUIRED_CASE_FILES:
        value = input_hashes[name]
        if not isinstance(value, str) or not SHA256_RE.match(value):
            raise ManifestError(f"inputFileSha256.{name} must be 64 lowercase hex")
    if not isinstance(checked["contaminated"], bool):
        raise ManifestError("contaminated must be a boolean")
    return checked


def compute_valid_repeats(runs: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for run in runs:
        case_id = str(run["caseId"])
        counts.setdefault(case_id, 0)
        if run["contaminated"] is False:
            counts[case_id] += 1
    return counts


def validate_manifest(manifest: object) -> Mapping[str, Any]:
    checked = _require_exact_keys(manifest, MANIFEST_KEYS, "manifest")
    if not _is_int(checked["schemaVersion"]) or checked["schemaVersion"] != SCHEMA_VERSION:
        raise ManifestError("schemaVersion must be 1")
    experiment_id = checked["experimentId"]
    if not isinstance(experiment_id, str) or not EXPERIMENT_ID_RE.match(experiment_id):
        raise ManifestError("experimentId must match [A-Za-z0-9._-]+")
    if not _is_int(checked["createdAt"]) or int(checked["createdAt"]) < 0:
        raise ManifestError("createdAt must be Unix epoch milliseconds")
    if not isinstance(checked["gitSha"], str) or not GIT_SHA_RE.match(checked["gitSha"]):
        raise ManifestError("gitSha must be 40 lowercase hex")
    if checked["model"] != MODEL:
        raise ManifestError("model must be deepseek/deepseek-flash")
    validate_params(checked["params"])
    if checked["p8CompletionGateDisabled"] is not True:
        raise ManifestError("p8CompletionGateDisabled must be true for P4")
    runs = checked["runs"]
    if not isinstance(runs, list):
        raise ManifestError("runs must be a list")
    seen_run_ids: set[str] = set()
    for run in runs:
        validate_run_entry(run, experiment_id)
        run_id = str(run["runId"])
        if run_id in seen_run_ids:
            raise ManifestError(f"duplicate runId in manifest: {run_id}")
        seen_run_ids.add(run_id)
    valid_repeats = checked["validRepeats"]
    if not isinstance(valid_repeats, dict):
        raise ManifestError("validRepeats must be an object")
    expected = compute_valid_repeats(runs)
    if set(valid_repeats.keys()) != set(expected.keys()):
        raise ManifestError("validRepeats keys must match caseIds in runs")
    for case_id, count in valid_repeats.items():
        if not _is_int(count) or int(count) < 0:
            raise ManifestError(f"validRepeats.{case_id} must be a non-negative integer")
        if int(count) != expected[case_id]:
            raise ManifestError(f"validRepeats.{case_id} does not match non-contaminated runs")
    return checked


def build_manifest(
    *,
    experiment_id: str,
    params: Mapping[str, object],
    runs: Sequence[Mapping[str, object]],
    git_sha: str | None = None,
    created_at: int | None = None,
    repo_root: Path | str | None = None,
) -> dict[str, object]:
    """Assemble and validate the immutable public manifest object."""
    validate_experiment_id(experiment_id)
    resolved_git_sha = git_sha if git_sha is not None else git_head_sha(repo_root)
    timestamp = int(time.time() * 1000) if created_at is None else int(created_at)
    run_list: list[dict[str, object]] = []
    for entry in runs:
        checked = validate_run_entry(entry, experiment_id)
        run_list.append(dict(checked))
    manifest: dict[str, object] = {
        "schemaVersion": SCHEMA_VERSION,
        "experimentId": experiment_id,
        "createdAt": timestamp,
        "gitSha": resolved_git_sha,
        "model": MODEL,
        "params": dict(validate_params(params)),
        "p8CompletionGateDisabled": True,
        "runs": run_list,
        "validRepeats": compute_valid_repeats(run_list),
    }
    validate_manifest(manifest)
    return manifest


def _serialize_public(value: Mapping[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n"


def validate_public_payload(value: Mapping[str, Any], forbidden_values: Iterable[str] = ()) -> None:
    """Reject local paths, local-index names, and secret values in a public manifest."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for literal in FORBIDDEN_PUBLIC_STRINGS:
        if literal in text:
            raise ManifestError(f"public manifest must not contain {literal!r}")
    for secret in forbidden_values:
        if isinstance(secret, str) and secret and secret in text:
            raise SecretLeakError("public manifest contains a forbidden secret value")


def write_public_manifest(
    path: Path | str,
    manifest: Mapping[str, Any],
    *,
    forbidden_values: Iterable[str] = (),
) -> Path:
    """Validate and create the public manifest once; refuse to overwrite an existing file."""
    target = Path(path)
    validate_manifest(manifest)
    validate_public_payload(manifest, forbidden_values)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise FileExistsError(f"public manifest already exists: {target}")
    payload = _serialize_public(manifest).encode("utf-8")
    temp_name: str | None = None
    try:
        fd, temp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".manifest-", suffix=".tmp")
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists():
            raise FileExistsError(f"public manifest already exists: {target}")
        os.replace(temp_name, target)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return target


def publish_repo_trace(
    source_path: Path | str,
    destination_path: Path | str,
    *,
    forbidden_values: Iterable[str] = (),
) -> str:
    """Secret-scan and copy one raw trace into the public trace tree.

    Refuses files larger than 2 MB or containing any forbidden secret value (API key, caseToken)
    without truncating or rewriting. Returns the SHA-256 of the copied bytes.
    """
    source = Path(source_path)
    destination = Path(destination_path)
    data = source.read_bytes()
    if len(data) > MAX_REPO_TRACE_BYTES:
        raise TracePublishError(
            f"trace exceeds {MAX_REPO_TRACE_BYTES} bytes; refusing to publish"
        )
    for secret in forbidden_values:
        if isinstance(secret, str) and secret and secret.encode("utf-8") in data:
            raise SecretLeakError("trace contains a forbidden secret value; refusing to publish")
    digest = sha256_bytes(data)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        existing = destination.read_bytes()
        if existing == data:
            return digest
        raise TracePublishError("destination trace already exists with different content")
    temp_name: str | None = None
    try:
        fd, temp_name = tempfile.mkstemp(
            dir=str(destination.parent), prefix=".trace-", suffix=".tmp"
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, destination)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return sha256_file(destination)


def validate_total_trace_size(
    trace_paths: Iterable[Path | str], limit: int = MAX_TOTAL_TRACE_BYTES
) -> int:
    total = 0
    for path in trace_paths:
        total += Path(path).stat().st_size
    if total > limit:
        raise TracePublishError(f"total public trace size exceeds {limit} bytes")
    return total


def read_local_manifest_index(index_path: Path | str) -> dict[str, dict[str, object]]:
    path = Path(index_path)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError("local manifest index is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ManifestError("local manifest index must be an object keyed by runId")
    return data


def update_local_manifest_index(
    index_path: Path | str,
    entries: Sequence[Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    """Merge local-index entries keyed by runId; never touches other runs."""
    path = Path(index_path)
    merged = read_local_manifest_index(path)
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ManifestError("local index entry must be an object")
        for key in LOCAL_INDEX_REQUIRED_KEYS:
            if key not in entry:
                raise ManifestError(f"local index entry missing {key}")
        run_id = entry["runId"]
        if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
            raise ManifestError("local index runId must match [A-Za-z0-9._-]+")
        stored = dict(entry)
        if stored.get("runId") != run_id:
            raise ManifestError("local index runId mismatch")
        merged[run_id] = stored
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        fd, temp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".local-index-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(merged, ensure_ascii=False, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return merged
