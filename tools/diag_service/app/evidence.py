"""Pure P2 evidence verification, verified excerpts, and report label rewriting."""

from __future__ import annotations

import copy
import hmac
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .errors import ApiError
from .source import (
    canonical_logical_path,
    iter_normalized_lines,
    resolve_source,
    snippet_hash,
)

SCHEMA_VERSION = 1
VERIFIED_EXCERPT_LIMIT = 240
ALLOWED_CASE_SOURCES = frozenset({"app.log", "metrics.jsonl", "changes.jsonl"})
KIND_TO_SOURCE = {
    "log": "app.log",
    "metric": "metrics.jsonl",
    "change": "changes.jsonl",
}

SourceProvider = Callable[[str], Sequence[str] | None]


def validate_report(report: Mapping[str, Any]) -> None:
    """Validate the basic Report shape shared by /report/verify and P8 submit-for-review."""
    schema_version = report.get("schemaVersion")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != SCHEMA_VERSION:
        raise ApiError(400, 4001, "invalid report")
    case_id = report.get("caseId")
    if not isinstance(case_id, str) or not case_id:
        raise ApiError(400, 4001, "invalid report")
    candidates = report.get("candidates")
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 5:
        raise ApiError(400, 4001, "invalid report")
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ApiError(400, 4001, "invalid report")
        module = candidate.get("module")
        cause_code = candidate.get("causeCode")
        if not isinstance(module, str) or not module:
            raise ApiError(400, 4001, "invalid report")
        if not isinstance(cause_code, str) or not cause_code:
            raise ApiError(400, 4001, "invalid report")
        if "summary" in candidate and not isinstance(candidate["summary"], str):
            raise ApiError(400, 4001, "invalid report")
        evidence_refs = candidate.get("evidenceRefs")
        if not isinstance(evidence_refs, list):
            raise ApiError(400, 4001, "invalid report")


def make_verified_excerpt(line: str) -> str:
    """Build a verified display excerpt of at most 240 Unicode code points."""
    if len(line) <= VERIFIED_EXCERPT_LIMIT:
        return line
    return f"{line[: VERIFIED_EXCERPT_LIMIT - 1]}…"


class SourceCache:
    """Per-verification cache of normalized lines, keyed by logical source path."""

    def __init__(self, loader: Callable[[str], tuple[bool, tuple[str, ...] | None]]) -> None:
        self._loader = loader
        self._cache: dict[str, tuple[bool, tuple[str, ...] | None]] = {}

    def lookup(self, logical: str) -> tuple[bool, tuple[str, ...] | None]:
        """Return (source_allowed, lines) for a canonical logical source, loading once."""
        if logical not in self._cache:
            self._cache[logical] = self._loader(logical)
        return self._cache[logical]


SourceSpec = Path | str | SourceProvider | SourceCache


def create_source_cache(allowed_root: Path | str) -> SourceCache:
    """Create one request-scoped cache reading whitelisted files under allowed_root."""
    root = Path(allowed_root)

    def load(logical: str) -> tuple[bool, tuple[str, ...] | None]:
        try:
            resolved = resolve_source(root, logical)
        except ApiError:
            return False, None
        try:
            return True, tuple(iter_normalized_lines(resolved.physical))
        except ApiError:
            return True, None

    return SourceCache(load)


def _create_provider_cache(provider: SourceProvider) -> SourceCache:
    def load(logical: str) -> tuple[bool, tuple[str, ...] | None]:
        try:
            result = provider(logical)
        except Exception:
            return False, None
        if result is None or isinstance(result, str):
            return False, None
        try:
            lines = tuple(result)
        except TypeError:
            return False, None
        if any(not isinstance(line, str) for line in lines):
            return False, None
        return True, lines

    return SourceCache(load)


def _resolve_cache(
    allowed_root: SourceSpec | None,
    source_provider: SourceProvider | None,
    source_cache: SourceCache | None,
) -> SourceCache | None:
    if source_cache is not None:
        return source_cache
    if source_provider is not None:
        return _create_provider_cache(source_provider)
    if allowed_root is None:
        return None
    if callable(allowed_root) and not isinstance(allowed_root, (str, Path)):
        return _create_provider_cache(allowed_root)
    return create_source_cache(allowed_root)


def _failed_result(index: int) -> dict[str, object]:
    return {
        "index": index,
        "verified": False,
        "locationExists": False,
        "hashMatches": False,
        "sourceAllowed": False,
        "verifiedExcerpt": None,
    }


def _locator_line(locator: object) -> int | None:
    if not isinstance(locator, dict):
        return None
    raw_line = locator.get("line")
    if not isinstance(raw_line, int) or isinstance(raw_line, bool) or raw_line < 1:
        return None
    return raw_line


def _metadata_matches(kind: str, locator: dict[str, Any], line: str) -> bool:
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


def verify_evidence(
    ref: object,
    allowed_root: SourceSpec | None = None,
    *,
    source_provider: SourceProvider | None = None,
    source_cache: SourceCache | None = None,
    index: int = 0,
) -> dict[str, object]:
    """Verify one EvidenceRef across source, locator/metadata, and normalized-line hash layers.

    Pure with respect to feature flags: never reads feature flags or service config. Callers may pass
    `allowed_root`, a callable `source_provider(logical_source) -> lines | None`, or a shared
    `SourceCache` created by `create_source_cache(allowed_root)`.
    """
    result = _failed_result(index)
    if not isinstance(ref, dict):
        return result

    kind = ref.get("kind")
    source = ref.get("source")
    if not isinstance(kind, str) or kind not in KIND_TO_SOURCE:
        return result
    if not isinstance(source, str) or not source:
        return result
    try:
        logical = canonical_logical_path(source)
    except ApiError:
        return result
    if logical not in ALLOWED_CASE_SOURCES or logical != KIND_TO_SOURCE[kind]:
        return result

    cache = _resolve_cache(allowed_root, source_provider, source_cache)
    if cache is None:
        return result
    source_allowed, lines = cache.lookup(logical)
    if not source_allowed:
        return result
    result["sourceAllowed"] = True
    if lines is None:
        return result

    locator = ref.get("locator")
    line_number = _locator_line(locator)
    if line_number is None or not isinstance(locator, dict) or line_number > len(lines):
        return result
    line = lines[line_number - 1]

    result["locationExists"] = _metadata_matches(kind, locator, line)
    provided_hash = ref.get("snippetHash")
    if isinstance(provided_hash, str):
        expected_hash = snippet_hash(line)
        result["hashMatches"] = hmac.compare_digest(
            expected_hash.encode("utf-8"), provided_hash.encode("utf-8")
        )

    result["verified"] = bool(
        result["sourceAllowed"] and result["locationExists"] and result["hashMatches"]
    )
    if result["verified"]:
        result["verifiedExcerpt"] = make_verified_excerpt(line)
    return result


def _evidence_refs_for(value: object) -> list[object] | None:
    if isinstance(value, dict):
        refs = value.get("evidenceRefs")
        return refs if isinstance(refs, list) else None
    if isinstance(value, list):
        return value
    return None


def has_verifiable_evidence(
    candidate_or_refs: object,
    allowed_root: SourceSpec | None = None,
    *,
    source_provider: SourceProvider | None = None,
    source_cache: SourceCache | None = None,
) -> bool:
    """True iff there is at least one EvidenceRef and every ref passes all three layers.

    Accepts a candidate object (with evidenceRefs) or an EvidenceRef list. Never reads feature flags;
    P8's main-root-cause gate can call this directly.
    """
    refs = _evidence_refs_for(candidate_or_refs)
    if not refs:
        return False
    cache = _resolve_cache(allowed_root, source_provider, source_cache)
    if cache is None:
        return False
    for index, ref in enumerate(refs):
        verified = verify_evidence(ref, source_cache=cache, index=index)
        if not verified["verified"]:
            return False
    return True


def _clean_ref(ref: object) -> object:
    if not isinstance(ref, dict):
        return copy.deepcopy(ref)
    cleaned: dict[str, object] = {}
    for key in ("kind", "source", "locator", "snippetHash", "excerpt"):
        if key in ref:
            cleaned[key] = copy.deepcopy(ref[key])
    return cleaned


def verify_candidate_refs(
    candidate: object,
    source_cache: SourceCache | None,
    *,
    verification_available: bool,
) -> tuple[list[dict[str, object]], bool, bool]:
    """Verify a candidate's refs and return (ref_results, allVerified, hasVerified)."""
    refs = _evidence_refs_for(candidate)
    if refs is None:
        refs = []
    if not verification_available or source_cache is None:
        results = [_failed_result(index) for index in range(len(refs))]
    else:
        results = [
            verify_evidence(ref, source_cache=source_cache, index=index)
            for index, ref in enumerate(refs)
        ]
    all_verified = bool(results) and all(bool(item["verified"]) for item in results)
    has_verified = any(bool(item["verified"]) for item in results)
    return results, all_verified, has_verified


def _candidate_confidence(candidate: dict[str, Any]) -> str:
    value = candidate.get("confidence")
    if value in ("confirmed", "speculative"):
        return str(value)
    return "unchecked"


def rewrite_report(
    report: Mapping[str, Any],
    *,
    enabled: bool,
    allowed_root: SourceSpec | None = None,
    source_provider: SourceProvider | None = None,
    verification_available: bool = True,
    source_cache: SourceCache | None = None,
) -> dict[str, object]:
    """Rewrite report labels/excerpts and build the contract VerificationContext.

    `enabled` is explicit (callers pass the service's feature flag), so this function never reads
    feature flags. Returns `{"report": rewritten_report, "verification": VerificationContext}`.
    When verification is unavailable, every label becomes `unchecked` and no verifiedExcerpt is
    emitted, while the original report object is never mutated.
    """
    rewritten: dict[str, Any] = copy.deepcopy(dict(report))
    raw_candidates = rewritten.get("candidates")
    candidates: list[object] = raw_candidates if isinstance(raw_candidates, list) else []

    cleaned_candidates: list[object] = []
    for candidate in candidates:
        if isinstance(candidate, dict):
            cleaned = copy.deepcopy(candidate)
            refs = cleaned.get("evidenceRefs")
            if isinstance(refs, list):
                cleaned["evidenceRefs"] = [_clean_ref(ref) for ref in refs]
            cleaned_candidates.append(cleaned)
        else:
            cleaned_candidates.append(copy.deepcopy(candidate))
    rewritten["candidates"] = cleaned_candidates

    cache = _resolve_cache(allowed_root, source_provider, source_cache)
    can_verify = bool(verification_available and cache is not None)
    candidate_contexts: list[dict[str, object]] = []
    per_candidate_results: list[list[dict[str, object]]] = []
    main_root_cause_verified = False

    for candidate_index, candidate in enumerate(cleaned_candidates):
        if isinstance(candidate, dict):
            refs = candidate.get("evidenceRefs")
            ref_count = len(refs) if isinstance(refs, list) else 0
        else:
            ref_count = 0
        if can_verify and isinstance(candidate, dict):
            ref_results, all_verified, has_verified = verify_candidate_refs(
                candidate, cache, verification_available=True
            )
        else:
            ref_results = [_failed_result(index) for index in range(ref_count)]
            all_verified = False
            has_verified = False
        per_candidate_results.append(ref_results)
        if candidate_index == 0:
            main_root_cause_verified = all_verified
        candidate_contexts.append(
            {
                "index": candidate_index,
                "allVerified": all_verified,
                "hasVerified": has_verified,
                "refs": ref_results,
            }
        )

    for candidate_index, candidate in enumerate(cleaned_candidates):
        if not isinstance(candidate, dict):
            continue
        ref_results = per_candidate_results[candidate_index]
        refs = candidate.get("evidenceRefs")
        if not enabled:
            candidate["confidence"] = _candidate_confidence(candidate)
            if isinstance(refs, list):
                for ref in refs:
                    if isinstance(ref, dict):
                        ref.pop("verifiedExcerpt", None)
        elif not can_verify:
            candidate["confidence"] = "unchecked"
        else:
            all_verified = bool(ref_results) and all(bool(item["verified"]) for item in ref_results)
            candidate["confidence"] = "confirmed" if all_verified else "speculative"
            if isinstance(refs, list):
                for ref, result in zip(refs, ref_results):
                    if not isinstance(ref, dict):
                        continue
                    ref.pop("verifiedExcerpt", None)
                    if result["verified"] and isinstance(result["verifiedExcerpt"], str):
                        ref["verifiedExcerpt"] = result["verifiedExcerpt"]

    case_id = rewritten.get("caseId")
    verification_context: dict[str, object] = {
        "caseId": case_id if isinstance(case_id, str) else "",
        "mainRootCauseVerified": main_root_cause_verified,
        "candidates": candidate_contexts,
    }
    return {"report": rewritten, "verification": verification_context}


# Contract vocabulary aliases for callers that use camelCase names.
verifyEvidence = verify_evidence
hasVerifiableEvidence = has_verifiable_evidence
rewriteReport = rewrite_report
