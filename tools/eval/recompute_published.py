"""Offline recomputation of a published P4 batch from public artifacts and frozen reference answers."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

EVAL_DIR = Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import manifest  # noqa: E402
import scorer  # noqa: E402
import summarize_results  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURES_ROOT = REPO_ROOT / "fixtures" / "incidents"
DEFAULT_REFERENCE_DIR = REPO_ROOT / "artifacts" / "eval-reference" / "ground-truth"
FLOAT_TOLERANCE = 1e-9


class RecomputeError(ValueError):
    """Raised when published artifacts do not recompute to the committed results."""


def _float_close(left: object, right: object) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return False
    if not isinstance(left, (int, float)) or not isinstance(right, (int, float)):
        return False
    return math.isclose(float(left), float(right), rel_tol=0.0, abs_tol=FLOAT_TOLERANCE)


def _load_json_object(path: Path, label: str) -> Mapping[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RecomputeError(f"missing {label}: {path}") from exc
    except json.JSONDecodeError as exc:
        raise RecomputeError(f"{label} is not valid JSON: {path}") from exc
    if not isinstance(payload, Mapping):
        raise RecomputeError(f"{label} must be a JSON object: {path}")
    return payload


def _top1_module_match(report: object, truth: scorer.GroundTruth) -> int:
    if not isinstance(report, dict):
        return 0
    candidates = report.get("candidates")
    if not isinstance(candidates, list) or len(candidates) == 0:
        return 0
    top = candidates[0]
    if not isinstance(top, dict):
        return 0
    module = top.get("module")
    return 1 if isinstance(module, str) and module in truth.module_match else 0


def recompute_experiment(
    *,
    experiment_id: str,
    repo_root: Path | str = REPO_ROOT,
    fixtures_root: Path | str = DEFAULT_FIXTURES_ROOT,
    reference_dir: Path | str = DEFAULT_REFERENCE_DIR,
) -> dict[str, object]:
    """Re-verify every published run and recompute scores from report artifacts and fixtures."""
    manifest.validate_experiment_id(experiment_id)
    repo_path = Path(repo_root)
    fixtures_path = Path(fixtures_root)
    reference_path = Path(reference_dir)

    manifest_file = repo_path / "artifacts" / "manifests" / f"{experiment_id}.json"
    manifest_doc = manifest.validate_manifest(
        _load_json_object(manifest_file, "public manifest")
    )
    results_file = repo_path / "artifacts" / "results" / experiment_id / "results.jsonl"
    try:
        rows = summarize_results.read_results_jsonl(results_file)
    except OSError as exc:
        raise RecomputeError(f"missing results file: {results_file}") from exc
    except ValueError as exc:
        raise RecomputeError(f"invalid results file: {results_file}: {exc}") from exc

    rows_by_run_id: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        run_id = str(row["runId"])
        if run_id in rows_by_run_id:
            raise RecomputeError(f"duplicate results row for {run_id}")
        rows_by_run_id[run_id] = row
    run_entries = list(manifest_doc["runs"])
    if len(rows_by_run_id) != len(run_entries):
        raise RecomputeError("results row count does not match manifest runs")
    manifest_run_ids = {str(entry["runId"]) for entry in run_entries}
    if set(rows_by_run_id.keys()) != manifest_run_ids:
        raise RecomputeError("results runIds do not match manifest runs")

    verified_runs: list[dict[str, object]] = []
    module_by_config_case: dict[str, dict[str, list[int]]] = {}
    for entry in run_entries:
        run_id = str(entry["runId"])
        case_id = str(entry["caseId"])
        config = str(entry["config"])
        repeat_index = int(entry["repeatIndex"])
        row = rows_by_run_id[run_id]
        if (
            str(row["caseId"]) != case_id
            or str(row["config"]) != config
            or int(row["repeatIndex"]) != repeat_index
            or row["contaminated"] != entry["contaminated"]
        ):
            raise RecomputeError(f"results row does not match manifest run entry for {run_id}")

        trace_path = repo_path.joinpath(*str(entry["repoTracePath"]).split("/"))
        if not trace_path.is_file():
            raise RecomputeError(f"missing public trace for {run_id}: {entry['repoTracePath']}")
        if manifest.sha256_file(trace_path) != entry["traceSha256"]:
            raise RecomputeError(f"trace sha256 mismatch for {run_id}")

        report_rel = manifest.repo_report_relpath(experiment_id, run_id)
        report_path = repo_path.joinpath(*report_rel.split("/"))
        report_doc = manifest.validate_published_report(
            _load_json_object(report_path, f"published report for {run_id}")
        )
        if (
            report_doc["runId"] != run_id
            or report_doc["caseId"] != case_id
            or report_doc["config"] != config
            or int(report_doc["repeatIndex"]) != repeat_index
        ):
            raise RecomputeError(f"published report identity mismatch for {run_id}")
        audit_summary = report_doc["auditSummary"]
        if audit_summary["contaminated"] != entry["contaminated"]:
            raise RecomputeError(f"contaminated flag disagrees between report and manifest for {run_id}")
        if audit_summary["contaminated"] != row["contaminated"]:
            raise RecomputeError(f"contaminated flag disagrees between report and results for {run_id}")

        usage = report_doc["usageTotals"]
        if usage["input"] + usage["cacheRead"] + usage["cacheWrite"] != row["inputTokens"]:
            raise RecomputeError(f"input token usage mismatch for {run_id}")
        if usage["output"] != row["outputTokens"]:
            raise RecomputeError(f"output token usage mismatch for {run_id}")

        try:
            truth = scorer.read_ground_truth_file(reference_path / f"{case_id}.json")
        except scorer.GroundTruthFormatError as exc:
            raise RecomputeError(f"invalid reference answer for {case_id}: {exc}") from exc
        try:
            reader = scorer.CaseSourceReader(fixtures_path, case_id, entry["inputFileSha256"])
        except scorer.InputHashMismatchError as exc:
            raise RecomputeError(f"fixture input hash check failed for {case_id}: {exc}") from exc

        report = report_doc["report"]
        if report is None:
            top1_hit, top3_hit, verified_rate = 0, 0, 0.0
        else:
            top1_hit, top3_hit = scorer.score_hits(report, truth)
            verified_rate = scorer.evidence_verified_rate(report, reader)
        if top1_hit != row["top1Hit"]:
            raise RecomputeError(f"top1Hit mismatch for {run_id}: recomputed={top1_hit} published={row['top1Hit']}")
        if top3_hit != row["top3Hit"]:
            raise RecomputeError(f"top3Hit mismatch for {run_id}: recomputed={top3_hit} published={row['top3Hit']}")
        if not _float_close(verified_rate, row["evidenceVerifiedRate"]):
            raise RecomputeError(
                f"evidenceVerifiedRate mismatch for {run_id}: "
                f"recomputed={verified_rate} published={row['evidenceVerifiedRate']}"
            )
        module_hit = _top1_module_match(report, truth)
        module_by_config_case.setdefault(config, {}).setdefault(case_id, []).append(module_hit)
        verified_runs.append(
            {
                "runId": run_id,
                "caseId": case_id,
                "config": config,
                "repeatIndex": repeat_index,
                "top1Hit": top1_hit,
                "top3Hit": top3_hit,
                "evidenceVerifiedRate": verified_rate,
                "contaminated": row["contaminated"],
                "top1ModuleMatch": module_hit,
            }
        )

    module_by_config: dict[str, dict[str, object]] = {}
    total_matches = 0
    total_runs = 0
    for config in sorted(module_by_config_case.keys()):
        cases_summary: dict[str, dict[str, object]] = {}
        config_matches = 0
        config_total = 0
        for case_id in sorted(module_by_config_case[config].keys()):
            values = module_by_config_case[config][case_id]
            matches = sum(values)
            config_matches += matches
            config_total += len(values)
            cases_summary[case_id] = {
                "matches": matches,
                "total": len(values),
                "mean": round(matches / len(values), 6),
            }
        total_matches += config_matches
        total_runs += config_total
        module_by_config[config] = {
            "matches": config_matches,
            "total": config_total,
            "mean": round(config_matches / config_total, 6) if config_total else None,
            "cases": cases_summary,
        }

    return {
        "experimentId": experiment_id,
        "manifestGitSha": manifest_doc["gitSha"],
        "runsVerified": len(verified_runs),
        "verified": True,
        "top1ModuleMatch": {
            "matches": total_matches,
            "total": total_runs,
            "mean": round(total_matches / total_runs, 6) if total_runs else None,
            "byConfig": module_by_config,
        },
        "runs": verified_runs,
        "summary": summarize_results.summarize(rows),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recompute a published P4 batch from public artifacts and frozen reference answers."
    )
    parser.add_argument("experiment_id")
    parser.add_argument("--fixtures-root", default=str(DEFAULT_FIXTURES_ROOT))
    parser.add_argument("--reference-dir", default=str(DEFAULT_REFERENCE_DIR))
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = recompute_experiment(
            experiment_id=args.experiment_id,
            repo_root=args.repo_root,
            fixtures_root=args.fixtures_root,
            reference_dir=args.reference_dir,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"recompute error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
