"""Summarize results.jsonl with per-case means and macro averages across cases."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

EVAL_DIR = Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

from scorer import validate_result_row  # noqa: E402

MEAN_FIELDS = (
    ("meanTop1Hit", "top1Hit"),
    ("meanTop3Hit", "top3Hit"),
    ("meanEvidenceVerifiedRate", "evidenceVerifiedRate"),
    ("meanInputTokens", "inputTokens"),
    ("meanOutputTokens", "outputTokens"),
    ("meanLatencyMs", "latencyMs"),
)


def read_results_jsonl(path: Path | str) -> list[dict[str, object]]:
    """Read results.jsonl, skipping blank lines and validating every row's exact key set."""
    rows: list[dict[str, object]] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {line_number}: invalid JSON") from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"line {line_number}: result row must be an object")
            validate_result_row(parsed)
            rows.append(parsed)
    return rows


def _rounded_mean(values: Sequence[float]) -> float:
    return round(sum(values) / len(values), 6)


def _case_summary(rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    valid = [row for row in rows if row["contaminated"] is False]
    total_repeats = len(rows)
    valid_repeats = len(valid)
    summary: dict[str, object] = {
        "totalRepeats": total_repeats,
        "validRepeats": valid_repeats,
    }
    if valid_repeats == 0:
        summary["status"] = "excluded"
        for mean_key, _field in MEAN_FIELDS:
            summary[mean_key] = None
        return summary
    summary["status"] = "ok"
    for mean_key, field in MEAN_FIELDS:
        values = [float(row[field]) for row in valid]
        summary[mean_key] = _rounded_mean(values)
    return summary


def summarize(rows: Iterable[Mapping[str, object]]) -> dict[str, object]:
    """Compute per-case means over valid runs, then macro-average across non-excluded cases.

    Excluded cases (zero valid runs) stay listed with null means and never enter the macro average.
    """
    validated: list[Mapping[str, object]] = []
    for row in rows:
        validated.append(validate_result_row(row))

    total_runs = len(validated)
    invalid_runs = sum(1 for row in validated if row["contaminated"] is True)
    valid_runs = total_runs - invalid_runs

    by_config_cases: dict[str, dict[str, list[Mapping[str, object]]]] = {}
    for row in validated:
        config = str(row["config"])
        case_id = str(row["caseId"])
        by_config_cases.setdefault(config, {}).setdefault(case_id, []).append(row)

    by_config: dict[str, dict[str, object]] = {}
    for config in sorted(by_config_cases.keys()):
        cases_map = by_config_cases[config]
        cases_summary: dict[str, dict[str, object]] = {}
        config_rows: list[Mapping[str, object]] = []
        for case_id in sorted(cases_map.keys()):
            case_rows = cases_map[case_id]
            config_rows.extend(case_rows)
            cases_summary[case_id] = _case_summary(case_rows)
        included = sorted(
            case_id for case_id, summary in cases_summary.items() if summary["status"] == "ok"
        )
        excluded = sorted(
            case_id for case_id, summary in cases_summary.items() if summary["status"] == "excluded"
        )
        macro: dict[str, object] = {
            "includedCases": included,
            "excludedCases": excluded,
            "allExcluded": len(included) == 0,
        }
        if included:
            for mean_key, _field in MEAN_FIELDS:
                macro[mean_key] = round(
                    sum(float(cases_summary[case_id][mean_key]) for case_id in included)
                    / len(included),
                    6,
                )
        else:
            for mean_key, _field in MEAN_FIELDS:
                macro[mean_key] = None
        by_config[config] = {
            "totalRuns": len(config_rows),
            "invalidRuns": sum(1 for row in config_rows if row["contaminated"] is True),
            "validRuns": sum(1 for row in config_rows if row["contaminated"] is False),
            "cases": cases_summary,
            "macro": macro,
        }

    return {
        "totalRuns": total_runs,
        "invalidRuns": invalid_runs,
        "validRuns": valid_runs,
        "byConfig": by_config,
    }


def _format_value(value: object, digits: int = 6) -> str:
    if value is None:
        return "excluded"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def format_table(summary: Mapping[str, object]) -> str:
    """Render a compact human-readable table from a summary object."""
    headers = [
        "config",
        "case",
        "status",
        "valid/total",
        "top1",
        "top3",
        "evRate",
        "inTok",
        "outTok",
        "latencyMs",
    ]
    lines: list[str] = [
        f"total={summary['totalRuns']} invalid={summary['invalidRuns']} valid={summary['validRuns']}",
        "  ".join(headers),
    ]
    by_config = summary["byConfig"]
    if isinstance(by_config, dict):
        for config, config_summary in by_config.items():
            if not isinstance(config_summary, dict):
                continue
            cases = config_summary.get("cases")
            if isinstance(cases, dict):
                for case_id, case_summary in cases.items():
                    if not isinstance(case_summary, dict):
                        continue
                    cells = [
                        str(config),
                        str(case_id),
                        str(case_summary["status"]),
                        f"{case_summary['validRepeats']}/{case_summary['totalRepeats']}",
                        _format_value(case_summary["meanTop1Hit"]),
                        _format_value(case_summary["meanTop3Hit"]),
                        _format_value(case_summary["meanEvidenceVerifiedRate"]),
                        _format_value(case_summary["meanInputTokens"]),
                        _format_value(case_summary["meanOutputTokens"]),
                        _format_value(case_summary["meanLatencyMs"]),
                    ]
                    lines.append("  ".join(cells))
            macro = config_summary.get("macro")
            if isinstance(macro, dict):
                cells = [
                    str(config),
                    "<macro>",
                    "all_excluded" if macro["allExcluded"] else "ok",
                    "-",
                    _format_value(macro["meanTop1Hit"]),
                    _format_value(macro["meanTop3Hit"]),
                    _format_value(macro["meanEvidenceVerifiedRate"]),
                    _format_value(macro["meanInputTokens"]),
                    _format_value(macro["meanOutputTokens"]),
                    _format_value(macro["meanLatencyMs"]),
                ]
                lines.append("  ".join(cells))
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize results.jsonl from the P4 evaluator.")
    parser.add_argument("results_jsonl", help="Path to results.jsonl")
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format on stdout (default: json)",
    )
    parser.add_argument("--table", action="store_true", help="Also print the table to stderr")
    parser.add_argument(
        "--check-against",
        "--expected-file",
        dest="check_against",
        help="Fail unless the recomputed summary equals this saved summary JSON",
    )
    args = parser.parse_args(argv)
    try:
        rows = read_results_jsonl(args.results_jsonl)
        summary = summarize(rows)
        if args.check_against:
            expected = json.loads(Path(args.check_against).read_text(encoding="utf-8"))
            if expected != summary:
                print("summary does not match --check-against file", file=sys.stderr)
                return 1
        if args.format == "table":
            print(format_table(summary))
        else:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        if args.table and args.format != "table":
            print(format_table(summary), file=sys.stderr)
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"summary error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
