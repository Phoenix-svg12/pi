"""Tests for summarize_results.py: partial invalidation, macro averaging, and CLI recomputation."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

EVAL_DIR = Path(__file__).resolve().parents[1]
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

from scorer import build_result_row  # noqa: E402
from summarize_results import read_results_jsonl, summarize  # noqa: E402


def _row(
    case_id: str,
    repeat_index: int,
    *,
    config: str = "full",
    top1: int = 0,
    top3: int = 0,
    rate: float = 0.0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    latency_ms: int = 0,
    contaminated: bool = False,
) -> dict:
    return build_result_row(
        run_id=f"{config}-{case_id}-r{repeat_index}",
        case_id=case_id,
        config=config,
        repeat_index=repeat_index,
        top1_hit=top1,
        top3_hit=top3,
        evidence_verified_rate=rate,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        latency_ms=latency_ms,
        contaminated=contaminated,
    )


def _full_rows() -> list[dict]:
    return [
        # case-a: 2 valid + 1 contaminated; contaminated values must be ignored.
        _row("case-a", 0, top1=1, top3=1, rate=0.8, input_tokens=100, output_tokens=10, latency_ms=1000),
        _row(
            "case-a",
            1,
            top1=0,
            top3=0,
            rate=0.0,
            input_tokens=9999,
            output_tokens=9999,
            latency_ms=9999,
            contaminated=True,
        ),
        _row("case-a", 2, top1=0, top3=1, rate=0.4, input_tokens=300, output_tokens=30, latency_ms=3000),
        # case-b: all 3 runs contaminated -> excluded from macro, means null.
        _row("case-b", 0, top1=1, rate=1.0, contaminated=True),
        _row("case-b", 1, top1=1, rate=1.0, contaminated=True),
        _row("case-b", 2, top1=1, rate=1.0, contaminated=True),
        # case-c: 3 valid runs.
        _row("case-c", 0, top1=1, top3=1, rate=0.2, input_tokens=50, output_tokens=5, latency_ms=500),
        _row("case-c", 1, top1=1, top3=1, rate=0.4, input_tokens=50, output_tokens=5, latency_ms=500),
        _row("case-c", 2, top1=1, top3=1, rate=0.6, input_tokens=50, output_tokens=5, latency_ms=500),
    ]


def test_partial_invalidation_and_exclusion() -> None:
    rows = _full_rows()
    summary = summarize(rows)
    assert summary["totalRuns"] == 9
    assert summary["invalidRuns"] == 4
    assert summary["validRuns"] == 5

    full = summary["byConfig"]["full"]
    assert full["totalRuns"] == 9
    assert full["invalidRuns"] == 4
    assert full["validRuns"] == 5

    case_a = full["cases"]["case-a"]
    assert case_a["totalRepeats"] == 3
    assert case_a["validRepeats"] == 2
    assert case_a["status"] == "ok"
    assert case_a["meanTop1Hit"] == 0.5
    assert case_a["meanTop3Hit"] == 1.0
    assert case_a["meanEvidenceVerifiedRate"] == 0.6
    assert case_a["meanInputTokens"] == 200.0
    assert case_a["meanOutputTokens"] == 20.0
    assert case_a["meanLatencyMs"] == 2000.0

    case_b = full["cases"]["case-b"]
    assert case_b["totalRepeats"] == 3
    assert case_b["validRepeats"] == 0
    assert case_b["status"] == "excluded"
    for key in (
        "meanTop1Hit",
        "meanTop3Hit",
        "meanEvidenceVerifiedRate",
        "meanInputTokens",
        "meanOutputTokens",
        "meanLatencyMs",
    ):
        assert case_b[key] is None

    macro = full["macro"]
    assert macro["includedCases"] == ["case-a", "case-c"]
    assert macro["excludedCases"] == ["case-b"]
    assert macro["allExcluded"] is False
    assert macro["meanTop1Hit"] == 0.75
    assert macro["meanTop3Hit"] == 1.0
    assert macro["meanEvidenceVerifiedRate"] == 0.5
    assert macro["meanInputTokens"] == 125.0
    assert macro["meanOutputTokens"] == 12.5
    assert macro["meanLatencyMs"] == 1250.0
    # Pooled top1 over valid runs would be 4/5 = 0.8; macro must not equal pooled.
    assert macro["meanTop1Hit"] != 0.8


def test_configs_are_grouped_and_all_excluded_config_has_null_macro() -> None:
    rows = [
        _row("case-a", 0, config="full", top1=1, top3=1, rate=1.0),
        _row("case-a", 1, config="full", top1=0, top3=1, rate=0.5),
        _row("case-a", 0, config="p7_off", top1=1, top3=1, rate=0.2),
        _row("case-a", 1, config="p7_off", top1=1, top3=1, rate=0.4),
        _row("case-b", 0, config="p7_off", top1=1, rate=1.0, contaminated=True),
    ]
    summary = summarize(rows)
    assert set(summary["byConfig"].keys()) == {"full", "p7_off"}
    assert summary["byConfig"]["full"]["macro"]["meanTop1Hit"] == 0.5
    assert summary["byConfig"]["full"]["macro"]["includedCases"] == ["case-a"]
    assert summary["byConfig"]["full"]["macro"]["excludedCases"] == []
    p7 = summary["byConfig"]["p7_off"]
    assert p7["totalRuns"] == 3
    assert p7["invalidRuns"] == 1
    assert p7["validRuns"] == 2
    assert p7["cases"]["case-b"]["status"] == "excluded"
    assert p7["macro"]["includedCases"] == ["case-a"]
    assert p7["macro"]["excludedCases"] == ["case-b"]
    assert p7["macro"]["meanTop1Hit"] == 1.0
    assert p7["macro"]["meanEvidenceVerifiedRate"] == 0.3

    all_bad = summarize(
        [
            _row("case-b", 0, config="only", top1=1, contaminated=True),
            _row("case-b", 1, config="only", top1=1, contaminated=True),
        ]
    )
    macro = all_bad["byConfig"]["only"]["macro"]
    assert macro["allExcluded"] is True
    assert macro["includedCases"] == []
    assert macro["excludedCases"] == ["case-b"]
    assert macro["meanTop1Hit"] is None
    assert macro["meanInputTokens"] is None


def test_cli_reproduces_summary_and_validates_result_keys(tmp_path: Path) -> None:
    rows = _full_rows()
    results_path = tmp_path / "results.jsonl"
    results_path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n\n", encoding="utf-8"
    )
    script = EVAL_DIR / "summarize_results.py"
    completed = subprocess.run(
        [sys.executable, str(script), str(results_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    cli_summary = json.loads(completed.stdout)
    assert cli_summary == summarize(rows)
    assert read_results_jsonl(results_path) == rows

    expected_path = tmp_path / "summary.json"
    expected_path.write_text(completed.stdout, encoding="utf-8")
    check_ok = subprocess.run(
        [sys.executable, str(script), str(results_path), "--check-against", str(expected_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_ok.returncode == 0, check_ok.stderr
    expected_path.write_text(json.dumps({"different": True}), encoding="utf-8")
    check_bad = subprocess.run(
        [sys.executable, str(script), str(results_path), "--check-against", str(expected_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_bad.returncode == 1

    table = subprocess.run(
        [sys.executable, str(script), str(results_path), "--format", "table"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert table.returncode == 0, table.stderr
    assert "<macro>" in table.stdout
    assert "case-a" in table.stdout

    extra_row = dict(rows[0])
    extra_row["extraKey"] = 1
    extra_path = tmp_path / "extra.jsonl"
    extra_path.write_text(json.dumps(extra_row) + "\n", encoding="utf-8")
    bad_extra = subprocess.run(
        [sys.executable, str(script), str(extra_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_extra.returncode != 0
    assert "key set mismatch" in bad_extra.stderr

    missing_row = dict(rows[0])
    del missing_row["latencyMs"]
    missing_path = tmp_path / "missing.jsonl"
    missing_path.write_text(json.dumps(missing_row) + "\n", encoding="utf-8")
    bad_missing = subprocess.run(
        [sys.executable, str(script), str(missing_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_missing.returncode != 0

    invalid_json_path = tmp_path / "invalid.jsonl"
    invalid_json_path.write_text("{not json}\n", encoding="utf-8")
    bad_json = subprocess.run(
        [sys.executable, str(script), str(invalid_json_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_json.returncode != 0
    with pytest.raises(ValueError):
        read_results_jsonl(invalid_json_path)
