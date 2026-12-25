"""Tests for final report extraction from pi JSONL stdout."""

from __future__ import annotations

import json
import sys
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parents[1]
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

from report_extract import extract_report_from_stdout


def _report(case_id: str = "case-test", module: str = "mod-a") -> dict:
    return {
        "schemaVersion": 1,
        "caseId": case_id,
        "candidates": [
            {
                "module": module,
                "causeCode": "CAUSE_A",
                "confidence": "confirmed",
                "evidenceRefs": [],
            }
        ],
    }


def _message_end(role: str, content: list[dict], timestamp: int = 1) -> str:
    return json.dumps(
        {
            "type": "message_end",
            "message": {
                "role": role,
                "content": content,
                "usage": {"input": 1, "output": 1},
                "timestamp": timestamp,
            },
        }
    )


def _assistant_text(text: str, timestamp: int = 1) -> str:
    return _message_end("assistant", [{"type": "text", "text": text}], timestamp=timestamp)


def test_extracts_single_json_block_with_surrounding_prose() -> None:
    report = _report()
    prose = "Here is the report:\n```json\n" + json.dumps(report, indent=2) + "\n```\nDone."
    stdout = "\n".join(
        [
            json.dumps({"type": "session", "id": "s1"}),
            _message_end("assistant", [{"type": "thinking", "thinking": "..."}], timestamp=10),
            _assistant_text(prose, timestamp=20),
            json.dumps({"type": "turn_end"}),
            json.dumps({"type": "agent_settled", "aborted": False}),
        ]
    )
    result = extract_report_from_stdout(stdout)
    assert result["status"] == "ok"
    assert result["report"] == report
    assert "Here is the report" in result["rawText"]


def test_missing_block_returns_none() -> None:
    result = extract_report_from_stdout(
        "\n".join([_assistant_text("No report here."), json.dumps({"type": "agent_settled"})])
    )
    assert result["status"] == "none"
    assert result["report"] is None


def test_multiple_json_blocks_return_multiple_blocks() -> None:
    text = "```json\n{\"candidates\":[{}]}\n```\n```json\n{\"candidates\":[{}]}\n```"
    result = extract_report_from_stdout(_assistant_text(text))
    assert result["status"] == "multiple_blocks"
    assert result["report"] is None


def test_invalid_json_returns_invalid_json() -> None:
    result = extract_report_from_stdout(_assistant_text("```json\n{not json}\n```"))
    assert result["status"] == "invalid_json"
    assert result["report"] is None


def test_non_report_shapes_return_not_report() -> None:
    for body in ("[1, 2, 3]", '{"foo": 1}', '{"candidates": []}', '{"candidates": "x"}'):
        result = extract_report_from_stdout(_assistant_text(f"```json\n{body}\n```"))
        assert result["status"] == "not_report", body
        assert result["report"] is None


def test_uses_last_assistant_message_end_before_agent_settled() -> None:
    first = json.dumps(_report(module="first"))
    second = json.dumps(_report(module="second"))
    after = json.dumps(_report(module="after-settled"))
    lines = [
        json.dumps({"type": "message_end", "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}}),
        _assistant_text(f"```json\n{first}\n```", timestamp=1),
        _assistant_text(f"```json\n{second}\n```", timestamp=2),
        json.dumps({"type": "agent_settled", "aborted": False}),
        _assistant_text(f"```json\n{after}\n```", timestamp=3),
    ]
    result = extract_report_from_stdout(lines)
    assert result["status"] == "ok"
    assert result["report"]["candidates"][0]["module"] == "second"


def test_agent_settled_before_any_message_returns_none() -> None:
    lines = [
        json.dumps({"type": "agent_settled", "aborted": False}),
        _assistant_text("```json\n" + json.dumps(_report()) + "\n```"),
    ]
    result = extract_report_from_stdout(lines)
    assert result["status"] == "none"
    assert result["report"] is None


def test_ignores_malformed_lines_and_other_events() -> None:
    report = _report()
    lines = [
        "not json at all",
        json.dumps({"type": "tool_execution_end", "toolCallId": "x"}),
        _assistant_text("```json\n" + json.dumps(report) + "\n```", timestamp=5),
    ]
    result = extract_report_from_stdout(lines)
    assert result["status"] == "ok"
    assert result["report"] == report
