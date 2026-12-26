"""Extract the final incident report JSON block from pi's JSONL stdout."""

from __future__ import annotations

import json
import re
from typing import Iterable

JSON_FENCE_RE = re.compile(r"```json[ \t]*\r?\n?([\s\S]*?)```")


def extract_report_from_stdout(stdout: str | Iterable[str]) -> dict[str, object]:
    """Extract the single fenced JSON report from the last assistant message_end before agent_settled.

    Parsing stops at the first `agent_settled` event (if any). Malformed stdout lines are ignored.
    Returns `{"status": ..., "report": dict | None, "rawText": str}` where status is one of
    `ok`, `none`, `multiple_blocks`, `invalid_json`, `not_report`. Never raises on content issues.
    """
    if isinstance(stdout, str):
        lines = stdout.splitlines()
    else:
        lines = list(stdout)

    last_text = ""
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        event_type = event.get("type")
        if event_type == "agent_settled":
            break
        if event_type != "message_end":
            continue
        message = event.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        content = message.get("content")
        texts: list[str] = []
        if isinstance(content, list):
            for block in content:
                if (
                    isinstance(block, dict)
                    and block.get("type") == "text"
                    and isinstance(block.get("text"), str)
                ):
                    texts.append(block["text"])
        last_text = "\n".join(texts)

    result: dict[str, object] = {"status": "none", "report": None, "rawText": last_text}
    matches = JSON_FENCE_RE.findall(last_text)
    if len(matches) == 0:
        return result
    if len(matches) > 1:
        result["status"] = "multiple_blocks"
        return result
    try:
        parsed = json.loads(matches[0].strip())
    except json.JSONDecodeError:
        result["status"] = "invalid_json"
        return result
    if not isinstance(parsed, dict):
        result["status"] = "not_report"
        return result
    candidates = parsed.get("candidates")
    if not isinstance(candidates, list) or len(candidates) < 1:
        result["status"] = "not_report"
        return result
    result["status"] = "ok"
    result["report"] = parsed
    return result
