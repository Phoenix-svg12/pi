"""Shared P8 test helpers: real case-01 EvidenceRef/report builders and asyncio runner."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from typing import Any, Coroutine

from conftest import REPO_ROOT

from app.source import snippet_hash


def run(coro: Coroutine[Any, Any, Any]) -> Any:
    """Run one async P8 Service call without pytest-asyncio (not installed in the venv)."""
    return asyncio.run(coro)


def copy_case(target: Path, case_id: str = "case-01") -> Path:
    source = REPO_ROOT / "fixtures" / "incidents" / case_id
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)
    return target


def line_at(root: Path, source: str, line_number: int) -> str:
    lines = (root / source).read_text(encoding="utf-8").splitlines()
    return lines[line_number - 1]


def log_ref(root: Path, line_number: int = 92, **overrides: object) -> dict[str, object]:
    line = line_at(root, "app.log", line_number) if line_number <= 146 else f"missing line {line_number}"
    ref: dict[str, object] = {
        "kind": "log",
        "source": "app.log",
        "locator": {"line": line_number},
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }
    ref.update(overrides)
    return ref


def metric_ref(root: Path, line_number: int = 1) -> dict[str, object]:
    line = line_at(root, "metrics.jsonl", line_number)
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


def change_ref(root: Path, line_number: int = 1) -> dict[str, object]:
    line = line_at(root, "changes.jsonl", line_number)
    payload = json.loads(line)
    return {
        "kind": "change",
        "source": "changes.jsonl",
        "locator": {"line": line_number, "commit": payload["commit"]},
        "snippetHash": snippet_hash(line),
        "excerpt": line[:80],
    }


def make_report(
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
