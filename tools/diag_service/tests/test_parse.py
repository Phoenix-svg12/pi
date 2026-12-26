"""Tests for /parse validation, format parsing, evidence refs, paths, idempotency, and streaming."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tracemalloc
from pathlib import Path

from conftest import ServiceLauncher, ServiceProcess


def _normalized_lines(path: Path) -> list[str]:
    text = path.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    pieces = text.split("\n")
    if pieces and pieces[-1] == "":
        pieces.pop()
    return pieces


def _sha256_line(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _db_counts(db_path: Path) -> dict[str, int]:
    connection = sqlite3.connect(db_path)
    try:
        counts: dict[str, int] = {}
        for table in ("parsed_records", "parse_batches", "parse_idempotency"):
            counts[table] = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        return counts
    finally:
        connection.close()


def _assert_ref_matches_line(ref: dict, expected_kind: str, source: str, line_no: int, line: str) -> None:
    assert ref["kind"] == expected_kind
    assert ref["source"] == source
    assert ref["locator"]["line"] == line_no
    assert ref["snippetHash"] == _sha256_line(line)
    assert isinstance(ref["excerpt"], str)
    assert "verifiedExcerpt" not in ref
    assert "root" not in ref


def test_parse_log_returns_contract_shape_and_evidence(service: ServiceProcess) -> None:
    status, payload = service.post("/parse", service.diagnostic_body("app.log"))
    assert status == 200
    assert set(payload.keys()) == {
        "schemaVersion",
        "found",
        "source",
        "format",
        "totalLines",
        "recordCount",
        "anomalies",
        "evidenceRefs",
    }
    assert payload["schemaVersion"] == 1
    assert payload["found"] is True
    assert payload["source"] == "app.log"
    assert payload["format"] == "log"
    assert payload["totalLines"] == 146
    assert payload["recordCount"] == 146

    lines = _normalized_lines(service.root / "app.log")
    assert len(lines) == 146
    assert isinstance(payload["anomalies"], list) and payload["anomalies"]
    for anomaly in payload["anomalies"]:
        assert set(anomaly.keys()) == {"kind", "summary", "windowStart", "windowEnd", "evidenceRefs"}
        assert isinstance(anomaly["kind"], str) and anomaly["kind"]
        assert isinstance(anomaly["summary"], str) and anomaly["summary"]
        assert anomaly["windowStart"] is None or isinstance(anomaly["windowStart"], str)
        assert anomaly["windowEnd"] is None or isinstance(anomaly["windowEnd"], str)
        assert isinstance(anomaly["evidenceRefs"], list) and anomaly["evidenceRefs"]

    assert payload["evidenceRefs"]
    for ref in payload["evidenceRefs"]:
        assert set(ref.keys()) == {"kind", "source", "locator", "snippetHash", "excerpt"}
        assert ref["kind"] == "log"
        assert ref["source"] == "app.log"
        assert set(ref["locator"].keys()) == {"line"}
        line_no = ref["locator"]["line"]
        assert 1 <= line_no <= len(lines)
        _assert_ref_matches_line(ref, "log", "app.log", line_no, lines[line_no - 1])


def test_parse_metric_and_change_locators_match_lines(service: ServiceProcess) -> None:
    status, payload = service.post(
        "/parse",
        service.diagnostic_body("metrics.jsonl", idempotency_key="run-test:metric"),
    )
    assert status == 200
    assert payload["format"] == "metric"
    assert payload["totalLines"] == 45
    assert payload["recordCount"] == 45
    assert payload["found"] is True
    metric_lines = _normalized_lines(service.root / "metrics.jsonl")
    assert payload["evidenceRefs"]
    for ref in payload["evidenceRefs"]:
        assert ref["kind"] == "metric"
        assert ref["source"] == "metrics.jsonl"
        line_no = ref["locator"]["line"]
        assert set(ref["locator"].keys()) == {"line", "metric", "labels", "ts"}
        record = json.loads(metric_lines[line_no - 1])
        assert ref["locator"]["metric"] == record["metric"]
        assert ref["locator"]["labels"] == record["labels"]
        assert ref["locator"]["ts"] == record["ts"]
        _assert_ref_matches_line(ref, "metric", "metrics.jsonl", line_no, metric_lines[line_no - 1])

    status, payload = service.post(
        "/parse",
        service.diagnostic_body("changes.jsonl", idempotency_key="run-test:change"),
    )
    assert status == 200
    assert payload["format"] == "change"
    assert payload["totalLines"] == 2
    assert payload["recordCount"] == 2
    change_lines = _normalized_lines(service.root / "changes.jsonl")
    assert payload["evidenceRefs"]
    for ref in payload["evidenceRefs"]:
        assert ref["kind"] == "change"
        assert ref["source"] == "changes.jsonl"
        line_no = ref["locator"]["line"]
        assert set(ref["locator"].keys()) == {"line", "commit"}
        record = json.loads(change_lines[line_no - 1])
        assert ref["locator"]["commit"] == record["commit"]
        _assert_ref_matches_line(ref, "change", "changes.jsonl", line_no, change_lines[line_no - 1])


def test_crlf_and_cr_lines_are_normalized_before_hash(service: ServiceProcess) -> None:
    crlf = service.root / "crlf.log"
    crlf.write_bytes(
        b"2026-12-20T13:55:00.000Z ERROR [svc] failure one\r\n"
        b"2026-12-20T13:55:01.000Z INFO  [svc] ok\r"
        b"2026-12-20T13:55:02.000Z ERROR [svc] failure two"
    )
    status, payload = service.post("/parse", service.diagnostic_body("crlf.log", idempotency_key="k-crlf"))
    assert status == 200
    assert payload["totalLines"] == 3
    assert payload["recordCount"] == 3
    assert payload["evidenceRefs"]
    expected = [
        "2026-12-20T13:55:00.000Z ERROR [svc] failure one",
        "2026-12-20T13:55:01.000Z INFO  [svc] ok",
        "2026-12-20T13:55:02.000Z ERROR [svc] failure two",
    ]
    for ref in payload["evidenceRefs"]:
        line_no = ref["locator"]["line"]
        assert ref["snippetHash"] == _sha256_line(expected[line_no - 1])
        assert "\r" not in ref["excerpt"]


def test_parse_without_anomalies_is_200_and_anomaly_found_false(service: ServiceProcess) -> None:
    clean = service.root / "clean.log"
    clean.write_text(
        "\n".join(
            f"2026-12-20T13:55:{i:02d}.000Z INFO  [svc] request ok seq={i}" for i in range(10)
        )
        + "\n",
        encoding="utf-8",
    )
    status, payload = service.post("/parse", service.diagnostic_body("clean.log", idempotency_key="k-clean"))
    assert status == 200
    assert payload["found"] is True
    assert payload["totalLines"] == 10
    assert payload["recordCount"] == 10
    assert payload["anomalies"] == []
    assert payload["evidenceRefs"] == []

    status, payload = service.post("/anomaly", service.diagnostic_body("clean.log", idempotency_key="k-clean-a"))
    assert status == 200
    assert payload == {
        "schemaVersion": 1,
        "found": False,
        "source": "clean.log",
        "anomalies": [],
        "evidenceRefs": [],
    }


def test_idempotent_replay_and_business_dedup(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log", idempotency_key="run-test:call-1")
    status1, first = service.post("/parse", body)
    status2, second = service.post("/parse", body)
    assert status1 == 200 and status2 == 200
    assert first == second
    counts = _db_counts(service.db_path)
    assert counts == {"parsed_records": 146, "parse_batches": 1, "parse_idempotency": 1}

    # Same business key (runId, caseToken, canonicalPath, optionsHash) with a new toolCallId
    # must not duplicate parsed records.
    body2 = service.diagnostic_body("app.log", idempotency_key="run-test:call-2")
    status3, third = service.post("/parse", body2)
    assert status3 == 200
    assert third == first
    counts = _db_counts(service.db_path)
    assert counts == {"parsed_records": 146, "parse_batches": 1, "parse_idempotency": 2}


def test_same_key_different_body_returns_409_4009(service: ServiceProcess) -> None:
    body = service.diagnostic_body("app.log", idempotency_key="run-test:same-key")
    status, _ = service.post("/parse", body)
    assert status == 200

    status, payload = service.post(
        "/parse",
        {**body, "path": "metrics.jsonl"},
    )
    assert status == 409
    assert payload["error"]["code"] == 4009
    assert set(payload.keys()) == {"error"}
    assert set(payload["error"].keys()) == {"code", "message"}
    assert _db_counts(service.db_path) == {
        "parsed_records": 146,
        "parse_batches": 1,
        "parse_idempotency": 1,
    }

    status, payload = service.post(
        "/parse",
        {**body, "runId": "other-run"},
    )
    assert status == 409
    assert payload["error"]["code"] == 4009


def test_path_escape_missing_and_symlink_are_rejected(service: ServiceProcess, tmp_path: Path) -> None:
    outside = tmp_path / "outside.log"
    outside.write_text("2026-12-20T13:55:00.000Z ERROR [svc] secret\n", encoding="utf-8")

    inside_before_escape = service.root / "sub"
    inside_before_escape.mkdir(exist_ok=True)
    symlink = inside_before_escape / "link.log"
    try:
        os.symlink(outside, symlink)
    except OSError:
        symlink = None  # pragma: no cover - environment without symlink privilege

    sensitive = service.root / ".env"
    sensitive.write_text("SECRET=1\n", encoding="utf-8")

    cases = [
        str(outside),
        "../outside.log",
        "sub/../../outside.log",
        "missing.log",
        "sub",
        ".env",
    ]
    if symlink is not None:
        cases.append("sub/link.log")

    for index, bad_path in enumerate(cases):
        status, payload = service.post(
            "/parse",
            service.diagnostic_body(bad_path, idempotency_key=f"bad-{index}"),
        )
        assert status == 400, (bad_path, status, payload)
        assert payload["error"]["code"] == 4001


def test_different_roots_and_tokens_are_isolated(
    service_factory: ServiceLauncher,
    tmp_path: Path,
) -> None:
    root_a = tmp_path / "root-a"
    root_b = tmp_path / "root-b"
    root_a.mkdir()
    root_b.mkdir()
    (root_a / "only-a.log").write_text(
        "2026-12-20T13:55:00.000Z ERROR [a] failure a\n", encoding="utf-8"
    )
    (root_b / "only-b.log").write_text(
        "2026-12-20T13:55:00.000Z ERROR [b] failure b\n", encoding="utf-8"
    )

    svc_a = service_factory.start(root=root_a, token="token-a")
    svc_b = service_factory.start(root=root_b, token="token-b")

    status_a, payload_a = svc_a.post("/parse", svc_a.diagnostic_body("only-a.log", idempotency_key="a:1"))
    assert status_a == 200
    assert payload_a["source"] == "only-a.log"
    assert payload_a["evidenceRefs"][0]["snippetHash"] == _sha256_line(
        "2026-12-20T13:55:00.000Z ERROR [a] failure a"
    )

    status_b, payload_b = svc_b.post("/parse", svc_b.diagnostic_body("only-b.log", idempotency_key="b:1"))
    assert status_b == 200
    assert payload_b["source"] == "only-b.log"

    # Each service only resolves inside its own configured root.
    for bad_path in ("../root-b/only-b.log", str(root_b / "only-b.log")):
        status, payload = svc_a.post(
            "/parse",
            svc_a.diagnostic_body(bad_path, idempotency_key=f"a-bad-{len(bad_path)}"),
        )
        assert status == 400
        assert payload["error"]["code"] == 4001

    # A token from another case configuration is rejected.
    status, payload = svc_a.post(
        "/parse",
        svc_a.diagnostic_body("only-a.log", idempotency_key="a:wrong", token="token-b"),
    )
    assert status == 401
    assert payload["error"]["code"] == 4003


def test_idempotency_cache_is_isolated_by_case_token(
    service_factory: ServiceLauncher,
    tmp_path: Path,
) -> None:
    root_a = tmp_path / "iso-a"
    root_b = tmp_path / "iso-b"
    root_a.mkdir()
    root_b.mkdir()
    (root_a / "app.log").write_text(
        "2026-12-20T13:55:00.000Z ERROR [a] failure a\n", encoding="utf-8"
    )
    (root_b / "app.log").write_text(
        "2026-12-20T13:55:00.000Z ERROR [b] failure b\n", encoding="utf-8"
    )
    shared_db = tmp_path / "shared.db"
    svc_a = service_factory.start(root=root_a, token="token-iso-a", db_path=shared_db)
    svc_b = service_factory.start(root=root_b, token="token-iso-b", db_path=shared_db)

    body_a = svc_a.diagnostic_body("app.log", idempotency_key="same-key")
    body_b = svc_b.diagnostic_body("app.log", idempotency_key="same-key")
    status_a, payload_a = svc_a.post("/parse", body_a)
    status_b, payload_b = svc_b.post("/parse", body_b)
    assert status_a == 200 and status_b == 200
    assert payload_a["source"] == "app.log"
    assert payload_b["source"] == "app.log"
    assert payload_a["evidenceRefs"] != payload_b["evidenceRefs"]
    assert _db_counts(shared_db) == {
        "parsed_records": 2,
        "parse_batches": 2,
        "parse_idempotency": 2,
    }


def test_large_file_is_streamed_not_read_all_at_once(
    service: ServiceProcess,
    tmp_path: Path,
    monkeypatch,
) -> None:
    from app.diag import scan_source

    big_path = tmp_path / "big.log"
    line = "2026-12-20T15:00:00.000Z INFO  [gateway-svc] request handled path=/api/v1/feed status=200 costMs=20"
    with big_path.open("w", encoding="utf-8", newline="\n") as handle:
        for _ in range(120_000):
            handle.write(line)
            handle.write("\n")
    file_size = big_path.stat().st_size
    assert file_size > 8_000_000

    def _forbidden_read_all(*_args, **_kwargs):
        raise AssertionError("must not read the entire file into memory")

    monkeypatch.setattr(Path, "read_text", _forbidden_read_all)
    monkeypatch.setattr(Path, "read_bytes", _forbidden_read_all)

    tracemalloc.start()
    try:
        scan = scan_source(big_path, "big.log")
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert scan.total_lines == 120_000
    assert scan.record_count == 120_000
    assert scan.anomalies == []
    assert peak < file_size / 2

    # The HTTP path also handles a moderately large file while inserting per line.
    http_big = service.root / "medium.log"
    with http_big.open("w", encoding="utf-8", newline="\n") as handle:
        for i in range(5_000):
            handle.write(
                f"2026-12-20T15:00:00.000Z INFO  [gateway-svc] request handled seq={i} costMs=20\n"
            )
    status, payload = service.post(
        "/parse",
        service.diagnostic_body("medium.log", idempotency_key="run-test:medium"),
    )
    assert status == 200
    assert payload["totalLines"] == 5_000
    assert payload["recordCount"] == 5_000
    counts = _db_counts(service.db_path)
    assert counts["parsed_records"] == 5_000