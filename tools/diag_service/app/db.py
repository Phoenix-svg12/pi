"""SQLite storage for parsed records, business dedup batches, and parse idempotency."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS parse_idempotency (
    case_token TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (case_token, idempotency_key)
);

CREATE TABLE IF NOT EXISTS parse_batches (
    run_id TEXT NOT NULL,
    case_token TEXT NOT NULL,
    canonical_path TEXT NOT NULL,
    options_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    format TEXT NOT NULL,
    total_lines INTEGER NOT NULL,
    record_count INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, case_token, canonical_path, options_hash)
);

CREATE TABLE IF NOT EXISTS parsed_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    case_token TEXT NOT NULL,
    canonical_path TEXT NOT NULL,
    options_hash TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    record_type TEXT NOT NULL,
    locator_json TEXT NOT NULL,
    snippet_hash TEXT NOT NULL,
    payload_text TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_parsed_records_batch
    ON parsed_records(run_id, case_token, canonical_path, options_hash);
"""


class Database:
    """Per-service SQLite store with serialized write transactions."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        return connection

    def _init_schema(self) -> None:
        connection = self._connect()
        try:
            connection.executescript(_SCHEMA)
        finally:
            connection.close()

    @contextmanager
    def locked_connection(self) -> Iterator[sqlite3.Connection]:
        """Serialize access across request threads and yield a connection with autocommit."""
        with self._lock:
            connection = self._connect()
            try:
                yield connection
            finally:
                connection.close()
