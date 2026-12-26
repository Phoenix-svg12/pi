"""SQLite storage for parsed records, business dedup batches, parse idempotency, and P8 tasks."""

from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_PARSE_SCHEMA = """
PRAGMA journal_mode=WAL;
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

# P8 task table: column names stay camelCase because contracts.md section 7.2 defines them verbatim.
_TASK_SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS tasks (
    taskId TEXT PRIMARY KEY,
    runId TEXT NOT NULL UNIQUE,
    caseId TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('running', 'awaiting_confirm', 'completed', 'failed', 'interrupted')
    ),
    sessionId TEXT,
    sessionFile TEXT,
    reportJson TEXT,
    verificationJson TEXT,
    createdAt INTEGER NOT NULL,
    updatedAt INTEGER NOT NULL,
    confirmedAt INTEGER,
    confirmedBy TEXT,
    confirmationNote TEXT,
    confirmationSource TEXT CHECK (
        confirmationSource IS NULL OR confirmationSource IN ('tty', 'test', 'api')
    )
);
"""


class _SqliteStore:
    """Shared per-store SQLite connection handling with serialized write transactions."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        # Do NOT run PRAGMA journal_mode=WAL per connection: it can open a WAL read snapshot before
        # BEGIN IMMEDIATE, causing SQLITE_READONLY_SNAPSHOT once another instance commits/checkpoints.
        for pragma in ("PRAGMA busy_timeout=10000", "PRAGMA synchronous=NORMAL"):
            cur = connection.execute(pragma)
            cur.close()
        return connection

    @contextmanager
    def locked_connection(self) -> Iterator[sqlite3.Connection]:
        """Serialize access across request threads and yield a connection with autocommit."""
        with self._lock:
            connection = self._connect()
            try:
                yield connection
            finally:
                connection.close()

    @contextmanager
    def immediate_transaction(self) -> Iterator[sqlite3.Connection]:
        """Hold a SQLite write transaction for the whole read-check-write sequence.

        `BEGIN IMMEDIATE` takes the write lock up front so another connection or task service
        instance cannot interleave a state change between the check and the conditional UPDATE.
        Retries transient WAL snapshot/busy/lock contention on a fresh connection (bounded).
        Any exception inside the body rolls the transaction back; normal exit commits.
        """
        with self._lock:
            connection: sqlite3.Connection | None = None
            last_error: sqlite3.OperationalError | None = None
            for attempt in range(6):
                candidate = self._connect()
                try:
                    candidate.execute("BEGIN IMMEDIATE")
                    connection = candidate
                    break
                except sqlite3.OperationalError as exc:
                    try:
                        candidate.close()
                    except sqlite3.Error:
                        pass
                    message = str(exc).lower()
                    if not any(word in message for word in ("readonly", "locked", "busy")):
                        raise
                    last_error = exc
                    if attempt < 5:
                        time.sleep(0.02 * (attempt + 1))
            if connection is None:
                raise last_error if last_error is not None else sqlite3.OperationalError("BEGIN IMMEDIATE failed")
            try:
                yield connection
                connection.execute("COMMIT")
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            finally:
                connection.close()


class Database(_SqliteStore):
    """Per-service SQLite store for P3a parse records, dedup batches, and idempotency."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self._init_schema()

    def _init_schema(self) -> None:
        connection = self._connect()
        try:
            connection.executescript(_PARSE_SCHEMA)
        finally:
            connection.close()


class TaskDatabase(_SqliteStore):
    """Separate P8 task store so task state never shares P3a parse table logic."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self._init_schema()

    def _init_schema(self) -> None:
        connection = self._connect()
        try:
            connection.executescript(_TASK_SCHEMA)
        finally:
            connection.close()
