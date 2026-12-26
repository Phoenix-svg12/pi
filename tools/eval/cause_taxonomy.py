"""Public cross-case causeCode taxonomy shared with the TypeScript task-layer prompt.

The order and content must stay identical to CAUSE_TAXONOMY in
tools/incident-agent/src/context/cause-taxonomy.ts (locked by test_scorer.py).
"""

from __future__ import annotations

CAUSE_CODES: list[str] = [
    "DB_POOL_EXHAUSTED",
    "LOCK_CONTENTION",
    "DOWNSTREAM_TIMEOUT",
    "RETRY_STORM",
    "HEAP_OOM",
    "CPU_SATURATION",
    "THREAD_POOL_EXHAUSTED",
    "NETWORK_UNREACHABLE",
    "RATE_LIMITED",
    "QUEUE_BACKLOG",
    "DISK_FULL",
    "CACHE_STAMPEDE",
    "TLS_CERT_ERROR",
    "DNS_FAILURE",
    "DEPLOY_CRASHLOOP",
    "SLOW_QUERY",
]
