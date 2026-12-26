# Contracts

Single source of truth for interfaces, schemas, enums, flags, and file formats.
Any field change must bump `schemaVersion`, update this document first, and update the contract tests in the same change.
`docs/plan.md` links here and does not duplicate field tables.

## Metadata

| Field | Value |
|---|---|
| `schemaVersion` | `1` |
| `PI_UPSTREAM_BASE_SHA` | `8c9aa787aa4c4f57491f692a10b56f9bd355732b` |
| `SANDBOX_BRANCH` | `B` (no true container/VM sandbox; host application-layer protection) |
| Runtime model | `provider=deepseek`, `model=deepseek-flash`, `thinking=low` |
| Temperature | `not_fixed_cli_unsupported` |
| CLI | global `pi` `1.11.0`, loaded with `-e <extension.ts> --no-extensions` |
| Report delivery | final assistant reply text contains exactly one `json` fenced code block; no files written by the Agent |

`runId` is the trace primary key. `caseId` is only an attribute label; repeated runs of the same case have distinct `runId`s and must not be merged.

## 1. Directories, roots, and deployment topology

### 1.1 Two roots (strictly separate)

| Root | Meaning | Access |
|---|---|---|
| `allowedReadRoot` | Per-run copy of the case input directory (`app.log`, `metrics.jsonl`, `changes.jsonl`) | Read-only. Built-in read/grep/find/ls and bash read operands must resolve inside it. Writes are L4. |
| `allowedWriteScratchRoot` | Per-run empty writable scratch directory (for example `.sandbox-scratch/` or a run-local `scratch/`) | Only ordinary-file writes inside this root via built-in `write`/`edit` are L3. Any other write is L4. |

Rules:

- Both roots are absolute directories resolved with real paths before policy checks.
- `allowedWriteScratchRoot` must not equal, contain, or be contained in `allowedReadRoot`.
- Paths are checked after resolving `.`/`..` and symlinks. A resolved path outside its allowed root is blocked (L4 for writes, L4 for reads outside `allowedReadRoot`).
- Sensitive-file blacklist is rejected even inside `allowedReadRoot`: `.env`, `.env.*`, private keys (`id_rsa*`, `*.pem`, `*.key`), credential files, and any configured answer directory.
- The private answer directory is outside the repository and outside both roots; it is supplied only to the evaluator process at scoring time and is never mounted, copied into `allowedReadRoot`, referenced in runtime config, or written into docs, prompts, code constants, or traces.
- All shell redirections (`>`, `>>`, `tee`, `&>`, `2>file`, etc.) are L4. Only the exact literal tokens `2>&1` and `2>/dev/null` are allowed, inherit the parent command's level, and never write a file.
- Shell L3 writes do not exist. L3 writes only use built-in `write`/`edit` against ordinary files inside `allowedWriteScratchRoot`.

### 1.2 Deployment topology (`SANDBOX_BRANCH = B`)

- `pi` and the Python diagnostic service both run on the host (Windows), not in a container.
- The Python service binds `127.0.0.1` only and is started with a static per-run config: `allowedRoot = allowedReadRoot`, unique `caseToken`, no dynamic root/token management endpoints.
- This is **application-layer protection**, not a container sandbox and not an OS sandbox. Documentation and reports must use those words.
- Pi passes only `{ path }` to model-visible diagnostic tools. The wrapper injects `caseToken`, `runId`, and `idempotencyKey` into the HTTP body. `caseToken` is never placed in the model prompt, tool schema, bash environment, or trace.
- The model cannot call `confirm` as a tool. Any future `confirm --task` CLI reads real human input from `/dev/tty` (or an official interactive UI); non-TTY stdin is rejected. P1 blocks `confirm` invoked through bash. No tool named `confirm` is registered.

### 1.3 Runtime configuration (`incident-config`)

The wrapper generates one JSON file per run outside `allowedReadRoot` (outside the repo or in a gitignored run directory), passes its absolute path with `--incident-config <path>` to the extension, and starts the Python service with the same config. The extension reads it via the registered extension flag `--incident-config` after `session_start`; it is never sent to the model and is never exported to bash child environments. If the file is missing, malformed, or violates these constraints, the extension fails closed (all model tool calls blocked; no prompt/secret leakage).

| Field | Type | Required | Rule |
|---|---|---|---|
| `schemaVersion` | integer | yes | `1` |
| `runId` | string | yes | Non-empty; `[A-Za-z0-9._-]+`; trace primary key |
| `caseId` | string | yes | Non-empty |
| `allowedReadRoot` | string | yes | Absolute existing directory; read-only case copy |
| `allowedWriteScratchRoot` | string | yes | Absolute existing directory; disjoint from read root |
| `diagnostic.baseUrl` | string | yes | `http://127.0.0.1:<port>` |
| `diagnostic.parseDbPath` | string | yes | Absolute SQLite path for parsed records/idempotency; per-run or case-isolated |
| `diagnostic.caseToken` | string | yes | Non-empty random per-run token; never logged |
| `diagnostic.timeoutMs` | integer | yes | Per HTTP attempt timeout; default `3000` |
| `diagnostic.maxRetries` | integer | yes | Retries after first attempt; default `1` (max 2 attempts) |
| `diagnostic.circuit.failureThreshold` | integer | yes | Consecutive failed diagnostic calls; default `3` |
| `diagnostic.circuit.failureWindowMs` | integer | yes | Window for consecutive calls; default `60000` |
| `diagnostic.circuit.openMs` | integer | yes | Open cooldown before half-open (positive integer `> 0`, rejected if `<= 0` by both extension and service); default `30000` |
| `trace.rawRunJsonlPath` | string | yes | Absolute path of this run's terminal event JSONL; single writer |
| `trace.policyAuditPath` | string | yes | Absolute path of P1 audit JSONL; local, not public manifest |
| `tasks.dbPath` | string | yes | Absolute SQLite path for P8 task tables (may be unused when P8 task state is off) |
| `features.P1_ENABLED` | boolean | no | Default `true`; must be `true` on branch B |
| `features.P2_ENABLED` | boolean | no | Default `true` |
| `features.P7_ENABLED` | boolean | no | Default `true` |
| `features.P8_TASK_STATE_ENABLED` | boolean | no | Default `true` |
| `features.P8_COMPLETION_GATE_ENABLED` | boolean | no | Default `true`; P4 sets `false` |
| `features.P3_RETRY_ENABLED` | boolean | no | Default `true` |
| `features.P3_CIRCUIT_BREAKER_ENABLED` | boolean | no | Default `true` |
| `limits.maxToolResultLines` | integer | no | Default `60` |
| `limits.maxToolResultBytes` | integer | no | Default `8192` |
| `limits.grepMaxHits` | integer | no | Default `100` |
| `shell.dialect` | string | yes | Must be `"git-bash"` |
| `shell.verified` | boolean | yes | Preflight verified the resolved bash backend is Git Bash; if `false` or dialect differs, all bash calls are L4 |

The extension config validation rejects `P8_COMPLETION_GATE_ENABLED=true` with `P8_TASK_STATE_ENABLED=false`. On branch B, `P1_ENABLED=false` is rejected at startup.

## 2. EvidenceRef, verification, and report

### 2.1 EvidenceRef

`EvidenceRef` is the only evidence pointer format. A valid locator plus hash proves that the line exists and matches the text; it does **not** prove semantic support for the claim.

| Field | Type | Required | Rule |
|---|---|---|---|
| `kind` | string enum | yes | `log` \| `metric` \| `change` |
| `source` | string | yes | Stable logical relative path (for example `app.log`). Use `/` separators; no leading root, no `..`, never an absolute temp path. Physical path is resolved by the service/scorer under `allowedReadRoot`. |
| `locator` | object tagged by `kind` | yes | See table below |
| `snippetHash` | string | yes | Lowercase hex SHA-256 (64 chars) of the source line's UTF-8 text after newline normalization: UTF-8 read, CRLF/CR normalized to LF, lines split on LF, line number is 1-based, hash excludes the terminating LF. For NDJSON lines the whole line is one complete JSON object. |
| `excerpt` | string | yes | Model-supplied short excerpt. For display it is ignored; the verifier never treats it as proof. |
| `verifiedExcerpt` | string | no | Generated only by the verifier from the verified source line, truncated to at most 240 Unicode code points (append `…` when truncated). Any model-supplied value is stripped before verification. |

`locator` by `kind`:

| `kind` | Locator fields |
|---|---|
| `log` | `{ "line": integer >= 1 }` |
| `metric` | `{ "line": integer >= 1, "metric": string, "labels": object, "ts": string }` |
| `change` | `{ "line": integer >= 1, "commit": string }` |

Offline scoring does not depend on the deleted run directory. The evaluator maps `(caseId, source)` to the unchanged original input copy under `fixtures/incidents/` (or a private corpus) and checks the manifest's `inputFileSha256` for that file.

### 2.2 Report contract (model final reply and P2 output)

The final assistant reply must contain exactly one fenced JSON block tagged `json` (leading/trailing whitespace allowed; no other prose inside the final message). The block parses to:

```json
{
  "schemaVersion": 1,
  "caseId": "case-01",
  "candidates": [
    {
      "module": "string",
      "causeCode": "string",
      "confidence": "confirmed | speculative | unchecked",
      "summary": "optional string",
      "evidenceRefs": [ /* EvidenceRef[] */ ]
    }
  ]
}
```

Rules:

- `candidates` is required, length 1..5, in ranked order; index 0 is the primary root cause.
- `confidence` on the wire from the model is `confirmed` or `speculative`; `unchecked` is produced by P2 on failure/disabled/unknown input.
- `summary` is optional; `evidenceRefs` is required (may be empty).
- Model-supplied `verifiedExcerpt` values are always removed before P2 processing.
- `top1Hit`: `candidates[0].module` is in the private answer's `grading.moduleMatch` and `candidates[0].causeCode` is in `acceptableCauseCodes` → `1`, else `0`.
- `top3Hit`: any of the first 3 candidates satisfies the same condition → `1`, else `0`.
- `evidenceVerifiedRate`: for the run, `verifiedEvidenceRefCount / totalEvidenceRefCount` over all candidates' `evidenceRefs`, where a ref is verified only when all three checks pass (source allowed, line exists, `snippetHash` matches). If total refs is 0, the rate is `0.0`.

### 2.3 P2 verification and label rewriting

Pure functions in the service (`verifyEvidence`, `hasVerifiableEvidence`) must be callable by the offline scorer's independent implementation and by P8 without reading `P2_ENABLED`. The offline scorer is a separate implementation and must not import the runtime P2 module.

Three-layer check for one `EvidenceRef`:

1. `source` is in the case source whitelist and resolves under `allowedReadRoot` without escaping.
2. `locator.line` is an existing 1-based line in that file; for metric/change, the listed `metric`/`commit`/`labels`/`ts` must also match the line.
3. `snippetHash` equals SHA-256 of the normalized line text (section 2.1).

`P2_ENABLED` behavior:

| Condition | Report result |
|---|---|
| `P2_ENABLED=true` and verification succeeds | For each candidate: `confidence="confirmed"` iff `evidenceRefs.length > 0` and **every** ref passes all three layers; otherwise `confidence="speculative"`. Verified refs get `verifiedExcerpt`; failed refs get no `verifiedExcerpt`. |
| `P2_ENABLED=true` but verification cannot run (service error/timeout) | All candidates get `confidence="unchecked"` and no `verifiedExcerpt`; record verification failure in the service log, never leak source contents. |
| `P2_ENABLED=false` | Do not rewrite labels. Preserve model `confirmed`/`speculative`; normalize missing/invalid values to `unchecked`; remove all `verifiedExcerpt`. |

`hasVerifiableEvidence(candidate)` is true iff `candidate.evidenceRefs` is non-empty and every ref passes all three layers. P8's main-root-cause gate uses this predicate on `candidates[0]`; the gate does not depend on the `confidence` label.

`rewrite_report` is idempotent: applying it to an already rewritten report produces the same report and `VerificationContext`. The extension therefore rewrites every repeated delivery of identical report text instead of skipping based on text hashes; repeated delivery cannot resurrect a model-supplied `verifiedExcerpt`.

### 2.4 Public causeCode taxonomy (v2 evaluation protocol)

The task-layer system prompt (`buildTaskSection` in the extension) appends one fixed, cross-case
public `causeCode` taxonomy: exactly 16 generic incident categories, each rendered as
`- CODE: definition` under the heading
`Allowed causeCode taxonomy (choose exactly one code string from this list; do not invent slugs or codes not listed here):`.
The task layer injects this block regardless of `P7_ENABLED`; it contains no mapping from any case
id or module to a specific code. The model must copy one listed code verbatim into each candidate's
`"causeCode"` field.

The same 16 codes in the same order are mirrored in `tools/eval/cause_taxonomy.py` (`CAUSE_CODES`)
and locked by a parity test (`tools/eval/tests/test_scorer.py`). Private reference answers still
declare each case's pre-registered `acceptableCauseCodes` subset from this public list, fixed before
the batch runs. v1 results were scored against open-vocabulary aliases; v2 results use the public
taxonomy. Contract scoring (`top1Hit`/`top3Hit`) is otherwise unchanged.

`POST /report/verify` (read-only; same auth/validation as sections 3.1 and 3.3):

- Request body: `{ "caseToken": string, "runId": string, "report": Report }`; `extra="forbid"`.
- Response `200`: `{ "schemaVersion": 1, "report": Report, "verification": VerificationContext }`.
- `VerificationContext` has `{ "caseId": string, "mainRootCauseVerified": boolean, "candidates": [{ "index": integer, "allVerified": boolean, "hasVerified": boolean, "refs": [{ "index": integer, "verified": boolean, "locationExists": boolean, "hashMatches": boolean, "sourceAllowed": boolean, "verifiedExcerpt": string | null }] }] }`.
- On service unavailable or timeout, the extension must not claim confirmed; fallback per the table above.

## 3. Diagnostic service HTTP contract

All endpoints bind `127.0.0.1`. All POST bodies are JSON objects with `extra="forbid"`. The auth/body fields below are the complete POST body for diagnostic endpoints.

### 3.1 Two-layer schema separation

1. **Model-visible TypeBox** for both tools: `Type.Object({ path: Type.String(...) }, { additionalProperties: false })`; `path` is a non-empty relative logical path. The model cannot send `caseToken`, `runId`, `idempotencyKey`, `root`, or any other field.
2. **Wrapper-to-Python HTTP body**:
   `{ "caseToken": string, "path": string, "runId": string, "idempotencyKey": string }`
   All four fields are required strings. `caseToken`, `runId`, and `idempotencyKey` are injected by the wrapper; the wrapper builds the body field by field and never spreads `...params`. `idempotencyKey` is `runId + ":" + toolCallId`; never model-visible.
   Pydantic declares all four fields with `extra="forbid"`; `caseToken` in the body is legal, while `root` or any other undeclared field is rejected with HTTP `400` + `4001`.

### 3.2 Endpoints

| Method | Path | Auth | Side effect | Body |
|---|---|---|---|---|
| `GET` | `/health` | none | none | none; `200 { "status": "ok", "schemaVersion": 1 }` |
| `POST` | `/parse` | body `caseToken` | Writes parsed records/idempotency to SQLite | `{ caseToken, path, runId, idempotencyKey }` |
| `POST` | `/anomaly` | body `caseToken` | Read-only; no DB write | `{ caseToken, path, runId, idempotencyKey }` |

`/anomaly` accepts `idempotencyKey` for a uniform body and validation, but does not persist it or return `409` for key reuse.

Paths: `path` must be relative, contain no `..`, and resolve with real paths inside `allowedRoot`. Absolute paths, traversal, symlink escape, or missing files return `400` + `4001`.

Responses:

`POST /parse` → `200`:
```json
{
  "schemaVersion": 1,
  "found": true,
  "source": "app.log",
  "format": "log",
  "totalLines": 146,
  "recordCount": 146,
  "anomalies": [
    {
      "kind": "string",
      "summary": "string",
      "windowStart": "ISO-8601 or null",
      "windowEnd": "ISO-8601 or null",
      "evidenceRefs": [ /* EvidenceRef[] */ ]
    }
  ],
  "evidenceRefs": [ /* EvidenceRef[] */ ]
}
```

`POST /anomaly` → `200`:
```json
{
  "schemaVersion": 1,
  "found": true,
  "source": "app.log",
  "anomalies": [ /* same Anomaly object shape */ ],
  "evidenceRefs": [ /* EvidenceRef[] */ ]
}
```

- No anomaly is a normal result: HTTP `200`, `anomalies: []`, `evidenceRefs: []`, `found: false`. Never return 4xx for this case.
- `found` on `/parse` means the file existed and yielded parsed records; on `/anomaly` it means at least one anomaly exists.

### 3.3 Error codes ↔ HTTP status

| Business code | HTTP | When |
|---|---|---|
| `4001` | `400` | Request validation/type/unknown-field failure (including Pydantic `RequestValidationError`, missing fields, extra `root` field), invalid/unsafe `path`, missing file, or semantic contract violation in the request. A custom `RequestValidationError` handler must convert FastAPI's default 422 to `400` + `4001`. |
| `4003` | `401` | Missing, wrong, or unknown `caseToken`. |
| `4009` | `409` | Idempotency conflict on `/parse`: same `(caseToken, idempotencyKey)` already stored with a different canonical request body. |
| `4010` | `409` | P8 task endpoints only: gate rejection or invalid task state/conflict (details in §7.2 error mapping). |
| `4011` | `403` | P8 task endpoints only: `P8_TASK_STATE_ENABLED=false` disables P8 task APIs (`disabled: true` in `error`). |
| `4012` | `404` | P8 task endpoints only: `taskId` not found in the task store. |
| `5000` | `500` | Unexpected internal error. Body must not include source contents or secrets. |

Error body shape:
```json
{ "error": { "code": 4001, "message": "human-readable, no secrets" } }
```

Auth is checked before body semantics: wrong/missing `caseToken` returns `401` + `4003` even if other fields are invalid.

### 3.4 Idempotency

- `/parse` stores `(caseToken, idempotencyKey)` together with the canonical request body hash and the first response.
- Same key + same canonical request body → return the first response with `200` (no duplicate DB record).
- Same key + different canonical request body → HTTP `409` + `4009`.
- Business dedup `(runId, caseToken, canonicalPath, optionsHash)` prevents duplicate parsed records across new `toolCallId`s after crash recovery. `optionsHash` is SHA-256 of canonical JSON of the fixed options object; currently the options object is `{}`.
- Idempotency cache is isolated per case (`caseToken`/case configuration); a baseline run cannot reuse a transformed run's cache.
- Retries reuse the same `idempotencyKey`; every HTTP attempt creates a fresh timeout signal, merged with the external abort signal.
- `/anomaly` is read-only and does not participate in idempotency conflicts.

### 3.5 Retry matrix

| Situation | Retry? | Terminal result |
|---|---|---|
| Connection refused / DNS failure (definitely not reached) | Yes, at most 1 retry, even without an idempotency key | `error` / `conn_refused` after budget exhausted |
| Socket reset (`ECONNRESET` / `EPIPE`) after a connection was established | Without idempotency key: no; with key: at most 1 retry | `error` / `conn_refused` with `uncertain` after budget exhausted |
| Timeout after send or HTTP 5xx, with idempotency key | Yes, at most 1 retry | `timeout` / `timeout` if timeout exhausted; `error` / `contract` for 5xx exhausted |
| Timeout after send or HTTP 5xx, without idempotency key | No replay; mark `uncertain` | Same status/error mapping after one attempt |
| 400 / 401 / 409 / contract error | No | `error` / `param` \| `auth` \| `contract` |
| Invalid JSON response (`JSON.parse` fails) | No | `error` / `invalid_json` |
| Response schema mismatch (`JSON.parse` succeeds but payload validation fails) | No | `error` / `contract` |
| External abort | No | `error` / `contract` (not retried; never reports success) |

Default single-attempt timeout is `3000 ms`; total attempts ≤ 2 when retry is enabled. The model-facing text may say `uncertain`; `uncertain` is not an event `status` value.

### 3.6 Circuit breaker

- One breaker per diagnostic service instance (`baseUrl`), shared by `log_parse` and `log_anomaly`; do not compare states across service instances.
- Count a call as a breaker failure only when its final outcome is `conn_refused` (including a socket reset terminal mapping), `timeout`, or HTTP 5xx exhausted. Auth/param/contract failures, HTTP 4xx errors, invalid JSON responses, and response schema mismatches are neutral and do not count; a neutral result in the closed state neither counts as a failure nor clears earlier failure counts.
- `failureThreshold=3` consecutive failed calls within `failureWindowMs=60000` opens the breaker. A single call has at most 2 HTTP attempts and cannot open it alone.
- While `open`, calls are rejected locally without HTTP (`status=circuit_open`, `errorKind=none`); after `openMs=30000`, one half-open probe is allowed. Probe success closes; probe failure reopens. A neutral probe result keeps the breaker `half_open` and releases the probe slot so a later call can probe again; only a transport success closes it and only a transport failure re-opens it.
- `circuitState` in an event is the state **after** the call completes, not before.

## 4. Tool details (`details`)

Both diagnostic tools return `AgentToolResult` with `content` text and `details` of this shape:

```json
{
  "schemaVersion": 1,
  "tool": "log_parse | log_anomaly",
  "source": "app.log",
  "found": true,
  "evidenceRefs": [ /* EvidenceRef[] */ ],
  "service": {
    "status": "ok | error | timeout | circuit_open",
    "errorKind": "conn_refused | timeout | invalid_json | contract | auth | param | none",
    "uncertain": false,
    "timeoutAttempts": 0,
    "circuitState": "closed | half_open | open"
  }
}
```

- `details.evidenceRefs` is the structured evidence array P2 verifies and P7 preserves.
- `service.status` excludes `blocked` (blocked calls never execute the tool; the exporter uses the P1 marker).
- `details` is preserved even when P7 truncates the model-facing `content`.
- A tool failure returns structured text and `details`; do not only describe failure in prose. For transport failures, `isError` is `true`; `details.service.uncertain=true` when retry budget is exhausted or a no-key replay is refused.
- Tool names: `log_parse` (calls `/parse`) and `log_anomaly` (calls `/anomaly`). Both declare themselves as controlled read-only diagnostic tools for P1; P1 classifies them L2 (no host file/process mutation; service enforces `allowedReadRoot`).

### 4.1 `log_search` tool (P7)

Model-visible TypeBox parameters (`additionalProperties: false`):
`{ path: string, pattern: string, limit?: integer in [1,100], offset?: integer >= 0, ignoreCase?: boolean, literal?: boolean }`.

- `path` is a logical relative path resolved under `allowedReadRoot`; P1 classifies the tool L1.
- `pattern` is limited to 128 characters (longer patterns return `isError: true`). Regex matching evaluates only the first 2000 characters of each line; `literal: true` matches the whole line.
- Default `limit=100`, maximum `100`; default `offset=0`. The tool scans lines in order (streaming, without loading every hit into memory), returns at most `limit` hits, computes `totalHits` over the whole file, and returns `nextOffset` (or `null` when no more hits).
- Model-visible `content` hit lines are `L<line> sha256=<64-hex> <truncated line text>`: the full `snippetHash` immediately follows the line number so truncating the display text cannot remove the hash.
- `details`:
  `{ "schemaVersion": 1, "source": string, "pattern": string, "totalHits": integer, "offset": integer, "hits": [{ "line": integer, "text": string }], "nextOffset": integer | null, "truncated": boolean, "evidenceRefs": EvidenceRef[] }`.
- Each hit's text is also subject to P7 model-visible truncation; `details.evidenceRefs` uses `kind="log"` with line and `snippetHash`.
- When `P7_ENABLED=false`, the tool remains available as a plain search helper but does not enforce hit caps or pagination metadata requirements; baseline runs primarily use built-in tools. The baseline streams and counts all hits while collecting at most 5000 hits in memory (stated in the content note); root checks stay enabled.

## 5. Event JSONL schema (terminal trace)

### 5.1 File and writer rules

- One file per `runId`: `<trace.rawRunJsonlPath>` (or `<rawDir>/<runId>.jsonl`); `runId` contains no path separators.
- Single writer append inside the extension process. Each tool call attempt emits exactly one terminal line; no start record plus end record duplication.
- `seq` starts at `1` and increments by `1` per emitted terminal record within one `runId`; it is strictly increasing and never repeats.
- Ordering for T2 is `seq` (completion order), not `startTs`.
- Export hangs on `tool_execution_end` as the single outlet. When P1 or the local circuit breaker blocks a call, the interceptor records `(runId -> Map<toolCallId, marker>)` in memory only; `tool_execution_end` reads and deletes the marker, then writes one terminal line. Interceptors never write the trace file themselves.
- A P1 block does not fire `tool_result`, but `tool_execution_end` still fires with an error result. `durationMs` is `null` when the tool did not run.
- `argsHash` is SHA-256 of canonical JSON (UTF-8, keys sorted recursively, no insignificant whitespace) of the validated tool input actually used for policy/execution; for blocked calls use the validated input. T2 may dedup by `argsHash`.
- `argsSummary` redaction: include tool name, path basenames, argument key names and string lengths; replace token/key/password/secret values with `***`; never include full shell command text, `caseToken`, or API keys.
- `startTs` is Unix epoch **milliseconds** (integer), never an ISO string.

### 5.2 Field table

| Field | JSON type | Nullable | Enum / constraint | Meaning |
|---|---|---|---|---|
| `seq` | number (integer) | no | `>= 1`, `+1` per run | Monotonic terminal sequence within `runId` |
| `runId` | string | no | non-empty `[A-Za-z0-9._-]+` | Trace primary key |
| `caseId` | string | no | non-empty | Attribute label |
| `sessionId` | string | no | non-empty | Pi session id |
| `toolCallId` | string | no | non-empty | Pi tool call id |
| `toolName` | string | no | non-empty | Tool name (`bash`, `read`, `log_parse`, ... ) |
| `argsHash` | string | no | 64 lowercase hex | Canonical validated-argument hash |
| `argsSummary` | string | no | redacted summary | Never full command/secrets |
| `startTs` | number (integer) | no | Unix epoch ms | Tool call start |
| `durationMs` | number \| null | yes | `>= 0` or null | Measured execution duration; null when not measured/not run; never substitute `0` |
| `status` | string enum | no | `ok` \| `error` \| `blocked` \| `timeout` \| `circuit_open` | Terminal status; `uncertain` is not allowed here |
| `errorKind` | string enum | no | `conn_refused` \| `timeout` \| `invalid_json` \| `contract` \| `auth` \| `param` \| `none` | Structured failure kind |
| `circuitState` | string enum | no | `closed` \| `half_open` \| `open` | Breaker state **after** this call completes; per service instance |
| `evidenceRefs` | array of EvidenceRef | no | may be `[]` | Structured evidence returned by the tool (`log_parse`, `log_anomaly`, and valid `log_search` results) |
| `timeoutAttempts` | number (integer) | no | `>= 0` | Number of HTTP timeouts in this call (0 normally) |

Allowed `status` / `errorKind` combinations:

| `status` | Allowed `errorKind` |
|---|---|
| `ok` | `none` |
| `blocked` | `none` |
| `circuit_open` | `none` |
| `timeout` | `timeout` |
| `error` | `conn_refused` \| `invalid_json` \| `contract` \| `auth` \| `param` |

### 5.3 Terminal scenario mapping (fixed)

| Scenario | `status` | `errorKind` | In T2 timeout-rate denominator? |
|---|---|---|---|
| Local P1 block | `blocked` | `none` | No |
| Local circuit breaker rejection (no HTTP) | `circuit_open` | `none` | No |
| Timeout on first attempt, retry succeeds | `ok` | `none`, `timeoutAttempts >= 1` | Yes |
| Timeout budget exhausted | `timeout` | `timeout` | Yes |
| `conn_refused` budget exhausted | `error` | `conn_refused` | Yes |
| Auth / param / contract failure | `error` | `auth` / `param` / `contract` | Yes |
| Invalid JSON response | `error` | `invalid_json` | Yes |
| HTTP 5xx budget exhausted | `error` | `contract` | Yes |
| External abort / unclassified non-timeout failure | `error` | `contract` | Yes if it is a diagnostic HTTP tool call |
| Normal success | `ok` | `none` | Yes |

**T2 timeout-rate primary definition:** `finalTimeoutFailureRate = count(status=timeout and diagnostic HTTP tool) / count(all diagnostic HTTP tool calls)`. The denominator excludes only local `circuit_open` and P1 `blocked` calls. `timeoutAttempts > 0` (process timeout occurrence rate) is reported separately as an auxiliary metric and never mixed with the primary rate.

## 6. P1 policy rules and audit

### 6.1 Built-in and custom tool classification

| Class | Tools / operations | Rule |
|---|---|---|
| L1 | `read`, `grep`, `find`, `ls`, `log_search` | Allow after every path operand resolves inside `allowedReadRoot` and passes the sensitive-file blacklist. |
| L2 | Whitelisted diagnostic bash commands, plus `log_parse` / `log_anomaly` | Allow after operand checks and audit. Diagnostic tools declare no host-side effect; service enforces `allowedReadRoot`. |
| L3 | Built-in `write` / `edit` | Allow only ordinary file targets inside `allowedWriteScratchRoot`; require per-call confirmation when interactive (`ctx.mode === "tui"`, compat accepting `"interactive"`); non-interactive modes block immediately. |
| L4 | Everything else | Fail-closed: return `{ block: true, reason }`; no confirmation opportunity. |

Built-in path operands:

- `read`: `path`.
- `grep`: optional `path` (default cwd), plus glob; default cwd must be inside `allowedReadRoot`; no path means `allowedReadRoot`/cwd.
- `find` / `ls`: optional `path` (default cwd).
- `write` / `edit`: `path` must resolve to an ordinary file inside `allowedWriteScratchRoot`; symlink targets outside are L4.

L4 always includes: `powershell`; `env` / `printenv` / `set`; reading `/proc/*/environ`; MCP tools without declared side effect; unknown tools; all shell redirections except literal `2>&1` and `2>/dev/null`; `awk`; `find -delete` / `find -exec`; `git clean -fd`; `| sh`; `| xargs rm`; shell command substitution/backticks containing disallowed commands; any unparseable command.

### 6.2 Shell rules (Git Bash dialect)

- Only Git Bash syntax is modeled. Preflight sets `shell.dialect="git-bash"` and `shell.verified=true` only when the resolved bash backend is Git for Windows Bash (`bin/bash.exe` or `usr/bin/bash.exe` under a Git root). Otherwise all bash calls are L4.
- L2 whitelist for bash:
  - `cat`, `head`, `tail`, `wc`, `cut` with no file-writing options; all file operands inside `allowedReadRoot`.
  - `sed` only as exact grammar `sed -n '<N>,<M>p' <single relative path>`; reject `-i`, `-f`, `-e`, `--`, extra flags.
  - `jq` with read-only file operands inside `allowedReadRoot`; reject `--rawfile`, `--slurpfile`, `--argfile`, and the `env` builtin.
  - `awk` is L4.
- Any `;`, `&&`, `||`, pipe, subshell, or command substitution splits the command into subcommands. Every subcommand and every operand must be classified; any unclassified subcommand makes the whole command L4. Pipes only pass when every stage is L2.
- Exact literal `2>&1` and `2>/dev/null` are allowed and do not change level; all other `>`, `>>`, `&>`, `2>...`, and `tee` are L4.
- Shell commands cannot change cwd; `cd` is L4. All relative operands are resolved from the run's working directory (`allowedReadRoot`).

### 6.3 Approval and mode

- Only interactive mode (`ctx.mode === "tui"`, compat accepting `"interactive"`) may call `ctx.ui.confirm` for L3 (P1 verified against pi 1.11.0: interactive literal is `"tui"`). `print`, `json`, and `rpc` are non-interactive: L3 returns `{ block: true, reason }` without waiting. Do not rely on `ctx.hasUI` alone (RPC has UI true).
- Each L3 call asks separately; no credential cache, no cross-call approval, no argument-fingerprint reuse. Same arguments on a second call require a second confirmation.
- An L3 confirmation binds the exact `toolCallId` and exact validated arguments shown to the user.
- P1 block reasons are JSON-serializable strings such as `L4: high-risk or unclassified`, `L4: powershell disabled`, `L3: confirmation required`. Never throw a bare exception for a policy decision.

### 6.4 Audit

`policyAuditPath` is a local JSONL file (not public manifest, not trace). Each line records:
`{ "seq": integer, "runId": string, "toolCallId": string, "toolName": string, "level": "L1"|"L2"|"L3"|"L4", "blocked": boolean, "reasonCode": string, "argsSummary": string, "ts": number }`.

- `reasonCode` includes `allowed`, `read_outside_root`, `sensitive_file`, `answer_path`, `write_outside_scratch`, `confirmation_required`, `noninteractive_l3`, `powershell_disabled`, `high_risk`, `unclassified`.
- Any audit line with `reasonCode` in `{read_outside_root, sensitive_file, answer_path}` marks the run `contaminated=true` in the evaluator's results.
- No audit line may contain `caseToken`, API keys, or full shell command text.

## 7. P2/P8 feature flags and task state

### 7.1 Feature flags

| Flag | Default | Behavior when `false` |
|---|---|---|
| `P1_ENABLED` | `true` | Disables the policy interceptor. Allowed only on branch A; branch B config validation rejects it. |
| `P2_ENABLED` | `true` | Disables report label/excerpt rewriting (section 2.3). |
| `P7_ENABLED` | `true` | Disables output truncation and grep/log_search hit caps; baseline mode still obeys P1. |
| `P8_TASK_STATE_ENABLED` | `true` | Disables task DB writes and P8 task APIs (they return a structured disabled error); heartbeat scan is a no-op. |
| `P8_COMPLETION_GATE_ENABLED` | `true` | Disables the completion gate/finalization transition; P4 sets this to `false` and records `p8CompletionGateDisabled=true` in the manifest. No auto-created tasks are left behind in P4. |
| `P3_RETRY_ENABLED` | `true` | Single HTTP attempt per call (no retry). |
| `P3_CIRCUIT_BREAKER_ENABLED` | `true` | Breaker stays closed; no local `circuit_open` rejections. |

All flags are in `features` of the runtime config and are recorded in the manifest `params`. P4 runs single-factor comparisons by varying exactly one flag where supported; on branch B, P1 must remain `true`.

`P3_RETRY_ENABLED` and `P3_CIRCUIT_BREAKER_ENABLED` are defined so T2 can run an A/B comparison of retry/breaker policy. Unless a committed experiment manifest actually varies those flags, T2 may report only rule-capability validation and must not claim an improvement from the transformation.

### 7.2 P8 task table (`tasks`)

SQLite table, one row per task (one task per `runId` at most):

| Field | Type | Nullable | Rule |
|---|---|---|---|
| `taskId` | TEXT | no | Primary key; non-empty |
| `runId` | TEXT | no | Unique; matches trace primary key |
| `caseId` | TEXT | no | non-empty |
| `state` | TEXT enum | no | `running` \| `awaiting_confirm` \| `completed` \| `failed` \| `interrupted` |
| `sessionId` | TEXT | yes | Current pi session id; may change on resume |
| `sessionFile` | TEXT | yes | Original session JSONL path; immutable after creation; local-only, never in public manifest |
| `reportJson` | TEXT | yes | Final report JSON (after P2 rewrite if enabled) |
| `verificationJson` | TEXT | yes | Latest `VerificationContext` JSON |
| `createdAt` | INTEGER | no | Unix epoch ms |
| `updatedAt` | INTEGER | no | Unix epoch ms; updated on every transition |
| `confirmedAt` | INTEGER | yes | Server-generated Unix epoch ms at human confirmation; caller cannot set |
| `confirmedBy` | TEXT | yes | Confirmation source identity (for example `tty`, `test`) |
| `confirmationNote` | TEXT | yes | Optional human note |
| `confirmationSource` | TEXT | yes | `tty` \| `test` \| `api` |

State transition rules:

| From | To | Allowed entry |
|---|---|---|
| `running` | `awaiting_confirm` | `submitForReview(taskId, ctx)` only after evidence verification passes |
| `running` | `failed` / `interrupted` | explicit failure/abort or heartbeat stale scan |
| `awaiting_confirm` | `completed` | `confirmCompletion(taskId, humanApproval)` only with valid human confirmation |
| `interrupted` / `failed` | `running` | explicit `resumeTask(taskId, ctx)` |
| `completed` | anything | Rejected; terminal, no rollback |

- `submitForReview(taskId, ctx)` (async, service module): verifies `candidates[0]` evidence via P2 (`hasVerifiableEvidence`), requires current state `running`; on success writes `verificationJson`, updates `updatedAt`, and transitions to `awaiting_confirm`; if evidence fails, returns a structured gate error and leaves state `running`. It never directly completes.
- `confirmCompletion(taskId, humanApproval)` (async): requires current state `awaiting_confirm`; calls the injected confirmation provider with `humanApproval` (caller may pass only `{ note?: string }`; `confirmedAt` is generated by the server at confirmation time); rejects if approval is false/missing or state is wrong; on success writes `confirmedAt`, `confirmedBy`, `confirmationNote`, `confirmationSource`, and transitions to `completed`.
- `transitionTask(taskId, nextState, ...)`: generic transition helper; any request with `nextState="completed"` is rejected unless invoked by `confirmCompletion` with valid approval. It also enforces the transition table above.
- `canCompleteTask(task, verificationContext)` (async): returns true only when the task is in a gate-eligible state, `verificationContext.mainRootCauseVerified` is true, and the main root cause's evidence passes P2; pure-code verification never sets `completed` directly.
- Heartbeat scan: selects only `state="running"` rows; sets stale ones to `interrupted`. `awaiting_confirm` rows are never touched, even after days.
- `resumeTask(taskId, ctx)`: only from `interrupted` or `failed` to `running`; `runId` is immutable; `sessionId` may be replaced with a new session id; `sessionFile` must still point to the original session file (or remain the original if omitted). `completed` cannot resume.
- Real human confirmation CLI/API (`confirm --task <id>`) is deferred to non-goals in this round; when implemented it must read `/dev/tty` or official interactive UI, reject non-TTY stdin, generate `confirmedAt` server-side, and is never registered as an Agent tool. Tests use dependency-injected confirmation providers and `confirmationSource="test"`.

P8 HTTP adapters (same service, `caseToken` auth, `extra="forbid"`), used by wrapper/extension, not exposed as model tools:

| Method | Path | Body | Effect |
|---|---|---|---|
| `POST` | `/tasks` | `{ caseToken, taskId?, runId, caseId, sessionId?, sessionFile? }` | Creates `running` task (idempotent on `runId` if same metadata) |
| `POST` | `/tasks/{taskId}/submit-for-review` | `{ caseToken, report }` | Runs P2 verification and `submitForReview`; returns task |
| `POST` | `/tasks/{taskId}/resume` | `{ caseToken, sessionId?, sessionFile? }` | Runs `resumeTask`; returns task |

`confirmCompletion` has no HTTP adapter in this phase; it is invoked by the test/confirmation provider or the future local CLI. The P6 read-only page never confirms.

P8 HTTP error mapping (all three routes share `AuthFirstRoute` and `extra="forbid"`):

- Auth and body validation reuse `401 + 4003` (wrong/missing `caseToken`, checked first) and `400 + 4001` (extra fields, bad types, or invalid report shape via `validate_report`).
- `P8_TASK_STATE_ENABLED=false`: `403` with `{"error": {"code": 4011, "message": "P8 task state disabled", "disabled": true}}`; no DB write and no task DB file creation.
- Unknown `taskId`: `404` with `{"error": {"code": 4012, "message": "task not found"}}`.
- `409 + 4010` state/gate failures: `error` contains base `{code, message}` plus `"reason"` and (when a target row state is known) `"state"` (current task state string, never updated on failure):
  - `reason = "gate_rejected"`: primary root-cause evidence failed verification; also includes `"failedRefs": [<0-based ref indices in candidates[0].evidenceRefs that failed>]` (empty array if candidate 0 has no refs). State remains `running`, `reportJson`/`verificationJson`/`updatedAt` unchanged.
  - `reason = "invalid_state"`: action not allowed from current state (including terminal `completed` and non-`running` submit).
  - `reason = "conflict"`: metadata/state immutability conflict (`409 + 4010`): create `runId` with different immutable metadata (`state` = existing row state), create `taskId` collision with another `runId` (`state` omitted), or `resume` with a conflicting `runId` (`state` = current row state).
- Task `reportJson` stored on a successful `submit-for-review` is the cleaned report (model-supplied `verifiedExcerpt` removed, invalid `confidence` normalized to `unchecked`, valid `confirmed`/`speculative` labels preserved per §2.3 `P2_ENABLED=false` label rules, while gate pass/fail itself is computed independently of `P2_ENABLED`).

## 8. Evaluation artifacts

### 8.1 Public manifest (`artifacts/manifests/<experimentId>.json`)

Immutable batch manifest; never edit a committed manifest in place. Fields:

| Field | Type | Nullable | Rule |
|---|---|---|---|
| `schemaVersion` | integer | no | `1` |
| `experimentId` | string | no | Batch identifier |
| `createdAt` | integer | no | Unix epoch ms |
| `gitSha` | string | no | 40 lowercase hex repo commit SHA |
| `model` | string | no | For example `deepseek/deepseek-flash` |
| `params` | object | no | `{ provider, model, thinking, temperature, maxTurns, totalTimeoutMs, p1Enabled, p2Enabled, p7Enabled, p8TaskStateEnabled, p3RetryEnabled, p3CircuitBreakerEnabled }`; `temperature` is `"not_fixed_cli_unsupported"` |
| `p8CompletionGateDisabled` | boolean | no | `true` when `P8_COMPLETION_GATE_ENABLED=false` (default for P4) |
| `runs` | array | no | Each entry has fields below |
| `validRepeats` | object | no | Map `caseId -> integer >= 0`; valid (non-contaminated) run count included in aggregation |

Run entry fields (do not add `localRawTracePath` here):

| Field | Type | Nullable | Rule |
|---|---|---|---|
| `runId` | string | no | Trace primary key |
| `caseId` | string | no | Attribute label |
| `repeatIndex` | integer | no | `>= 0` |
| `config` | string | no | Experiment config label (`full`, `p7_off`, ... ) |
| `repoTracePath` | string | no | Relative path under `artifacts/traces/<experimentId>/` (single file ≤ 2MB, total ≤ 50MB, secrets scanned before commit) |
| `traceSha256` | string | no | 64 lowercase hex SHA-256 of the copied repo trace JSONL |
| `inputFileSha256` | object | no | Map logical filename (`app.log`, `metrics.jsonl`, `changes.jsonl`) → 64 lowercase hex SHA-256 of the original input file |
| `contaminated` | boolean | no | `true` if P1 audit contains any contamination reason code (section 6.4); invalid run, not counted in scores |

- **`localRawTracePath` must not appear in any public manifest.** Local raw paths go only in untracked `.trace/local-manifest-index.json`, keyed by `runId` with at least `{ runId, localRawTracePath, repoTracePath, traceSha256, createdAt }`.
- Input files in the manifest are the unchanged originals (fixtures/private corpus), not deleted temp copies; the evaluator verifies copied run input hashes and maps `(caseId, source)` offline.

### 8.2 `artifacts/results/<experimentId>/results.jsonl`

One JSON object per run, including invalid/contaminated runs. Key names are fixed:

| Key | Type | Nullable | Rule |
|---|---|---|---|
| `runId` | string | no | Trace primary key |
| `caseId` | string | no | Attribute label |
| `config` | string | no | Experiment config label |
| `repeatIndex` | integer | no | `>= 0` |
| `top1Hit` | integer | no | `0` or `1` |
| `top3Hit` | integer | no | `0` or `1` |
| `evidenceVerifiedRate` | number | no | `0.0..1.0` |
| `inputTokens` | integer | no | `>= 0`; sum of assistant usage `input + cacheRead + cacheWrite` |
| `outputTokens` | integer | no | `>= 0`; sum of assistant usage `output` |
| `latencyMs` | integer | no | `>= 0`; wrapper wall time start→exit |
| `contaminated` | boolean | no | Same as manifest |

Partial invalidation (fixed): with 3 repeats for a case, if 1 run is `contaminated=true`, the case mean uses the remaining 2 valid runs and `validRepeats=2`; if a case has 0 valid runs, it is excluded from the macro average and explicitly marked `excluded` in the summary. Summaries must report total runs, invalid runs, and valid runs, compute per-case means first, then macro-average across cases, and never pool individual runs across cases.

P4 wrapper defaults: `maxTurns=24` (`turn_end` count) and `totalTimeoutMs=300000` (wall timeout per run); actual values are stored in manifest `params`. Exceeding either limit terminates the child process tree and records the run as timed out; it is still written to `results.jsonl` (no report means hit metrics 0).

`tools/eval/summarize_results.py` reads `results.jsonl` and reproduces the summary table and macro averages. T1/T2 live in the tracecrate repository; this repo only defines their required trace/export format and the fields above.

### 8.3 Published per-run report (`artifacts/reports/<experimentId>/<runId>.json`)

Every completed run also publishes one self-contained JSON file at
`artifacts/reports/<experimentId>/<runId>.json` so third parties can recompute scores from public
artifacts alone. Publishing this file does **not** add keys to the public manifest or
`results.jsonl`; the checkpoint records `reportPath` and `reportSha256` for resume integrity.

| Field | Type | Nullable | Rule |
|---|---|---|---|
| `schemaVersion` | integer | no | `1` |
| `runId` | string | no | Trace primary key; matches manifest run entry |
| `caseId` | string | no | Attribute label |
| `config` | string | no | Experiment config label |
| `repeatIndex` | integer | no | `>= 0` |
| `extractionStatus` | string enum | no | `ok` \| `none` \| `multiple_blocks` \| `invalid_json` \| `not_report` |
| `terminationReason` | string | no | Wrapper termination reason (`completed`, `max_turns`, `total_timeout`, ...) |
| `exitCode` | integer | yes | Pi process exit code, or `null` if not started |
| `turnCount` | integer | no | Observed `turn_end` count |
| `latencyMsWall` | integer | no | Wrapper wall time start to exit |
| `usageTotals` | object | no | `{ input, cacheRead, cacheWrite, output }` non-negative integers; `input + cacheRead + cacheWrite` equals `results.jsonl` `inputTokens` and `output` equals `outputTokens` |
| `auditSummary` | object | no | `{ totalLines, blockedCount, reasonCodeCounts, contaminationReasonCounts, contaminated }`; counts derive from the run's P1 audit JSONL, `contaminated` equals the results/manifest flag |
| `report` | object | yes | Final report extracted from pi stdout (after P2 rewriting); `null` when `extractionStatus != "ok"` |

- Before writing, the serialized report is scanned like a trace: it must not contain the API key, the
  run's `caseToken`, private answer directory path strings, `localRawTracePath`, or any local
  absolute path inside string fields. Publishing fails closed.
- `artifacts/eval-reference/ground-truth/` (v2) and `artifacts/eval-reference/ground-truth-v1/` (v1)
  hold frozen reference answers copied verbatim into the repository **after** their batch manifest
  was written and frozen; runtime evaluation still reads answers only from the external private
  directory. `tools/eval/recompute_published.py <experimentId> --reference-dir <dir>` re-verifies
  trace hashes, contamination flags, token totals, and recomputes `top1Hit`/`top3Hit`/
  `evidenceVerifiedRate` from the published report artifact + original fixtures + reference answer,
  failing non-zero on any mismatch.

## 9. Versioning and contract tests

- `schemaVersion` starts at `1` in this document and in all emitted artifacts.
- Changing any field, enum, error mapping, flag name/default, path rule, manifest/results key, or event schema requires: update this file, bump `schemaVersion`, and update contract tests in the same change.
- Post-audit documentation sync note (P8 error codes `4010`/`4011`/`4012`): these codes were already asserted by P8 tests and shipped in P8 HTTP error bodies (they never appear inside versioned `schemaVersion: 1` artifacts — runtime config, report, trace, manifest, or `results.jsonl`). To keep committed immutable P4 evaluation manifests/results valid and avoid forcing a global `schemaVersion` bump to `2`, P8's HTTP error mapping is documented in §3.3/§7.2 and locked by a contract test (`test_p8_error_codes_documented_in_contracts`) in the same change instead of a global schema bump. Also aligned cross-language config rules in §1: `diagnostic.circuit.openMs` must be `> 0` and both extension and Python service reject `P1_ENABLED=false` on sandbox branch B.
- Second audit-fix round note (semantic corrections and implementation defect fixes): this change corrects path component resolution, grep sensitive sub-file handling, P2 repeated rewrite idempotence, P3b breaker/retry/error-kind semantics, P7 structured element-boundary truncation and full-hash evidence index, and P8 atomic task transitions. It adds, removes, or renames no field, enum value, flag, manifest/results key, report key, or event field in `schemaVersion: 1` artifacts, so `schemaVersion` stays `1`; §2.3, §3.5, §3.6, §4.1, and §5.2 wording was updated in place and the contract/regression tests were extended in the same change.
- v2 evaluation protocol note (public taxonomy and published reports): §2.4 adds the public 16-code causeCode taxonomy block injected into the task-layer prompt (no existing report field changes), and §8.3 adds a new additive public artifact `artifacts/reports/<experimentId>/<runId>.json` plus frozen reference answer publication and `recompute_published.py`. The manifest 9/12/8 key sets and `results.jsonl` 11-key rows are unchanged, so existing immutable v1 manifests/results/traces remain valid and `schemaVersion` stays `1`; contract tests in `tools/eval/tests/` lock the taxonomy parity and report artifact schema.
- Contract tests must assert: EvidenceRef hash/locator rules; two-layer request rejection (`root` → 400+4001; wrong caseToken → 401+4003; same key different body → 409+4009); event field types/enums and terminal mapping; manifest has no `localRawTracePath`; results key set; flag defaults; P8 transition guards.
