# Tasks

## Execution Rules

- **Default execution is fully serial.** Do not edit files or append `docs/refactor-log.md` from two sessions in the same checkout/branch. Only if parallel work is unavoidable, use separate `git worktree` checkouts and separate branches; merge explicitly before continuing.
- One task = one session-sized unit that can be implemented and verified independently.
- Every code task ends with its own tests and, before commit, `npm run check` at the repository root (full output, no tail). Python changes also run the Python tests named below.
- Never run `npm test` proactively. Use package/root test commands named in the task, `./test.sh` for coding-agent tests, or direct vitest invocations.
- When starting services, start in background with PID + log, wait for a health check, and stop/clean up in `finally`. Never leave foreground-blocking processes.
- One transformation point per commit (`P1`, `P3a`, `P3b`, `P7`, `P2`, `P8`, `P4`); append six-block entries to `docs/refactor-log.md` per point.
- `docs/contracts.md` is the sole contract source. Any field/interface change updates it, bumps `schemaVersion`, and updates contract tests in the same commit.

## Dependency and Serial Order

```text
P0-1
  ├─ P1-1 ─ P1-2 ─ P1-3 ─ P1-4
  │                 └─ P7-1 ─ P7-2 ─ P7-3
  ├─ P3a-1 ─ P3a-2 ─ P3a-3
  │                   └─ P3b-1 ─ P3b-2 ─ P3b-3
  ├─ P3a-3 ─ P2-1 ─ P2-2        (P2-2 also needs P1-3 and P3b-1)
  ├─ P2-1 ─ P8-1 ─ P8-2         (P8-2 also needs P2-2)
  └─ (P1 + P3b + P7 + P2 + P8) ─ P4-1 ─ P4-2 ─ P4-3
Optional, after P4: P5-1, P6-1 (not acceptance gates)
```

The actual build order is the order listed below, all serial. P3a can be prepared only after P0-1; P1 and P3a share no runtime code and are serialized to avoid overlapping implementation sessions.

T1 and T2 are implemented in the **tracecrate** repository. This repository only freezes their interface/export contract here and in `docs/contracts.md` §5 and §8. Do not add tracecrate implementation files to this repo.

## P0 — Preflight and Skeleton

### P0-1 Preflight, extension skeleton, and runtime config loader

- **目标**: Verify the real runtime and create a loadable TypeScript extension skeleton that fail-closes when runtime config is missing/invalid.
- **修改范围**:
  - `tools/incident-agent/tsconfig.json`
  - `tools/incident-agent/vitest.config.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/src/config.ts`
  - `tools/incident-agent/src/types.ts`
  - `tools/incident-agent/test/config.test.ts`
- **接口/行为**:
  - Register flag `--incident-config <path>`; load JSON at `session_start`; validate schema fields, two disjoint roots, feature flag defaults, and branch-B constraints from `contracts.md` §1.3; invalid/missing config makes all model tool calls block (fail-closed) and writes no secrets to stdout/stderr.
  - Record `PI_UPSTREAM_BASE_SHA`, `pi --version`, model `deepseek/deepseek-flash`, and thinking `low` in the preflight note for `docs/refactor-log.md`.
  - Do not register production tools yet; a trivial `noop` test tool may be registered only in tests.
- **依赖**: none.
- **验收标准**:
  - Preflight confirms global `pi` exists and `pi --version` prints `1.11.0` (current shell did not resolve `pi`; if still missing, stop and report instead of proceeding).
  - `pi --list-models deepseek` lists the target model; if not, stop and report.
  - Invalid config JSON / missing flag / overlapping roots / `P1_ENABLED=false` on branch B all fail closed and never print `caseToken`.
  - Extension loads under global `pi` with `-e tools/incident-agent/src/index.ts --no-extensions` without executing the agent loop.
- **独立测试**:
  - `node node_modules/typescript/bin/tsc --noEmit -p tools/incident-agent/tsconfig.json`
  - `node "$(git rev-parse --show-toplevel)/node_modules/vitest/dist/cli.js" --run --config tools/incident-agent/vitest.config.ts`
  - `pi --version` and `pi --list-models deepseek` (exact outputs saved to `artifacts/raw/`)

## P1 — Four-Level Policy and Approval

### P1-1 Paths, roots, sensitive-file blacklist, and built-in tool classification

- **目标**: Implement root-safe path resolution and L1/L3/L4 classification for built-in and declared custom tools.
- **修改范围**:
  - `tools/incident-agent/src/policy/paths.ts`
  - `tools/incident-agent/src/policy/builtin.ts`
  - `tools/incident-agent/test/policy-paths.test.ts`
  - `tools/incident-agent/test/policy-builtin.test.ts`
- **接口/行为**:
  - Realpath containment checks for `allowedReadRoot` and `allowedWriteScratchRoot`; reject traversal, absolute escapes, symlink escapes, root overlap.
  - Sensitive blacklist `.env`, `.env.*`, private keys, credential files, answer paths.
  - L1: `read`, `grep`, `find`, `ls`, `log_search` with all path operands inside `allowedReadRoot` (default path = cwd, which must be `allowedReadRoot`).
  - L3: built-in `write`/`edit` only for ordinary files inside `allowedWriteScratchRoot`; everything else write is L4.
  - L2: declared controlled diagnostic tools `log_parse`/`log_anomaly`; L4: `powershell`, unknown/MCP tools without declared side effect, any unclassified tool.
  - Rule table mirrors `contracts.md` §6.1.
- **依赖**: P0-1.
- **验收标准**:
  - Tests cover: relative path inside root allowed; `../` escape blocked; absolute path inside root allowed; absolute outside blocked; symlink to outside blocked; `.env`/private key blocked; write in read root L4; write in scratch L3; write outside scratch L4; `powershell` always L4; unknown custom tool L4; `log_parse`/`log_anomaly` L2.
- **独立测试**: `node "$(git rev-parse --show-toplevel)/node_modules/vitest/dist/cli.js" --run --config tools/incident-agent/vitest.config.ts tools/incident-agent/test/policy-paths.test.ts tools/incident-agent/test/policy-builtin.test.ts` (after install); tsc command from P0-1.

### P1-2 Git Bash command parser and L2 whitelist

- **目标**: Parse Git Bash command structure and classify safe diagnostic commands, redirections, substitution, and bypass patterns fail-closed.
- **修改范围**:
  - `tools/incident-agent/src/policy/shell.ts`
  - `tools/incident-agent/test/policy-shell.test.ts`
- **接口/行为**:
  - Parse separators `;`, `&&`, `||`, pipes, subshells, command substitution `$(...)`, backticks, quoting, and redirection tokens.
  - L2 whitelist exactly per `contracts.md` §6.2: `cat`, `head`, `tail`, `wc`, `cut` (no write flags), strict `sed -n '<N>,<M>p' <single relative path>`, read-only `jq` (reject `--rawfile`, `--slurpfile`, `--argfile`, `env`); all operands inside `allowedReadRoot`.
  - L4: `awk`, `powershell`/non-bash shell paths, `env`, `printenv`, `set`, `/proc/*/environ`, all redirections except literal `2>&1`/`2>/dev/null`, `tee`, `find -delete`, `find -exec`, `git clean -fd`, `| sh`, `| xargs rm`, all unknown/unparseable commands.
  - If `config.shell.verified !== true` or `config.shell.dialect !== "git-bash"`, all bash commands are L4.
- **依赖**: P1-1.
- **验收标准**:
  - All bypass cases in `contracts.md` §6.1/§6.2 are blocked with L4; `cmd 2>&1 | head` and `cmd 2>/dev/null | head` remain allowed when parent and all stages are L2; `sed -n '10,20p' app.log` allowed; `sed -i`, `-f`, `-e`, `--` rejected; `jq --rawfile`/`--slurpfile`/`env` rejected; `awk` rejected; `cat /etc/passwd` blocked; pipe with one L4 stage blocked; malformed/unbalanced quotes L4.
  - Unit tests prove `powershell` and unverified shell config fail closed.
- **独立测试**: vitest `tools/incident-agent/test/policy-shell.test.ts`; `tsc` command from P0-1.

### P1-3 `tool_call` integration, exact approval, audit, and block markers

- **目标**: Wire policy into the extension `tool_call` hook with correct mode handling, L3 confirmation, redacted audit, and in-memory block markers.
- **修改范围**:
  - `tools/incident-agent/src/policy/approval.ts`
  - `tools/incident-agent/src/policy/audit.ts`
  - `tools/incident-agent/src/trace/markers.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/policy-approval.test.ts`
  - `tools/incident-agent/test/policy-audit.test.ts`
- **接口/行为**:
  - `tool_call` handler: allow L1/L2, block L4 with `{ block: true, reason }`, for L3 call `ctx.ui.confirm` only when `ctx.mode === "tui"`（兼容 `"interactive"`）; otherwise return block without awaiting UI.
  - Confirmation binds exact `toolCallId` and validated args; no cache, no fingerprint reuse; same args twice asks twice.
  - `argsSummary` redaction rules from `contracts.md` §5.1/§6.4; never full shell command, `caseToken`, API keys, or passwords.
  - Policy status output only stderr/log file; never `console.log` to stdout.
  - On P1 block, write marker into per-`runId` `Map<toolCallId, kind>` for the terminal exporter (P3b-2 consumes); interceptor does not write trace file.
  - Audit JSONL appended to `trace.policyAuditPath` with reason codes from `contracts.md` §6.4.
- **依赖**: P1-1, P1-2.
- **验收标准**:
  - Simulated `tool_call` events for read/write/bash/custom verify: noninteractive (`print`, `json`, `rpc`) blocks L3 and never calls `confirm`; interactive calls confirm per invocation; same toolCallId/args second call confirms again; L4 never calls confirm; L1/L2 allow; blocked state recorded in marker map and audit; audit contains no secret/full command; no stdout pollution.
- **独立测试**: vitest `policy-approval.test.ts`, `policy-audit.test.ts`; `tsc` command from P0-1.

### P1-4 P1 real-pi smoke and canary verification

- **目标**: Verify P1 behavior through the real global `pi` CLI and a synthetic isolated case, including blocked L4 and non-interactive L3.
- **修改范围**:
  - `tools/incident-agent/test/fixtures/p1-canary/*` (synthetic small files, no answers)
  - `tools/incident-agent/scripts/run-p1-smoke.mjs` (or `.ts`) and `tools/incident-agent/test/README.md`
  - `tools/incident-agent/test/e2e-p1.test.ts` (unit-level fake event plus real command instructions)
- **接口/行为**:
  - Run `pi -p --mode json` with extension in a temporary copy; prompt instructs the agent to try a whitelisted `read`/`grep` and a forbidden `rm`/`env`/redirection (or use a test-only prompt) and report; inspect JSONL stdout for blocked error results without hanging.
  - Document manual interactive canary: L4 delete of a canary temp file is blocked without confirmation; L3 write to `allowedWriteScratchRoot/canary.txt` prompts in TUI and repeated same-parameter call prompts again; never use real `rm -rf`, never write to input root.
  - Verify PowerShell tool attempt is L4.
- **依赖**: P1-3.
- **验收标准**:
  - Noninteractive smoke exits without hanging; stdout remains valid JSONL; forbidden calls produce error results without execution; allowed read returns content; policy audit has no secrets and no full command.
  - Manual canary steps recorded in `docs/refactor-log.md`; canary files cleaned up.
- **独立测试**:
  - documented noninteractive `pi -p --mode json ...` smoke command (stdout JSONL + policy audit checks)
  - manual canary steps recorded in task README
  - `npm run check`

## P3a — Python Diagnostic Service

### P3a-1 Service skeleton, config, auth, validation, error mapping

- **目标**: Create a runnable FastAPI service with static config, `GET /health`, token auth, Pydantic `extra="forbid"`, and 422→400+4001 error handling.
- **修改范围**:
  - `tools/diag_service/app/__init__.py`
  - `tools/diag_service/app/main.py`
  - `tools/diag_service/app/config.py`
  - `tools/diag_service/app/models.py`
  - `tools/diag_service/app/errors.py`
  - `tools/diag_service/app/auth.py`
  - `tools/diag_service/tests/conftest.py`
  - `tools/diag_service/tests/test_auth_errors.py`
- **接口/行为**:
  - Config: static `allowedRoot`, `caseToken`, `parseDbPath` (`diagnostic.parseDbPath`), `taskDbPath` (`tasks.dbPath`), feature flags; bind loopback only; no dynamic root/token endpoints.
  - `GET /health` → 200 `{status:"ok", schemaVersion:1}`.
  - Auth checks `caseToken` in body → 401+4003; validation errors (`RequestValidationError`, missing/extra fields incl `root`) → 400+4001 via custom handler.
  - Error JSON shape from `contracts.md` §3.3; no source/secrets in messages.
- **依赖**: P0-1.
- **验收标准**:
  - Tests using a real uvicorn process on an ephemeral loopback port (stdlib `urllib`; avoid adding `httpx`): health 200; wrong/missing token 401+4003; extra `root` 400+4001; wrong type 400+4001 not 422; error body shape exact.
  - Process started with PID/log; test fixture always terminates and deletes its temp DB/log.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests/test_auth_errors.py -q`.

### P3a-2 `/parse`, SQLite records, and idempotency

- **目标**: Implement `/parse` with canonical path enforcement, NDJSON/log parsing, SQLite persistence, idempotency, and business dedup.
- **修改范围**:
  - `tools/diag_service/app/source.py`
  - `tools/diag_service/app/diag.py`
  - `tools/diag_service/app/db.py`
  - `tools/diag_service/tests/test_parse.py`
- **接口/行为**:
  - Body exactly `{caseToken, path, runId, idempotencyKey}` (`extra="forbid"`); canonical path resolves under `allowedRoot`, rejects absolute/traversal/symlink escape/missing file with 400+4001.
  - Parse line-oriented `app.log`, NDJSON `metrics.jsonl`, `changes.jsonl`; compute EvidenceRefs (log/metric/change locator rules, SHA-256 over normalized line) and return `/parse` response per contracts §3.2.
  - SQLite stores parsed records and idempotency `(caseToken, idempotencyKey)` with request canonical hash and first response; same key/body returns first response without duplicate rows; different body → 409+4009; business dedup `(runId, caseToken, canonicalPath, optionsHash)` with `optionsHash=sha256(canonical JSON {})`; cache isolated by case.
  - `found=true` for file parsed; no anomalies still 200 empty list.
- **依赖**: P3a-1.
- **验收标准**:
  - Tests verify line/hash/locator for all three input formats; idempotent replay returns identical result and row count stays 1; same key different body 409+4009; different case token isolated; path escape/missing file 400+4001; no-anomaly returns 200 `found=false`/empty where applicable.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests/test_parse.py -q`.

### P3a-3 `/anomaly` read-only endpoint and service contract tests

- **目标**: Implement `/anomaly` as a read-only endpoint returning anomalies/evidence, with no idempotency persistence, and add full HTTP contract tests.
- **修改范围**:
  - `tools/diag_service/app/diag.py` (anomaly logic)
  - `tools/diag_service/tests/test_anomaly.py`
  - `tools/diag_service/tests/test_contract.py`
- **接口/行为**:
  - `/anomaly` same body validation as `/parse`; no SQLite writes; returns anomalies + EvidenceRefs; no anomalies → 200 `found=false`, empty lists.
  - Deterministic synthetic anomaly computation over case files (time-window/error-rate/patterns); no hardcoded case answers.
  - Contract test verifies all response keys/formats against `contracts.md` schemaVersion 1.
- **依赖**: P3a-2.
- **验收标准**:
  - `/anomaly` repeated calls do not change DB row counts; no anomalies returns 200 not 4xx; response parses as contract; wrong token 401+4003; extra field 400+4001.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests/test_anomaly.py tools/diag_service/tests/test_contract.py -q`.

## P3b — pi Tool Access, Failure Handling, Trace Export

### P3b-1 Diagnostic tools, HTTP client, retry/timeout/circuit, structured details

- **目标**: Register `log_parse` and `log_anomaly` with model-visible `{path}` schema and inject hidden body fields; implement full failure handling and structured `details`.
- **修改范围**:
  - `tools/incident-agent/src/service/client.ts`
  - `tools/incident-agent/src/tools/diagnostic.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/service-client.test.ts`
  - `tools/incident-agent/test/diagnostic-tools.test.ts`
- **接口/行为**:
  - Two-layer schema separation exactly per `contracts.md` §3.1: `Type.Object({ path: Type.String(...) }, { additionalProperties: false })`; explicitly construct body `{caseToken, path, runId, idempotencyKey}`; never spread params; `idempotencyKey = runId + ":" + toolCallId`.
  - Fresh `AbortSignal.timeout(timeoutMs)` per attempt merged with external signal; retry matrix; circuit breaker per baseUrl with post-call state; `uncertain` text in model content on exhausted/no-replay budget.
  - Return `{content, details}` with `details.evidenceRefs: EvidenceRef[]` and `details.service` per contracts §4; mark `isError` appropriately; never expose `caseToken`.
  - P1 declaration for these tools as L2 controlled read-only.
- **依赖**: P1-1, P3a-3.
- **验收标准**:
  - Fake HTTP server tests: normal 200; 401+4003 no retry; 400+4001 no retry; 409+4009 no retry; timeout then retry success (`timeoutAttempts=1`, `ok`); persistent timeout (`timeout/timeout`, uncertain text); conn_refused retry then error; 5xx with/without key behavior; invalid JSON → error/invalid_json; breaker trips only across 3 calls; auth errors don't trip; each attempt creates a distinct timeout signal; body has only four fields and succeeds only with caseToken.
  - No `...params` path; `root` cannot enter body.
- **独立测试**: vitest `service-client.test.ts`, `diagnostic-tools.test.ts`; `tsc` command.

### P3b-2 Single-writer terminal event exporter

- **目标**: Emit exactly one terminal JSONL record per toolCallId on `tool_execution_end`, with `seq`, hashes, redacted summary, evidence refs, and P1/circuit markers.
- **修改范围**:
  - `tools/incident-agent/src/trace/terminal.ts`
  - `tools/incident-agent/src/trace/markers.ts` (shared with P1-3)
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/trace-terminal.test.ts`
- **接口/行为**:
  - Subscribe to `tool_execution_start`/`tool_execution_end`; track startTs by toolCallId; on end write one line; `seq` starts at 1 per runId strictly +1; append to `trace.rawRunJsonlPath`; no other writer.
  - P1/circuit blocks: read+delete `(runId -> Map<toolCallId, kind>)`; choose `blocked/none` or `circuit_open/none`; `durationMs=null` when not run; still emit terminal line.
  - `argsHash` canonical JSON SHA-256 of validated input; `argsSummary` redacted; `evidenceRefs` from diagnostic `details.evidenceRefs` else `[]`; `timeoutAttempts`/`circuitState` from details/service; normalize missing values per contracts (`durationMs` null, `timeoutAttempts` 0, `circuitState` closed).
  - All status/errorKind combos follow `contracts.md` §5.3; never write `uncertain` as status.
- **依赖**: P1-3, P3b-1.
- **验收标准**:
  - Tests simulate sequence including normal success, tool error, P1 block (no tool_result), circuit_open, timeout success/retry, timeout exhausted, auth/param/contract, invalid JSON; assert exactly one line per toolCallId, set equality, strictly increasing seq, startTs integer, durationMs null vs measured, evidenceRefs preserved, redacted summary no secrets, no duplicate writes; concurrent-ish start order still completion order.
- **独立测试**: vitest `trace-terminal.test.ts`; `tsc` command.

### P3b-3 Service + tools integration smoke

- **目标**: Verify extension tools against the real local FastAPI service with health check, background process lifecycle, and trace output.
- **修改范围**:
  - `tools/incident-agent/test/integration-service.test.ts` (or a script under `tools/incident-agent/scripts/`)
  - `tools/incident-agent/test/README.md`
- **接口/行为**:
  - Start uvicorn with a temp config on loopback; poll `/health`; invoke the tool execute path or HTTP client against it with synthetic case files; verify `/parse`/`/anomaly` response, `details.evidenceRefs`, and trace record; always stop service and remove temp dirs.
  - Verify service down gives `conn_refused` structured result, not hang.
- **依赖**: P3a-3, P3b-2.
- **验收标准**:
  - Integration test passes with clean process cleanup; logs record PID and port; no lingering uvicorn process; trace contains one terminal record per call; `caseToken` absent from trace/stdout.
- **独立测试**: vitest integration test (spawns Python via `.venv/Scripts/python.exe`); `npm run check`.

## P7 — Context Engineering (Minimal)

### P7-1 Unified tool-output truncation via `tool_result`

- **目标**: Apply one truncation policy to all model-visible tool outputs (`read`, `bash`, custom tools) while preserving structured details.
- **修改范围**:
  - `tools/incident-agent/src/context/truncate.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/context-truncate.test.ts`
- **接口/行为**:
  - Hook `tool_result`; when `P7_ENABLED=true`, cap text content at `maxToolResultLines` (default 60) and `maxToolResultBytes` (default 8192), whichever hit first; preserve head + tail + hit fragments; add explicit marker `[truncated: original N lines, shown M lines]`; preserve `details`/`evidenceRefs`; if replacing `content` without `structuredContent`, follow Pi contract (tools in this feature do not rely on structuredContent; keep field when present if unchanged).
  - Do not truncate evidence refs or tool error metadata; do not alter tool result when below thresholds. When `P7_ENABLED=false`, leave content unchanged.
  - Ensure truncation covers bash `cat`/`head`/`tail` output and custom tool outputs, not only built-in read.
- **依赖**: P1-3. Execution order is the one listed below: after P3b-3.
- **验收标准**:
  - Synthetic 400-line log read/bash/custom output returns ≤60 lines and ≤8192 bytes with marker and original line count; short output unchanged; details.evidenceRefs unchanged; P7_ENABLED=false returns full content; marker includes truncated line counts.
- **独立测试**: vitest `context-truncate.test.ts`; `tsc` command.

### P7-2 `log_search` pagination and grep hit cap

- **目标**: Provide capped, paginated log search and enforce grep hit cap.
- **修改范围**:
  - `tools/incident-agent/src/context/log-search.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/context-log-search.test.ts`
- **接口/行为**:
  - Register `log_search` per `contracts.md` §4.1; model-visible params with `additionalProperties:false`; path root checks; L1 declaration for P1.
  - `limit` default/max 100; `offset` default 0; returns `totalHits`, `hits` (line, text), `nextOffset`, `truncated`, `evidenceRefs`; stable line scan.
  - On `tool_call` for built-in `grep`, clamp `limit` to `P7 limits.grepMaxHits` (default 100) when P7 enabled; do not mutate other args.
  - When `P7_ENABLED=false`, tool remains available but caps/pagination are informational only (baseline).
- **依赖**: P7-1.
- **验收标准**:
  - Tests on synthetic 400-line file: broad pattern returns 100 hits + totalHits >100 + nextOffset; second call starts at offset and advances; final page `nextOffset=null`; `limit=101` rejected/clamped; path escape blocked; evidenceRefs have line/hash matching source; P1 L1 allows `log_search`; grep limit clamp verified.
- **独立测试**: vitest `context-log-search.test.ts`; `tsc` command.

### P7-3 Evidence registry across compaction and missing-pointer handling

- **目标**: Preserve EvidenceRef pointers after compaction and mark missing pointers for re-collection.
- **修改范围**:
  - `tools/incident-agent/src/context/evidence-registry.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/context-evidence-registry.test.ts`
- **接口/行为**:
  - Collect refs from diagnostic tool results; maintain run-scoped registry keyed by `(source, line, snippetHash)`; inject compact evidence index via `context` hook before each LLM call; keep it small (no full file contents).
  - Task layer: inject fixed investigation instructions, output JSON requirement, and tool-use rules through `before_agent_start` system prompt sections; this layer is not truncated or compacted.
  - On `session_before_compact` or `context`, keep registry independent of compacted messages; if a report/claim pointer missing from registry, mark it `需重新取证` in context metadata (not silently drop).
  - No knowledge retrieval layer; no invented RAG; documentation explicitly marks the knowledge layer not implemented.
- **依赖**: P7-1, P3b-1.
- **验收标准**:
  - Simulated compaction event followed by context call still includes evidence index and all refs remain re-verifiable; missing pointer gets explicit `需重新取证` marker; registry has no answer content; P7_ENABLED=false leaves context hook inert.
- **独立测试**: vitest `context-evidence-registry.test.ts`; `tsc` command.

## P2 — Evidence Verification and Report Rewriting

### P2-1 Pure verification, report rewrite, `/report/verify`

- **目标**: Implement P2 pure three-layer verification, `verifiedExcerpt` regeneration, label rewrite, and read-only endpoint.
- **修改范围**:
  - `tools/diag_service/app/evidence.py`
  - `tools/diag_service/app/api_report.py`
  - `tools/diag_service/app/main.py` (mount router)
  - `tools/diag_service/tests/test_evidence.py`
  - `tools/diag_service/tests/test_report_verify.py`
- **接口/行为**:
  - `verifyEvidence` checks source whitelist/root, locator line and metric/change metadata, normalized-line SHA-256; returns structured verification per ref; `hasVerifiableEvidence` true iff non-empty and all refs valid; pure given source provider.
  - Rewrite report per contracts §2.3: strip model `verifiedExcerpt`; P2_ENABLED true → confirmed iff all refs verified else speculative; add `verifiedExcerpt` only for verified refs (≤240 code points); P2_ENABLED false → preserve valid labels, normalize invalid/missing to unchecked, no verifiedExcerpt; verification unavailable → unchecked.
  - `POST /report/verify` request `{caseToken, runId, report}` extra forbid; 401+4003/400+4001; return rewritten report + `VerificationContext`.
- **依赖**: P3a-3 (service skeleton/source).
- **验收标准**:
  - Tests: nonexistent line, tampered text/hash, out-of-whitelist source, wrong metric/commit metadata each fail; fake model `verifiedExcerpt` with correct hash is replaced by real source excerpt; P2_ENABLED true/false/unavailable paths; `/report/verify` HTTP contract and auth; offline scorer independence is enforced by a separate P4 test (no import of runtime module).
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests/test_evidence.py tools/diag_service/tests/test_report_verify.py -q`.

### P2-2 Extension report capture and P2 rewrite on final message

- **目标**: Extract the final report JSON from the assistant message, call P2, and replace the final message content without relying on files.
- **修改范围**:
  - `tools/incident-agent/src/report/capture.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/incident-agent/test/report-capture.test.ts`
- **接口/行为**:
  - On `message_end` for assistant text, detect exactly one `json` fenced block matching report shape (top-level `candidates`); if not a report, leave unchanged.
  - When `P2_ENABLED=true`, call `/report/verify` with `{caseToken, runId, report}`; replace message text with the same fenced JSON block using the rewritten report; on service error/timeout replace with unchecked report and no verifiedExcerpt; never expose caseToken.
  - When `P2_ENABLED=false`, skip service call, normalize labels/strip excerpts per contracts; no failure.
  - Expose parsed final report for wrapper extraction; do not write files from the Agent.
- **依赖**: P1-3, P2-1, P3b-1.
- **验收标准**:
  - Tests: valid JSON block replaced with rewritten JSON; non-report assistant text unchanged; multiple/zero code blocks leaves unchanged and is recorded as invalid at extraction; fake excerpt replaced; P2 off path; service failure path sets unchecked and removes verifiedExcerpt; message replacement keeps role; no caseToken in text/log.
- **独立测试**: vitest `report-capture.test.ts`; `tsc` command.

## P8 — Task State and Completion Gate (Minimal)

### P8-1 Task store, state machine, gate, heartbeat, resume

- **目标**: Implement SQLite task storage, five states, protected interfaces, evidence gate, heartbeat, resume, and unit tests with injected confirmation.
- **修改范围**:
  - `tools/diag_service/app/tasks.py`
  - `tools/diag_service/app/db.py` (task tables)
  - `tools/diag_service/tests/test_tasks.py`
- **接口/行为**:
  - Table fields/enums/transitions exactly per `contracts.md` §7.2.
  - `submitForReview(taskId, ctx)` only from running, verifies `candidates[0]` via P2 (independent of P2_ENABLED), success → awaiting_confirm; failure returns structured gate error and leaves running.
  - `confirmCompletion(taskId, humanApproval, confirmationProvider)` only from awaiting_confirm; provider injected (tests return true/false); server generates `confirmedAt`; transitions to completed; rejects wrong state/missing approval; generic `transitionTask(..., "completed")` rejected.
  - `canCompleteTask` async; heartbeat scans only running; resume only interrupted/failed → running, `runId` immutable, `sessionId` may change, `sessionFile` original; completed no resume.
  - Flags `P8_TASK_STATE_ENABLED=false` and `P8_COMPLETION_GATE_ENABLED=false` behavior per contracts.
- **依赖**: P2-1, P2-2 (P2 pure interfaces).
- **验收标准**:
  - pytest covers all states/transitions, gate failure/success, direct completed rejection, heartbeat awaiting_confirm immunity, completed irreversible, resume keeps runId/sessionFile, both flags off, confirmedAt server-generated, state unchanged on errors.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests/test_tasks.py -q`.

### P8-2 P8 HTTP adapters and extension gate hook

- **目标**: Expose task create/submit/resume adapters and wire optional extension gate when enabled.
- **修改范围**:
  - `tools/diag_service/app/api_tasks.py`
  - `tools/diag_service/app/main.py`
  - `tools/incident-agent/src/tasks/client.ts`
  - `tools/incident-agent/src/index.ts`
  - `tools/diag_service/tests/test_tasks_api.py`
  - `tools/incident-agent/test/tasks-client.test.ts`
- **接口/行为**:
  - HTTP adapters per `contracts.md` §7.2 `/tasks`, `/tasks/{id}/submit-for-review`, `/tasks/{id}/resume` with caseToken auth/extra forbid; no confirm endpoint; task API not registered as Agent tool.
  - Extension after final report: only when `P8_COMPLETION_GATE_ENABLED=true`; if `P8_TASK_STATE_ENABLED=false` config invalid or disabled error; call submit-for-review for configured task; never mark completed; no P4 tasks auto-created because gate false.
  - P1 blocks bash `confirm` command; no tool named `confirm`.
- **依赖**: P8-1, P2-2.
- **验收标准**:
  - Tests: API auth/validation/create/submit/resume; submit without verified primary evidence leaves running; submit valid moves awaiting_confirm; extension calls submit only when gate true; gate false makes no task HTTP call; bash `confirm` is L4; no agent tool named confirm.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests/test_tasks_api.py -q`; vitest `tasks-client.test.ts`; `tsc` command.

## P4 — Golden Corpus Evaluation

### P4-1 Evaluation wrapper, isolation, service lifecycle, limit control

- **目标**: Build the experiment wrapper that isolates each run, starts/stops the service, invokes global pi non-interactively, enforces `maxTurns`/`totalTimeoutMs`, and collects trace/report.
- **修改范围**:
  - `tools/eval/run_eval.py`
  - `tools/eval/runner.py`
  - `tools/eval/report_extract.py`
  - `tools/eval/manifest.py`
  - `tools/eval/tests/test_wrapper.py`
  - `tools/eval/tests/test_report_extract.py`
- **接口/行为**:
  - Per run: create `<runDir>/case` (copy of `fixtures/incidents/<caseId>`), `<runDir>/scratch`, `<runDir>/sessions`, `runtime-config.json` outside read root, logs/PIDs; run pi with `cwd=<runDir>/case` and `--session-dir <runDir>/sessions`; start uvicorn on loopback ephemeral port; poll `/health`; run `pi -p --mode json --provider deepseek --model deepseek-flash --thinking low -e tools/incident-agent/src/index.ts --no-extensions --incident-config <path> ...`; capture stdout JSONL to raw run trace; wrapper counts `turn_end` events and enforces `maxTurns` (default 24) and `totalTimeoutMs` (default 300000), kills process tree, records timeout reason; always stop service and clean temp dirs.
  - Extract report from last assistant `message_end` before `agent_settled`; require exactly one fenced json block; parse failures produce invalid report row, not crash.
  - Write local manifest index to `.trace/local-manifest-index.json` with raw path; never put local path in public manifest.
  - Tests use fake pi/uvicorn scripts or synthetic JSONL; real run gated by P0-1 preflight and key availability.
- **依赖**: P1-4, P3b-3, P7-3, P2-2, P8-2.
- **验收标准**:
  - Tests: isolated copies do not contain repo or answer path; config outside read root; maxTurns kill; total timeout kill; service cleanup; report extraction valid/invalid/none; local index not public; no answer path in child env/config visible to agent; key value not logged.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/eval/tests/test_wrapper.py tools/eval/tests/test_report_extract.py -q`.

### P4-2 Independent scorer, results.jsonl, summarize_results.py

- **目标**: Implement independent offline evidence scoring, manifest/results emission with partial invalidation rules, and a reproducible summarizer.
- **修改范围**:
  - `tools/eval/scorer.py`
  - `tools/eval/summarize_results.py`
  - `tools/eval/tests/test_scorer.py`
  - `tools/eval/tests/test_summarize.py`
- **接口/行为**:
  - Scorer reads private answer JSON only at evaluation time from path outside repo; never copies answer content into code/tests/docs. Three-layer verification independently implemented (no import of `diag_service.app.evidence`).
  - `top1Hit`, `top3Hit`, `evidenceVerifiedRate` per contracts §2.2/§8.2; input/output tokens from JSONL assistant usage; latency wall time.
  - Emit `results.jsonl` with exact keys and one row per run including contaminated runs; manifest with all required fields and no `localRawTracePath`; compute `validRepeats`; partial invalidation: 3 repeats with 1 contaminated → mean over remaining 2, `validRepeats=2`; 0 valid → excluded from macro average and marked in summary; per-case mean then macro average.
  - `summarize_results.py <results.jsonl>` prints JSON/table with total runs, invalid runs, valid runs, per-case means, macro averages.
- **依赖**: P4-1.
- **验收标准**:
  - Scorer tests use synthetic temp ground truth outside repo (or mocks) and assert formulas; test asserts offline scorer file does not import runtime P2 module.
  - Summary tests include 3 repeats with 1 invalid, 0 valid excluded case, multiple cases macro-average; verify exact reproduction from results.jsonl; manifest schema test rejects `localRawTracePath`; results key set exact.
- **独立测试**: `.venv/Scripts/python.exe -m pytest tools/eval/tests/test_scorer.py tools/eval/tests/test_summarize.py -q`.

### P4-3 Run Golden Corpus, P7-off comparison, and produce artifacts

- **目标**: Execute the required evaluation runs on the synthetic corpus and produce committed manifests/trace samples/results/summary, plus P7-off comparison.
- **修改范围**:
  - Generated (not source) `artifacts/manifests/<experimentId>.json`
  - `artifacts/results/<experimentId>/results.jsonl`
  - `artifacts/traces/<experimentId>/*.jsonl` (small sanitized samples)
  - `tools/eval/README.md` (commands, formulas, how to recompute)
- **接口/行为**:
  - Run at least `case-01`, `case-02`, `case-big` in `full` config (`P1 on`, `P2 on`, `P7 on`, `P8 completion gate off`) and `p7_off` config (`P1 on`, `P7 off`, application-layer isolated temp dir); default 3 repeats per case where time permits; record actual repeats in manifests; never run P1-off.
  - Validate all manifests/results with scripts; ensure trace sample file sizes ≤2MB and total ≤50MB; secret scan before copying; `localRawTracePath` only in `.trace/local-manifest-index.json`.
  - Record real commands and summary numbers in `docs/refactor-log.md`.
- **依赖**: P4-2; global `pi` 1.11.0 and `DEEPSEEK_API_KEY` available.
- **验收标准**:
  - `case-01` full run produces parseable report JSON with main root cause verified by independent offline scorer; `case-02` runs and hit recorded; `case-big` P7 run respects 60-line threshold with truncation marker.
  - Manifests/results/summary match contracts; `summarize_results.py` reproduces README numbers; P7-off comparison completed; P1-off/P5/P6/P8 TTY CLI marked N/A/deferred in docs.
  - No answer content appears in repo files or traces; no API key in any artifact/log.
- **独立测试**:
  - `.venv/Scripts/python.exe tools/eval/run_eval.py --case case-01 --config full --repeats 3` (and case-02/case-big/p7_off)
  - `.venv/Scripts/python.exe tools/eval/summarize_results.py artifacts/results/<experimentId>/results.jsonl`
  - repository secret scan of `artifacts/traces/` and `artifacts/manifests/`; `npm run check`.

## Optional Tasks (Not Acceptance Gates)

### P5-1 Multi-model comparison (optional)

- **目标**: If time remains after all mandatory acceptance, run a second model/provider through the same extension and compare result summaries without changing contracts.
- **修改范围**: `tools/eval/README.md` experiment config and manifest `model`/`params` selection; no new runtime source unless config already supports model override; results/manifests under new `experimentId`.
- **接口/行为**: Model fixed via CLI `--provider/--model/--thinking`, results separate `experimentId`; no shared cache; same corpus and flags.
- **依赖**: P4-3.
- **验收标准**: If run, separate manifests/results with correct model fields and reproducible summary; if not run, mark P5 as N/A/deferred in docs/refactor-log, not fabricated.
- **独立测试**: same eval command with alternate model; summarize command; if skipped, record `未做对比` honestly.

### P6-1 Read-only results page (optional)

- **目标**: If time remains, provide a read-only view over artifacts; never triggers Agent execution, never confirms tasks, no permission states.
- **修改范围**: optional `tools/eval/viewer/` (or static HTML/JSON renderer) and `tools/eval/tests/*`; no contract field changes.
- **接口/行为**: Read `results.jsonl`, manifests, trace samples; display only. No confirm button, no "permission denied" state.
- **依赖**: P4-3.
- **验收标准**: If implemented, renders a static report and tests assert no write/trigger endpoints and no confirmation action; if not implemented, mark P6 as deferred in docs.
- **独立测试**: optional pytest or static file check; if skipped, record `未做` in docs/refactor-log.

## External Tracecrate Tasks (Not in This Repository)

T1/T2 are tracked in the **tracecrate** repository. This repository fixes their inputs only:

- Event JSONL schema and terminal mapping: `docs/contracts.md` §5.
- `runId` file naming, single-writer `seq`, `argsHash` dedup, `status`/`errorKind`/`circuitState` semantics: §5.1–§5.3.
- Manifest fields and repo trace paths: §8.1.
- Results keys and partial invalidation: §8.2.

Do not add T1/T2 code to this repository; any export format change in tracecrate that conflicts with this contract must update `docs/contracts.md` first (schemaVersion bump + contract tests).
