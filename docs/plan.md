# Plan: Incident Triage Agent

## Metadata

| Field | Value |
|---|---|
| `PI_UPSTREAM_BASE_SHA` | `8c9aa787aa4c4f57491f692a10b56f9bd355732b` |
| `SANDBOX_BRANCH` | `B` (no true container/VM sandbox; host application-layer protection) |
| Interface contract | [`docs/contracts.md`](contracts.md) — sole source; this plan does not copy field tables |
| Spec | [`docs/spec.md`](spec.md) |
| Tasks | [`docs/tasks.md`](tasks.md) |

## 1. Technical Approach and Rationale

### 1.1 Extension + local Python service instead of modifying pi core

Chosen design:

- **`tools/incident-agent/`** — a TypeScript pi extension loaded by the global `pi` CLI with `-e <entry.ts> --no-extensions`. It implements P1 policy, P3b diagnostic tool wrappers/HTTP fallback, P7 output control/evidence registry/`log_search`, terminal event export, report capture, and P2/P8 wiring.
- **`tools/diag_service/`** — a FastAPI + SQLite service on `127.0.0.1` that owns file access under `allowedRoot`, diagnostic `/parse` and `/anomaly`, pure P2 evidence verification and `/report/verify`, and P8 task state/gate/API logic.
- **`tools/eval/`** — a Python wrapper that creates per-run isolated directories, starts/health-checks/stops the service, invokes `pi`, enforces external turn/timeout limits, extracts the final report, runs the independent offline scorer, writes immutable manifests/result rows, and provides `summarize_results.py`.

Why:

- The runtime is the globally installed `pi` `1.11.0`; the fork does not need to build the whole monorepo or alter upstream packages. Pi's extension loader uses jiti to load TypeScript directly, and `--no-extensions -e <file>` avoids the repository's `.pi/extensions/` files.
- File access and evidence verification live in the Python service, where `allowedRoot` is already enforced for diagnostic APIs. This also gives P2 and P8 one implementation language, SQLite storage, and pytest coverage.
- The extension uses documented host hooks: `tool_call`, `tool_result`, `tool_execution_end`, `message_end`, `agent_settled`, etc. Upstream behavior stays intact.

Alternatives and costs:

| Alternative | Why not chosen | Cost of chosen path |
|---|---|---|
| Fork/modify `packages/coding-agent` core | Requires monorepo build; increases upgrade drift; risks breaking upstream tests/behavior | Extension can only use public hooks; some behavior (e.g. raw payload mutation) must go through `tool_call`/`tool_result`/`context`/`message_end`. |
| Node/TypeScript-only service | Avoids cross-language HTTP, but SQLite/Node version availability is less certain and P3a was explicitly specified as Python FastAPI + SQLite | Extra local HTTP boundary and process lifecycle; solved with health checks, timeouts, single writer, and structured error mapping. |
| P2/P8 all in TypeScript extension | No HTTP calls for verify/tasks, but duplicates file access and P8 storage, and weakens Python test path | P2/P8 require service availability; extension falls back to `unchecked` labels when verification is unavailable, and P4 disables the P8 gate. |
| P7 only in custom tools | Simpler but misses built-in `read`/`bash` output channels | `tool_result` hook must handle content replacement carefully and preserve `details.evidenceRefs`. |

### 1.2 Config and feature flags

- The wrapper writes a per-run runtime config JSON outside `allowedReadRoot` and passes its absolute path with `--incident-config <path>` to the extension and the same config to the Python service. The extension registers the flag via `registerFlag` and reads it after `session_start` (before the agent loop); it is never sent to the model and never exported to bash environment.
- All constraint mechanisms are independently switchable through `features` in the runtime config: `P1_ENABLED`, `P2_ENABLED`, `P7_ENABLED`, `P8_TASK_STATE_ENABLED`, `P8_COMPLETION_GATE_ENABLED`, `P3_RETRY_ENABLED`, `P3_CIRCUIT_BREAKER_ENABLED`. Defaults and behavior are fixed in `contracts.md` section 7.1.
- **A/B design for P4**: the same extension and service run both sides; only the selected feature flag(s) change in the runtime config:
  - Full: P1 on, P2 on, P7 on, P8 completion gate off.
  - P7-off control: P1 on, P2 on, P7 off, P8 completion gate off, in an isolated temp directory under application-layer constraints.
  - Optional single-factor runs: P2 on/off (report labels), P3 retry/breaker on/off; each is recorded in the manifest `params`.
  - Branch B never runs P1-off; P1-off and P1 safety ablation are deferred. Branch B rejects `P1_ENABLED=false` at config validation.
- Each run records all flags in the manifest (`params`, plus top-level `p8CompletionGateDisabled`); no hidden code path differs between baseline and treatment.

### 1.3 P2/P8 placement and interfaces

- P2 pure verification functions are in `tools/diag_service/app/evidence.py`; they take resolved source text and are callable without `P2_ENABLED`. `POST /report/verify` is read-only and returns rewritten report + verification context. The extension captures the final assistant message on `message_end` (only when it matches the report shape), calls `/report/verify` when `P2_ENABLED=true`, replaces the message with the rewritten report, or strips/rewrites labels to `unchecked` and removes `verifiedExcerpt` on service failure. When `P2_ENABLED=false`, it skips verification and preserves valid model labels (`confirmed`/`speculative`), normalizing invalid/missing labels to `unchecked`, and strips `verifiedExcerpt`.
- P8 task state is in `tools/diag_service/app/tasks.py` with a SQLite `tasks` table and `submitForReview`/`confirmCompletion`/`canCompleteTask`/`resumeTask`/heartbeat scan. HTTP adapters (`POST /tasks`, `POST /tasks/{id}/submit-for-review`, `POST /tasks/{id}/resume`) are used by the wrapper/extension; `confirmCompletion` has no HTTP adapter in this phase and is tested through a dependency-injected confirmation provider. Real `/dev/tty` CLI is deferred. The task fields and transition table are in `contracts.md` section 7.2.
- Extension P8 gate: only when `P8_COMPLETION_GATE_ENABLED=true`, after the final report is extracted, the extension calls `submitForReview` for the configured task. P4 sets the gate off; no automatic task is created or left behind. If the task state flag is off, APIs return a structured disabled error and no DB writes occur.

## 2. Files to Add or Modify

No upstream `packages/*` source files are modified. All new files are additive.

### 2.1 Documentation

- `docs/spec.md` (new)
- `docs/plan.md` (new)
- `docs/tasks.md` (new)
- `docs/contracts.md` (new, sole source)
- `docs/refactor-log.md` (added during implementation; six blocks per transformation point)

### 2.2 Extension (`tools/incident-agent/`)

- `tsconfig.json`, `vitest.config.ts`
- `src/index.ts` — extension factory, flags, hook wiring, P8 gate integration
- `src/config.ts` — runtime config loading/validation, feature flag resolution, fail-closed defaults
- `src/types.ts` — shared type definitions mirroring contracts
- `src/trace/markers.ts` — per-`runId` in-memory `Map<toolCallId, marker>` for P1/circuit markers
- `src/trace/terminal.ts` — single-writer terminal JSONL exporter on `tool_execution_end`, `seq`, args hash/summary, evidence extraction
- `src/policy/paths.ts` — root resolution, realpath containment, sensitive-file blacklist
- `src/policy/builtin.ts` — L1/L3/L4 classification for built-in and declared custom tools
- `src/policy/shell.ts` — Git Bash tokenizer/parser, L2 whitelist, redirection/command-substitution checks, fail-closed
- `src/policy/approval.ts` — exact per-call confirmation in `ctx.mode === "tui"`（兼容 `"interactive"`）; non-interactive block
- `src/policy/audit.ts` — redacted policy audit JSONL writer
- `src/service/client.ts` — diagnostic HTTP client, per-attempt timeout merge, retry matrix, circuit breaker
- `src/tools/diagnostic.ts` — `log_parse` and `log_anomaly` registrations, two-layer schema separation
- `src/context/truncate.ts` — P7 unified `tool_result` truncation (60 lines / 8192 bytes default, head/tail/hit markers)
- `src/context/log-search.ts` — `log_search` tool with 100-hit cap, total count, offset pagination, root checks
- `src/context/evidence-registry.ts` — run-scoped EvidenceRef registry preserved across compaction; missing-pointer marking
- `src/report/capture.ts` — final fenced JSON extraction and P2 rewrite integration
- `src/tasks/client.ts` — optional P8 HTTP adapter used only when gate enabled
- `test/*.test.ts` — unit tests for each module
- `test/fixtures/*` — synthetic small fixtures for policy/trace tests (no ground-truth answers)
- `scripts/run-p1-smoke.mjs` — P1 real-pi smoke runner
- `test/README.md` — smoke and manual canary steps

### 2.3 Python diagnostic/verification/task service (`tools/diag_service/`)

- `app/__init__.py`, `app/main.py` — FastAPI app factory and uvicorn entrypoint
- `app/config.py` — static service config (allowedRoot, caseToken, DB paths, flags)
- `app/models.py` — Pydantic request/response models with `extra="forbid"`
- `app/errors.py` — structured errors, `RequestValidationError` handler (422→400+4001)
- `app/auth.py` — caseToken check (401+4003)
- `app/source.py` — canonical path resolution under allowedRoot, line reader, CRLF→LF normalization
- `app/evidence.py` — P2 pure functions: `verifyEvidence`, `hasVerifiableEvidence`, report rewrite, `verifiedExcerpt`
- `app/diag.py` — `/health`, `/parse`, `/anomaly`, SQLite records, idempotency/business dedup
- `app/tasks.py` — P8 SQLite task store, state machine, gate, heartbeat scan, resume
- `app/api_report.py` — `/report/verify`
- `app/api_tasks.py` — P8 HTTP adapters (create, submit-for-review, resume)
- `tests/*` — pytest tests for auth/errors/idempotency/evidence/tasks/service processes

### 2.4 Evaluation harness (`tools/eval/`)

- `run_eval.py` — experiment driver: copy case into isolated run dir, write runtime config, start/health-check/stop service, invoke pi, enforce limits, record trace/manifest/results
- `runner.py` — subprocess wrapper with `maxTurns`/`totalTimeoutMs`, JSONL reader, process-tree cleanup
- `report_extract.py` — final assistant `message_end` before `agent_settled`, fenced JSON extraction/validation
- `scorer.py` — independent offline evidence verification and top1/top3/evidenceVerifiedRate scoring against private answers (reads answer path outside repo at eval time only)
- `manifest.py` — immutable manifest writer, input file hashing, trace copy/hash, local index writer
- `summarize_results.py` — reads `results.jsonl`, computes per-case means then macro averages, partial invalidation/excluded handling
- `tests/*` — pytest tests using synthetic temp cases; never copy private answers into the repo
- `tools/eval/README.md` — run commands, formulas, and recomputation steps

## 3. Data Flow

```text
wrapper
  ├─ copy case files -> <runDir>/case/            (allowedReadRoot, read-only)
  ├─ create empty    -> <runDir>/scratch/         (allowedWriteScratchRoot)
  ├─ write <runDir>/runtime-config.json           (outside allowedReadRoot)
  ├─ start uvicorn service (127.0.0.1, --config <runDir>/runtime-config.json)
  │    └─ /health poll -> run pi
  └─ run: pi -p --mode json -e <extension> --no-extensions \
          --provider deepseek --model deepseek-flash --thinking low \
          --incident-config <runDir>/runtime-config.json ... "排查本案"

pi extension
  ├─ tool_call -> P1 classifier -> allow / confirm (interactive only) / block + marker
  ├─ tool execution
  │    ├─ read/grep/find/ls/log_search -> bounded case files
  │    └─ log_parse/log_anomaly -> wrapper HTTP body -> Python service
  │         └─ /parse or /anomaly -> EvidenceRef[] + details.service
  ├─ tool_result -> P7 truncation + evidence registry + preserve details.evidenceRefs
  ├─ tool_execution_end -> single writer terminal JSONL (<runId>.jsonl, seq++)
  ├─ message_end (final report JSON) -> P2 /report/verify -> rewritten labels + verifiedExcerpt
  ├─ optional P8 gate -> /tasks/.../submit-for-review (only if gate enabled)
  └─ agent_settled -> final report available to wrapper

wrapper post-run
  ├─ parse trace + final report
  ├─ independent scorer (outside agent, maps caseId/source -> original fixtures)
  ├─ copy redacted small trace -> artifacts/traces/<experimentId>/<runId>.jsonl
  ├─ write artifacts/results/<experimentId>/results.jsonl
  ├─ write artifacts/manifests/<experimentId>.json (immutable)
  ├─ write .trace/local-manifest-index.json (local raw path, untracked)
  └─ run tools/eval/summarize_results.py
```

## 4. Interface Definitions

All wire schemas, enums, error codes, flags, task fields, manifest fields, and result keys are defined only in [`docs/contracts.md`](contracts.md). The plan references these sections:

- EvidenceRef/report/P2: `contracts.md` §2
- Diagnostic HTTP, idempotency, retry, breaker: §3
- Tool `details`/two-layer schema: §3.1 and §4
- Event JSONL schema and terminal mapping: §5
- P1 rules and audit: §6
- Feature flags, P8 task table/gate, manifest/results: §7–§8

Named interfaces implemented by tasks:

- Tools: `log_parse` / `log_anomaly` (model-visible `{ path }` only), `log_search` (P7; exact schema in `contracts.md` §4.1).
- Service: `GET /health`; `POST /parse`, `POST /anomaly`, `POST /report/verify`; P8 adapters `POST /tasks`, `POST /tasks/{taskId}/submit-for-review`, `POST /tasks/{taskId}/resume`.
- P2 pure functions: `verifyEvidence`, `hasVerifiableEvidence`.
- P8 functions: `submitForReview`, `confirmCompletion`, `canCompleteTask`, `transitionTask`, `resumeTask`, heartbeat scan.
- Extension flags: `--incident-config <path>`; runtime feature flags in config.

## 5. P1 Four-Level Policy Rules and Boundaries

Detailed operand rules and exact allowed commands are frozen in `contracts.md` §6.1–6.2. Summary:

- **L1**: `read`, `grep`, `find`, `ls`, `log_search`. Every path operand must resolve with realpath inside `allowedReadRoot`; sensitive-file blacklist applies; writes are never allowed.
- **L2**: controlled diagnostic tools `log_parse`/`log_anomaly` (service enforces root; no host mutation), and bash read-only whitelist in Git Bash: `cat`, `head`, `tail`, `wc`, `cut` (no write flags), strict `sed -n '<N>,<M>p' <single relative path>`, read-only `jq` with `--rawfile`/`--slurpfile`/`--argfile`/`env` rejected. All file operands inside `allowedReadRoot`; audit logged. `awk` is L4.
- **L3**: built-in `write`/`edit` only, only ordinary file targets inside `allowedWriteScratchRoot`. Requires per-call confirmation and only in `ctx.mode === "tui"`（兼容 `"interactive"`）; same arguments twice ask twice; confirmation binds `toolCallId` and exact validated args. Non-interactive (`print`/`json`/`rpc`) blocks immediately.
- **L4**: fail-closed and no confirmation: `powershell` (always), all shell redirections except literal `2>&1`/`2>/dev/null`, `tee`, `env`/`printenv`/`set`, `/proc/*/environ`, out-of-root reads/writes, sensitive files, unknown tools/MCP without declared side effect, `awk`, `find -delete`/`-exec`, `git clean -fd`, `| sh`, `| xargs rm`, command substitution/backticks with disallowed commands, any unparseable syntax, and any bash call when preflight did not verify Git Bash (`shell.verified=false` or `shell.dialect != "git-bash"`).
- **Parser boundary**: command splitting applies to `;`, `&&`, `||`, pipes, subshells, command substitution and backticks. All subcommands and all operands must be classified; if any subcommand is unknown or parsing is uncertain, the whole command is L4.
- **Reason and blocking contract**: `tool_call` returns `{ block: true, reason }`; no bare exceptions. P1/circuit block markers are held in per-`runId` memory maps only; trace writing happens once on `tool_execution_end`.

## 6. P7 Context Separation and Progressive Disclosure

Four conceptual layers:

1. **Task layer (not compacted)**: fixed investigation instructions and safety rules in the system prompt / `before_agent_start` system prompt sections. It contains the task objective, output JSON requirement, and tool-use rules; it is not rewritten by tool-output truncation.
2. **Session layer**: transcript history managed by pi. Compaction is allowed; a run-scoped evidence registry (collected from `details.evidenceRefs`) is injected into context as a compact evidence index so pointers survive compaction. If a pointer is missing from the registry, mark it `需重新取证`.
3. **Tool layer**: every model-visible tool output (`read`, `bash`, custom tools) is passed through `tool_result` and truncated uniformly; `details.evidenceRefs` and `details` stay intact. `grep` is capped at 100 hits; `log_search` provides total hits, capped hits, and `nextOffset` for pagination. Default model-visible thresholds: **60 lines** or **8192 bytes** per tool result (whichever is hit first), preserving head/tail and hit fragments, with an explicit `[truncated: original N lines, shown M lines]` marker. `P7_ENABLED=false` disables truncation and caps for the P7-off baseline.
4. **Knowledge layer**: explicitly **not implemented** this round. There is no vector store, no knowledge retrieval tool, and no claim of four-layer retrieval. The documentation and final report of scope must say so.

Compaction behavior: the evidence registry is injected by the `context` hook from extension state, so compaction cannot erase pointers; tool outputs remain in raw session JSONL, and an EvidenceRef always carries logical `source` + `locator.line` + `snippetHash` for re-verification.

## 7. Task Table Structure

SQLite table `tasks` in `tasks.dbPath`; the full column table, types, nullability, and transitions are frozen in `contracts.md` §7.2. Summary:

- Fields: `taskId` (PK), `runId` (unique), `caseId`, `state`, `sessionId`, `sessionFile`, `reportJson`, `verificationJson`, `createdAt`, `updatedAt`, `confirmedAt`, `confirmedBy`, `confirmationNote`, `confirmationSource`.
- State enum: `running` → `awaiting_confirm` (submitForReview only, verified evidence) → `completed` (confirmCompletion only, human approval); `running` → `failed`/`interrupted`; `interrupted`/`failed` → `running` via explicit resume; `completed` terminal and irreversible.
- Heartbeat scan selects only `state='running'`; `awaiting_confirm` is never auto-interrupted.
- `runId` is immutable across resume; `sessionId` may change; `sessionFile` remains the original session JSONL path (local only, never public manifest).
- Production TTY confirmation CLI is deferred; tests inject a confirmation provider and record `confirmationSource="test"`.

## 8. Compatibility

- No changes to upstream `packages/*`, `apps/*`, existing tests, or `.pi/extensions/`. Existing pi features keep their behavior.
- Extension uses only documented `ExtensionAPI` and event contracts (`tool_call`, `tool_result`, `tool_execution_end`, `message_end`, `context`, `agent_settled`, `session_start`). It registers its own tools and does not override built-in tools.
- `--no-extensions -e <file>` isolates the run from repository `.pi/extensions/`; explicit `-e` still loads with `--no-extensions` (source: `packages/coding-agent/docs/cli.md` and `src/cli/args.ts`).
- No monorepo build is required for the extension to run under global pi; Python is separate. `npm run check` remains valid for the repository; extension has its own `tsc --noEmit` and vitest config under `tools/incident-agent/`.
- Runtime version risk: repository source is `1.10.0`, while evaluation uses global `pi` `1.11.0`. The extension API shape must be verified against the actual global CLI in preflight (P0-1); if global `pi` is not found or is not 1.11.0, stop and report instead of silently adapting. Current shell did not resolve `pi`; preflight must locate it or add its directory to PATH.
- Python dependencies: the existing `.venv` contains FastAPI, uvicorn, Pydantic, pytest; tests use real uvicorn on an ephemeral port with stdlib HTTP client to avoid adding `httpx` unless explicitly approved.

## 9. Test Plan

### 9.1 Commands

- Extension typecheck: `node node_modules/typescript/bin/tsc --noEmit -p tools/incident-agent/tsconfig.json`
- Extension unit tests: `node "$(git rev-parse --show-toplevel)/node_modules/vitest/dist/cli.js" --run --config tools/incident-agent/vitest.config.ts`
- Python service tests: `.venv/Scripts/python.exe -m pytest tools/diag_service/tests -q`
- Evaluation unit tests: `.venv/Scripts/python.exe -m pytest tools/eval/tests -q`
- Repository check (after user installs dependencies): `npm run check`
- Real smoke: start service in background with PID/log, wait for `/health`, run `pi -p --mode json ...`, verify trace/report, then stop service and clean PID/log per task instructions.

No `npm test` is run proactively; per AGENTS, use `./test.sh` or specific vitest files for coding-agent tests. Tests never use real provider keys except the explicitly authorized DeepSeek evaluation runs; unit tests use fake HTTP servers and synthetic fixtures.

### 9.2 Required automated paths

- P1: all levels, non-interactive mode (`ctx.mode`), bypass corpus, root/symlink/sensitive-file checks, `powershell` L4, redirection rules, redacted audit, no stdout policy output, same-args L3 re-confirmation, canary smoke.
- P3: HTTP status/error codes, Pydantic 422→400+4001, auth 401+4003, idempotency first-result/conflict/case isolation, no-anomaly 200 found=false, retry matrix, fresh timeout per attempt, circuit accumulation across calls, invalid JSON.
- P3b/trace: every terminal exit writes once; exact `toolCallId` set equality; P1 block/circuit_open markers; monotonic `seq`; epoch-ms `startTs`; null `durationMs`; `evidenceRefs` extraction.
- P7: 60-line/8192-byte truncation on read/bash/custom outputs, truncation marker, grep/log_search hit cap and pagination, evidence registry survives compaction, missing pointer marked.
- P2: three-layer failures downgrade labels, forged excerpt with correct hash gets real `verifiedExcerpt`, P2 flag off/on behavior, offline scorer independent.
- P8: state transitions/gate/heartbeat/resume/flags, generic transition to `completed` rejected, injected confirmation test.
- P4: wrapper isolation, max turns/timeout kill, final JSON extraction, manifest no `localRawTracePath`, exact results keys, partial invalidation arithmetic, `summarize_results.py` recomputation.

## 10. Security, Performance, and Known Risks

### Security risks

- **Private answers**: ground truth stays outside the repo and outside `allowedReadRoot`; never copied into docs, prompts, code constants, or manifests; offline scorer reads it in-process after the agent exits. P1 marks out-of-root/sensitive reads contaminated.
- **API key inheritance**: `pi` needs `DEEPSEEK_API_KEY`; bash child processes inherit process environment unless sanitized. P1 blocks `env`/`printenv`/`set`/`/proc/*/environ` and out-of-root reads, but this is application-layer protection, not OS isolation. The wrapper must not log the key; the extension must not copy the key into config, prompt, or trace. Document this honestly; do not claim the key is invisible to OS children.
- **Policy parser gaps**: fail-closed on any parse/classification uncertainty; Git Bash only; `powershell` always L4; non-Git-Bash `shellPath` disables bash. Fuzz and bypass corpus tests are required.
- **Audit/trace leaks**: `argsSummary` redacts secrets and avoids full commands; `localRawTracePath` stays uncommitted; traces are secret-scanned before copy.
- **Service binding**: `127.0.0.1` only, static token, no management endpoints; `extra="forbid"` rejects `root` and undeclared fields.

### Performance and reliability risks

- Python startup and per-run health checks cost time; keep service per experiment/run-group and reuse for cases if safe, but ensure idempotency/caches are case-isolated.
- Full trace files can grow; enforce `repoTracePath` limits (≤2MB per file, ≤50MB total) and copy only referenced/redacted samples.
- External wrapper kills on maxTurns/timeout; trace must still be flushed/closed and one terminal record per attempted call must be validated.
- Model final JSON extraction is brittle; enforce exactly one `json` fenced block and record parse failure as a run outcome, never crash the batch.

### Two most likely failure points and mitigations

1. **P1 classification vs real global pi 1.11.0 / Git Bash hook behavior** (mode detection, block marker order, `tool_execution_end` firing, configured `shellPath` preflight). If this differs from the checked-out 1.10.0 source, security or trace completeness fails. Mitigation: P0 preflight against actual `pi --version` and extension smoke; fail-closed defaults; real noninteractive and interactive canary runs; full bypass corpus; contract tests for blocked/terminal event ordering; preflight rejects non-Git-Bash shell.
2. **Evaluation isolation and reproducibility** (private answers/keys leaking, wrapper timeout/compaction losing trace pointers, inconsistent manifest/results). Mitigation: per-run temp read/scratch roots outside repo; answer path never mounted; env/key handling documented and logged without values; single-writer `seq` trace and terminal record assertions; wrapper timeout still records a result row; independent offline scorer + `summarize_results.py` recomputation; manifest schema tests forbid `localRawTracePath`. Also verify the global pi CLI is present and 1.11.0 before running.
