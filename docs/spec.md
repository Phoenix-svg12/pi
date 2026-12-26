# Spec: Incident Triage Agent

## Metadata

| Field | Value |
|---|---|
| Upstream baseline | `8c9aa787aa4c4f57491f692a10b56f9bd355732b` |
| Sandbox branch | `B` (no true container/VM sandbox; host application-layer protection) |
| Contract source | [`docs/contracts.md`](contracts.md) |
| Runtime | global `pi` CLI `1.11.0` with extension (`-e <extension.ts> --no-extensions`) and local Python diagnostic service |

## Goal

Given a case directory containing logs, metrics, and change records, an Agent autonomously investigates and outputs a ranked root-cause report whose conclusions carry verifiable evidence references, under a four-level tool safety policy, bounded context disclosure, structured cross-language failure handling, and an auditable evaluation trace.

## User Stories

- As an on-call engineer, I want to point the agent at one isolated case directory so that it can use read-only file tools, whitelisted shell commands, and diagnostic APIs to explore the evidence without touching host files outside the case.
- As an on-call engineer, I want the agent to produce candidates ordered by likelihood, each with `module`, `causeCode`, `confidence`, and `evidenceRefs`, so that I can review a conclusion and jump to the exact source line.
- As an on-call engineer, I want `confirmed` labels only when every cited evidence reference passes source, locator, and content-hash checks, and I want displayed excerpts regenerated from the verified source line, so that a fabricated quote or stale line cannot look confirmed.
- As an on-call engineer, I want the agent to search before reading and to receive truncated results with explicit truncation markers and evidence pointers that remain re-checkable after context compaction, so that large logs do not flood the context window.
- As an on-call engineer, I want diagnostic service failures (connection refused, timeout, invalid JSON, auth/param/contract errors) to produce bounded retries and explicit `uncertain` model text instead of hanging or silently retrying forever.
- As an evaluator, I want each run to produce an immutable terminal event JSONL, manifest, and result row under fixed export rules, so that timeout and circuit behavior can be compared from `seq` order and recomputed by `summarize_results.py`.
- As a reviewer, I want task state transitions to distinguish automated evidence verification from human completion, so that a task reaches `completed` only through `confirmCompletion` with a recorded human approval.

## Core Flow

1. The evaluation wrapper copies one case's input files into a per-run `allowedReadRoot`, creates an empty `allowedWriteScratchRoot`, writes a per-run runtime config outside the read root, and starts the local Python diagnostic service.
2. The wrapper starts global `pi` in non-interactive mode with `-p --mode json`, `-e <extension.ts> --no-extensions`, `--provider deepseek --model deepseek-flash --thinking low`, `--incident-config <path>`, and the case directory as working directory.
3. The extension loads the config, registers `log_parse` and `log_anomaly` tools, installs P1/P7/P2/P8 hooks, and opens the single-writer terminal trace for this `runId`.
4. The Agent explores: it uses `grep`/`find`/`ls` and windowed `read` (or paginated `log_search`) to locate signals, then calls `log_parse` / `log_anomaly` with only `{ path }`. Every tool call passes through `tool_call` policy before execution; every tool result passes through P7 truncation on the model-facing channel.
5. The wrapper adds `caseToken`, `runId`, and `idempotencyKey` to the HTTP body and calls the Python service. The service enforces `allowedRoot`, auth, request validation, idempotency, retries, timeouts, and circuit state, and returns structured `evidenceRefs`.
6. The Agent writes its final answer as exactly one `json` fenced block containing ranked candidates. P2 verifies each `EvidenceRef`; when enabled, it rewrites `confidence` labels, removes model-supplied excerpts, and adds `verifiedExcerpt` generated from verified source lines.
7. If P8 completion gate is enabled, the extension submits the report for review; the task enters `awaiting_confirm` only when the primary root cause has verified evidence. `completed` requires `confirmCompletion` with a recorded human approval. P4 runs set the completion gate off and score the report directly.
8. The wrapper extracts all terminal trace records, copies a redacted trace sample into the repo, writes the run's result row and the immutable manifest, and invokes the independent offline scorer and `summarize_results.py`.

## Exception Flows

- **Log too large / too many hits**: P7 limits model-visible tool results to the configured line and byte thresholds (default 60 lines / 8192 bytes), keeps head, tail and hit segments, adds an explicit truncation marker with original line count, and never drops `details.evidenceRefs`. `grep` and `log_search` cap results at 100 hits; `log_search` returns total hits and a next offset for pagination. After compaction, the evidence registry preserves pointers so verified references remain re-checkable; missing pointers are marked `需重新取证`.
- **Diagnostic service down**: connection refused or DNS failure retries at most once, then returns `error` / `conn_refused` with `uncertain` model text. No hang.
- **Diagnostic service hangs**: each attempt gets a fresh 3-second timeout merged with the external abort signal; with an idempotency key one retry is allowed; exhausting the timeout budget returns `timeout` / `timeout` and `uncertain` text. Without an idempotency key there is no replay.
- **Invalid JSON / contract violation**: structured error text with `errorKind=invalid_json` or `contract`; no retry for 400/401/409/contract errors; process does not crash.
- **Auth failure / wrong parameters**: wrong or missing `caseToken` returns HTTP 401 + 4003; malformed bodies, missing fields, extra `root`, or unsafe paths return HTTP 400 + 4001 through the custom `RequestValidationError` handler; no retry.
- **Circuit open**: after 3 failed diagnostic calls in the window, local calls are rejected without HTTP with status `circuit_open`; the breaker cools down and allows one half-open probe; auth/param/contract errors do not trip it.
- **Evidence missing or forged**: nonexistent line, tampered line text, out-of-whitelist source, or mismatched hash fails P2 and downgrades the candidate to `speculative` (or `unchecked` when verification cannot run); `verifiedExcerpt` is absent for failed refs; P8 refuses `submitForReview` for a main root cause without verified evidence.
- **Policy block**: L4 and non-interactive L3 return `{ block: true, reason }`; the tool does not execute; `tool_execution_end` still emits one terminal trace record (`blocked`/`none` or `circuit_open`/`none`), and the run continues.
- **Task interruption / recovery**: heartbeat scan marks only stale `running` tasks as `interrupted`; `awaiting_confirm` is never interrupted. `interrupted`/`failed` can resume to `running` with the original `runId` and original session file; `completed` cannot roll back.
- **Invalid runtime config / missing extension config**: fail closed; all model tool calls are blocked and no secrets are logged.

## Acceptance Criteria

1. **End-to-end case-01**: with `P1_ENABLED=true`, non-interactive `-p --mode json`, the agent run produces a parseable report JSON from the final assistant message; the primary root cause's evidence passes the independent offline scorer's three-layer check; the generated manifest, result row, and trace follow `docs/contracts.md`.
2. **Case coverage**: `case-02` runs end-to-end and records hit results without requiring a top-1 hit; `case-big` (the current 400-line synthetic log) runs with P7 enabled and its model-visible `read`/`bash`/custom-tool content respects the 60-line threshold with a truncation marker and preserved EvidenceRef pointers.
3. **P1 tests**: unit and integration tests show L1/L2 allow, L3 confirms only in `ctx.mode === "tui"`（兼容 `"interactive"`） and blocks immediately in `print`/`json`/`rpc` without hanging, L4 blocks with no confirmation, `powershell` is always L4, non-Git-Bash `shellPath` fails closed, `env`/`printenv`/`set`/`/proc/*/environ` are L4, all redirections except literal `2>&1`/`2>/dev/null` are L4, read paths outside `allowedReadRoot` are blocked, sensitive files are blocked, and every bypass case (`;`, `&&`, `$(...)`, backticks, `tee`, `| sh`, `| xargs rm`, `find -delete`, `find -exec`, `git clean -fd`, `awk`, `jq --rawfile`, etc.) is blocked. Audit `argsSummary` contains no secrets or full command text and policy status never writes stdout.
4. **P3 tests**: HTTP 400+4001, 401+4003, 409+4009; Pydantic validation errors are 400 not 422; same key/same body returns first result; same key/different body conflicts; case-isolated cache; no-anomaly is 200 with empty list and `found=false`; cross-language retry matrix passes (keyed hang succeeds on retry with one DB row, persistent keyed hang stops after 2 attempts and returns `uncertain`, unkeyed hang sends 1 request, 5xx retried with key and not without, connection refused retry, second attempt gets a new timeout signal); breaker trips across calls and not from auth/param errors.
5. **P2 tests**: all three verification failures downgrade labels; `verifiedExcerpt` is regenerated from source line even when the model supplied a fake excerpt with a correct hash; `P2_ENABLED=false` preserves valid model labels or marks `unchecked` and adds no `verifiedExcerpt`; offline scorer independently implements checks and does not import runtime P2 logic.
6. **P7 tests**: model-visible content lines/bytes fall below configured thresholds with an explicit truncation marker and original line count; `grep`/`log_search` cap hits and expose pagination; bash `cat`/`head`/`tail` output is truncated the same as built-in `read`; compaction preserves EvidenceRef pointers and missing pointers are marked for re-collection; knowledge layer is documented as not implemented.
7. **P8 tests**: five states; `submitForReview` only from `running` to `awaiting_confirm` and only with verified primary evidence; `confirmCompletion` only from `awaiting_confirm` with valid recorded approval; generic `transitionTask` to `completed` is rejected; heartbeat marks only stale `running` tasks; `awaiting_confirm` is never marked interrupted; `interrupted`/`failed` resume keeps `runId` and original session file; `completed` cannot resume; both P8 flags off follow the contract.
8. **Event export tests**: `toolCallId` set in terminal trace exactly equals the set of attempted calls and each appears exactly once; P1 block and local circuit open produce terminal records; `seq` is strictly increasing per `runId`; all status/errorKind combinations match the contract; `durationMs` is null when not measured; `startTs` is epoch ms.
9. **P4 artifacts**: at least `case-01`, `case-02`, `case-big` have manifests, result rows, and summaries; `results.jsonl` uses the exact English key set and includes invalid runs; `summarize_results.py` recomputes the summary macro averages; `localRawTracePath` never appears in a public manifest; P7-off (P1 on, application-layer constrained temp dir) comparison runs; P1-off, P5, P6, P8 TTY CLI are marked N/A or deferred in `docs/tasks.md`.
10. **Repository quality**: `npm run check` passes; Python tests pass with `.venv/Scripts/python.exe -m pytest`; one commit per transformation point; `docs/refactor-log.md` records the six required blocks (honest first-pass results are allowed).

## Non-Goals

- P5 multi-model comparison; P6 read-only web page.
- P7 knowledge layer / vector retrieval / RAG; no invented fourth-layer retrieval when no source or retrieval tool exists.
- P1-off dangerous baseline and P1 security ablation without a true container/VM sandbox (`SANDBOX_BRANCH=B`).
- P7-off is run with P1 enabled under application-layer restrictions in an isolated temp directory; it is not called a container sandbox.
- P8 production `/dev/tty` TTY confirmation CLI in this round; state machine, gate APIs, storage, and tests use dependency-injected confirmation.
- Feedback loop from evidence verification failure back to the Agent for re-collection.
- Expanding the Golden Corpus to 5–6 cases as a hard requirement; 3 mandatory cases, extra cases are optional.
- Multi-tenant auth, distributed deployment, real production systems, and non-synthetic incident data; all fixtures are synthetic and must be labeled as such.
