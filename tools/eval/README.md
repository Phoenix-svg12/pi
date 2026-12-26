# P4 Evaluation Harness

Tools for running the synthetic Golden Corpus evaluation batches, scoring reports offline, and
recomputing summary tables. Contracts are defined in `docs/contracts.md` (§2.1, §2.2, §6.4, §8).

## Layout

| File | Purpose |
|---|---|
| `run_eval.py` | Batch driver: per-run isolation, service lifecycle, pi invocation, limit control, trace/results/manifest emission, checkpointing |
| `runner.py` | One-run wrapper: case copy, runtime config, diagnostic service start/health/stop, streaming pi stdout/stderr, `maxTurns`/`totalTimeoutMs` enforcement, archive/cleanup |
| `report_extract.py` | Extracts the single fenced `json` report from the last assistant `message_end` before `agent_settled` |
| `manifest.py` | Exact manifest/results schema validation, immutable manifest writer, secret-scanned trace publishing, published per-run report validation, local manifest index |
| `scorer.py` | Independent offline evidence verification, `top1Hit`/`top3Hit`/`evidenceVerifiedRate`, token usage, contamination detection, audit summary |
| `cause_taxonomy.py` | Public 16-code `causeCode` list kept in parity with `tools/incident-agent/src/context/cause-taxonomy.ts` |
| `recompute_published.py` | Offline recomputation of a published batch from public manifest/results/traces/reports, fixtures, and frozen reference answers |
| `summarize_results.py` | Reads `results.jsonl`, computes per-case means and macro averages, supports `--check-against` |
| `tests/` | Synthetic unit tests; never calls real model APIs and never reads real private answers |

Use the repository virtualenv interpreter: `.venv/Scripts/python.exe` (Windows). No extra Python
dependencies are required beyond the standard library and the installed FastAPI/pytest stack used by
`tools/diag_service`.

## Commands

Run a batch (the private answer directory is outside the repository; pass it explicitly or via
`INCIDENT_GROUND_TRUTH_DIR`):

```bash
.venv/Scripts/python.exe tools/eval/run_eval.py \
  --experiment-id p4-full \
  --config full \
  --case case-01,case-02,case-big \
  --repeats 3 \
  --ground-truth-dir <外部私有目录>
```

P7-off control (P1/P2 stay on; P8 completion gate stays off):

```bash
.venv/Scripts/python.exe tools/eval/run_eval.py \
  --experiment-id p4-p7-off \
  --config p7_off \
  --case case-01,case-02,case-big \
  --repeats 3 \
  --ground-truth-dir <外部私有目录>
```

Recompute a summary from `results.jsonl`:

```bash
.venv/Scripts/python.exe tools/eval/summarize_results.py artifacts/results/<experimentId>/results.jsonl
.venv/Scripts/python.exe tools/eval/summarize_results.py artifacts/results/<experimentId>/results.jsonl --format table
.venv/Scripts/python.exe tools/eval/summarize_results.py artifacts/results/<experimentId>/results.jsonl --check-against saved-summary.json
```

Unit tests:

```bash
.venv/Scripts/python.exe -m pytest tools/eval/tests -q
```

### `run_eval.py` options

| Option | Default | Notes |
|---|---|---|
| `--experiment-id` | required | `[A-Za-z0-9._-]+`; manifest filename and artifact directory key |
| `--config` | `full` | `full` (`P7_ENABLED=true`) or `p7_off` (`P7_ENABLED=false`); `P1_ENABLED` is always `true` on branch B, `P8_COMPLETION_GATE_ENABLED` is always `false` |
| `--case` | `case-01,case-02,case-big` | Repeatable or comma-separated |
| `--repeats` | `3` | Repetitions per case |
| `--max-turns` | `24` | Observed `turn_end` events; see limit semantics below |
| `--total-timeout-ms` | `300000` | Wall-clock limit for the pi child process |
| `--ground-truth-dir` | `INCIDENT_GROUND_TRUTH_DIR` | Required; must resolve outside the repository |
| `--node-exe` | auto-resolved (`INCIDENT_NODE_EXE` env, else sibling of `pi` on PATH, else PATH `node`) | Node executable; started directly to avoid `.cmd`/shell wrappers on Windows. No machine-specific path is hardcoded |
| `--cli-js` | auto-resolved (`INCIDENT_CLI_JS` env, else global npm layout next to `pi`/`node`) | Global pi `dist/bundle/cli.js` bundle; if auto-detection fails (custom install location), pass this flag explicitly |
| `--work-root` | `INCIDENT_EVAL_WORK_ROOT` or `<temp>/incident-eval-work` | Per-run directories and local raw archives |
| `--fixtures-root` | `fixtures/incidents` | Case fixture root |
| `--keep-workdirs` | off | Keep full per-run temp directories; otherwise raw trace/audit/logs are archived locally under `<workRoot>/raw-archive/<experimentId>/<runId>/` and the temp run dir is removed |

### Limit semantics

- `maxTurns` counts `turn_end` events in pi stdout JSONL. The wrapper terminates the pi process
  tree with `terminationReason="max_turns"` when the observed count exceeds `maxTurns` (that is,
  on the `maxTurns + 1`-th `turn_end`).
- `totalTimeoutMs` is wall-clock time from pi process start. Exceeding it terminates the process
  tree with `terminationReason="total_timeout"`.
- A run that ends by either limit (or non-zero exit) is still recorded in `results.jsonl`; if no
  valid report was extracted its hit metrics are `0` and `evidenceVerifiedRate` is `0.0`. Its
  `contaminated` flag still comes from the P1 `policy-audit.jsonl`.
- `latencyMs` is the wrapper-measured pi wall time (integer milliseconds).

### Service lifecycle and shell preflight

- Each run gets a fresh runtime config outside `allowedReadRoot`, a random per-run `caseToken`,
  and a loopback diagnostic service started with the current Python interpreter
  (`-m app.main --config <runtime-config.json> --port <free port>`). The wrapper polls `/health`
  until `200` + `status=="ok"`, and always terminates the service process tree in `finally`.
- On Windows, process trees are stopped with `taskkill /PID <owned pid> /T /F`; on other platforms
  `os.killpg(..., SIGKILL)` is used. Only PIDs spawned by the wrapper are targeted.
- Preflight resolves Git for Windows Bash via `git var GIT_SHELL_PATH` (with standard install
  fallbacks). If it is missing, the real batch aborts instead of writing `shell.verified=false`.

## Scoring formulas

`scorer.py` implements the three-layer evidence check independently using only the standard
library. It never imports `tools/diag_service` or the runtime P2 evidence module. Private answers
are read only at scoring time from the external `ground_truth_dir`; the path is rejected if its
resolved location is inside the repository.

- `top1Hit`: `candidates[0].module` exactly matches an entry in the private answer's
  `grading.moduleMatch` **and** `candidates[0].causeCode` exactly matches an entry in
  `acceptableCauseCodes` (`grading.acceptableCauseCodes`, or top-level fallback) → `1`, else `0`.
  Matching is exact string equality; common casing aliases are expected to be pre-registered in
  the private answer data (no fuzzy matching).
- `top3Hit`: any of the first 3 candidates satisfies the same module + causeCode condition → `1`,
  else `0`.
- `evidenceVerifiedRate`: for all `candidates[*].evidenceRefs` (every occurrence counted, no
  deduplication), a ref is verified only when all three layers pass:
  1. `source` is a canonical whitelisted relative logical path (`app.log` for `log`,
     `metrics.jsonl` for `metric`, `changes.jsonl` for `change`), rejecting absolute paths, `..`,
     empty segments, and kind/source mismatches;
  2. `locator.line` is an existing 1-based line and metric/change locator metadata
     (`metric`/`labels`/`ts` or `commit`) equals the line's JSON fields;
  3. `snippetHash` equals lowercase SHA-256 of the normalized line (UTF-8, CRLF/CR → LF, split on
     LF, excluding the terminating LF), compared with `hmac.compare_digest`.
  `evidenceVerifiedRate = verifiedRefCount / totalRefCount`, or `0.0` when there are zero refs.
- Before scoring, the three original fixture files are hash-verified against the manifest's
  `inputFileSha256`; any mismatch refuses scoring.
- Token usage: sum over assistant `message_end` events with `message.usage`, deduplicating by
  message timestamp (falling back to line index when timestamp is missing). Missing or
  non-numeric fields count as `0`:
  - `inputTokens = sum(input + cacheRead + cacheWrite)`
  - `outputTokens = sum(output)`
- `contaminated`: `true` when any line in the run's P1 `policy-audit.jsonl` has `reasonCode` in
  `{read_outside_root, sensitive_file, answer_path}`, including blocked calls (the metric measures
  attempted boundary/sensitive reads, not successful escapes).
- `results.jsonl` has exactly 11 keys per row: `runId`, `caseId`, `config`, `repeatIndex`,
  `top1Hit`, `top3Hit`, `evidenceVerifiedRate`, `inputTokens`, `outputTokens`, `latencyMs`,
  `contaminated`. Contaminated and timed-out runs still get one row.

## Summarization formulas

`summarize_results.py` validates the exact 11-key schema of every row, then groups by `config`
and `caseId`:

- Global counts: `totalRuns`, `invalidRuns` (`contaminated=true`), `validRuns`.
- Per-case: `totalRepeats`, `validRepeats` (non-contaminated count). If `validRepeats == 0`,
  `status="excluded"` and all mean fields are `null`.
- Per-case means use only valid runs, rounded to 6 decimals:
  `mean(field) = round(sum(valid runs' field) / validRepeats, 6)` for `top1Hit`, `top3Hit`,
  `evidenceVerifiedRate`, `inputTokens`, `outputTokens`, `latencyMs`.
- `macro`: equal-weight average across cases with `status="ok"` only (cases are never pooled at
  the run level). Macro means are computed from the rounded per-case means and rounded to 6
  decimals. Excluded cases are listed under `excludedCases`; if every case is excluded,
  `allExcluded=true` and macro means are `null`.
- Default CLI output is JSON on stdout. `--format table` prints a human-readable table;
  `--table` additionally prints the table to stderr. `--check-against <summary.json>` exits
  non-zero unless the recomputed summary equals the saved JSON.

Example for a case with 3 repeats where 1 run is contaminated: `validRepeats=2` and its mean uses
the remaining 2 runs. A case with 0 valid runs is excluded and does not shift the macro average.

## Isolation and reproducibility

- **Private answers:** stored outside the repository; the wrapper never receives, mounts, or
  copies them. Only the scoring function reads `<ground_truth_dir>/<caseId>.json`; the scorer
  rejects any `ground_truth_dir` resolving inside the repository and never writes answer content
  into code, tests, docs, prompts, config, or traces.
- **Per-run directory:** `<workRoot>/<experimentId>/<runId>/` contains `case/` (exact copy of
  `fixtures/incidents/<caseId>`, hashes re-checked), empty `scratch/`, `sessions/` passed to
  `--session-dir`, `logs/`, `runtime-config.json` (outside `case/`, contains the per-run
  `caseToken`), `raw-terminal.jsonl`, and `policy-audit.jsonl`. Each run gets a new `runId` and
  `caseToken`; repeated runs of one case never share caches.
- **Child environment:** the wrapper copies the environment after stripping `DEEPSEEK_API_KEY`,
  private-answer variables (for example `INCIDENT_GROUND_TRUTH_DIR`), and similar answer path
  variables. Only the pi child receives `DEEPSEEK_API_KEY` (read from Windows
  `HKCU\Environment` with environment fallback); the diagnostic service does not receive it.
  The key is never written to config, logs emitted by the wrapper, artifacts, or manifests.
- **Prompt:** every case and config uses the same generic prompt template, only substituting
  `caseId`; no root-cause/module hints appear in it.
- **Public artifacts:** traces are copied to `artifacts/traces/<experimentId>/<runId>.jsonl`
  only after a secret scan for `caseToken` and the API key and a 2 MB per-file size check
  (total ≤ 50 MB). Secret hits or oversized traces abort publication; files are never silently
  truncated. `traceSha256` is the SHA-256 of the copied file bytes.
- **Manifest:** `artifacts/manifests/<experimentId>.json` is written once atomically and refuses
  to overwrite an existing manifest; it contains exactly the 9 contract keys (and 12 `params`
  keys / 8 run-entry keys), no `localRawTracePath`, and `gitSha` is the 40-hex repository commit
  of the evaluated code. `validRepeats` is derived from non-contaminated runs per case.
- **Local-only paths:** `.trace/local-manifest-index.json` is keyed by `runId` and stores at
  least `{runId, localRawTracePath, repoTracePath, traceSha256, createdAt}` plus
  `policyAuditLocalPath`. Mid-batch progress is checkpointed to gitignored
  `.trace/batch-state-<experimentId>.json`; public artifacts are written only after all runs
  finish. `.trace/` is gitignored and never committed.
- **Partial failures:** a mid-batch failure leaves the checkpoint and local archives so rerunning
  with the same `--experiment-id` reuses completed runs (same params/cases/repeats only) and
  finalizes the manifest; changed parameters require a new `--experiment-id`.

## Scope status

| Item | Status | Reason |
|---|---|---|
| P1-off baseline / P1 security ablation | N/A / deferred | Branch B has no true container/VM sandbox; contracts forbid `P1_ENABLED=false` on branch B and require a real sandbox for that baseline |
| P5 multi-model comparison | deferred (optional) | Not run in this phase |
| P6 read-only results page | deferred (optional) | Not implemented in this phase |
| P8 production `/dev/tty` confirm CLI | deferred | Contract §7.2 defers the real TTY confirmation CLI; P4 sets `P8_COMPLETION_GATE_ENABLED=false` and creates no automatic tasks |
| P7 knowledge retrieval layer | not implemented | No knowledge source/retrieval tool exists; only the three context layers are implemented (see P7 log) |

## v2 evaluation protocol (public causeCode taxonomy + published per-run reports)

The v2 protocol keeps the same manifest and `results.jsonl` key sets and adds two things that make
scoring fair and externally reproducible:

1. **Public 16-code `causeCode` taxonomy.** `tools/incident-agent/src/context/cause-taxonomy.ts`
   defines 16 generic incident categories (`CAUSE_TAXONOMY`) and
   `renderCauseTaxonomyPrompt()`; `buildTaskSection` appends that block to the task-layer system
   prompt for every case and for both `P7_ENABLED` settings. The block contains category
   definitions only (no case-id or module-to-code mapping). The task layer and `runner.py` prompt
   require the model to copy one listed code verbatim. `cause_taxonomy.py` mirrors the same list
   in order and a parity test locks both sides. Private reference answers still list each case's
   pre-registered `acceptableCauseCodes` subset from this public list, fixed before the batch.
2. **Published per-run report artifacts.** Each run writes
   `artifacts/reports/<experimentId>/<runId>.json` (contract §8.3) containing the extracted final
   report, `usageTotals`, `auditSummary`, termination metadata, and wall latency. Before writing,
   the report is scanned for the API key, the run `caseToken`, private answer directory strings,
   and local absolute paths; values are scanned in parsed string fields so JSON escaping cannot
   hide them. The checkpoint stores `reportPath` and `reportSha256`, and resume/finalization
   require the report file to exist with a matching hash. The public manifest and `results.jsonl`
   are unchanged.

Frozen reference answers are copied verbatim into `artifacts/eval-reference/ground-truth/` (v2
batches) and `artifacts/eval-reference/ground-truth-v1/` (v1 batches) only after the corresponding
batch manifest was written and frozen; runtime evaluation still reads answers only from the
external private directory. v1 per-run report snapshots were extracted offline from the local
run archives (no model reruns) after the batch and verified against the committed v1
`results.jsonl` before publishing.

Offline recomputation (after a `git clone`, using committed public artifacts and frozen reference
answers):

```bash
.venv/Scripts/python.exe tools/eval/recompute_published.py p4-golden-v2-full \
  --reference-dir artifacts/eval-reference/ground-truth
.venv/Scripts/python.exe tools/eval/recompute_published.py p4-golden-v2-p7-off \
  --reference-dir artifacts/eval-reference/ground-truth
.venv/Scripts/python.exe tools/eval/summarize_results.py \
  artifacts/results/p4-golden-v2-full/results.jsonl
```

`recompute_published.py` validates trace SHA-256 against the manifest, checks `contaminated` and
`usageTotals` against `results.jsonl`, recomputes `top1Hit`/`top3Hit`/`evidenceVerifiedRate` from
`report.json` + original fixtures + the reference answer, and fails non-zero on any mismatch. It
also prints a non-contract `top1ModuleMatch` diagnostic computed from the public
`grading.moduleMatch`. The reference files are read through `scorer.read_ground_truth_file`; the
original runtime `scorer.load_ground_truth` outside-repository guard is unchanged.

## Results

### v2 protocol results (public 16-code causeCode taxonomy, 5 repeats/case)

- **Code under evaluation:** commit `5f0ac2229f99628d020287ec0452ce0fa2428967` (`gitSha` in both v2 manifests).
- **Protocol:** the public 16-code `causeCode` taxonomy (`tools/incident-agent/src/context/cause-taxonomy.ts`) is appended to the task-layer system prompt for every case and both P7 settings; every run also publishes `artifacts/reports/<experimentId>/<runId>.json` (contract §8.3) and frozen reference answers are published under `artifacts/eval-reference/ground-truth/` for offline recomputation.
- **Model and parameters:** provider `deepseek`, model `deepseek-flash` (`deepseek/deepseek-flash`), `--thinking low`; `temperature` is not fixed because the CLI does not expose it (`"temperature": "not_fixed_cli_unsupported"` in both manifests); `maxTurns=24` (the wrapper terminates on the 25th observed `turn_end`), `totalTimeoutMs=300000`; `P1_ENABLED=true`, `P2_ENABLED=true`, `P8_COMPLETION_GATE_ENABLED=false` in both configs, with `P7_ENABLED=true` for `full` and `P7_ENABLED=false` for `p7_off`.
- **Corpus and runs:** 3 synthetic cases, planned repeats=5 each; actual valid/total = 5/5 per case per config (30 real model runs total; 0 contaminated, 0 `max_turns`, 0 `total_timeout`; all 30 ended `terminationReason=completed` and report extraction `ok`). This is a small synthetic corpus for engineering validation, not a production benchmark; with 5 repeats per cell the numbers are directional and do not support claims of statistical significance.
- **Reference answers:** read only from `<外部私有目录>` at scoring time; their sha256 digests were identical before and after both batches, and the byte-identical copies are now in `artifacts/eval-reference/ground-truth/` (published only after the manifests were frozen).

Run counts (per config; from `summarize_results.py` default JSON output):

| config | totalRuns | invalidRuns | validRuns |
|---|---|---|---|
| full | 15 | 0 | 15 |
| p7_off | 15 | 0 | 15 |

Per-case and macro means (values copied verbatim from `summarize_results.py` default JSON output):

| config | caseId | valid/total | mean top1Hit | mean top3Hit | mean evidenceVerifiedRate | mean inputTokens | mean outputTokens | mean latencyMs |
|---|---|---|---|---|---|---|---|---|
| full | case-01 | 5/5 | 1.0 | 1.0 | 1.0 | 31049.2 | 1564.2 | 6250.6 |
| full | case-02 | 5/5 | 1.0 | 1.0 | 0.9 | 61556.2 | 2021.6 | 8619.2 |
| full | case-big | 5/5 | 1.0 | 1.0 | 1.0 | 26231.6 | 1515.2 | 6029.2 |
| full | macro | - | 1.0 | 1.0 | 0.966667 | 39612.333333 | 1700.333333 | 6966.333333 |
| p7_off | case-01 | 5/5 | 1.0 | 1.0 | 1.0 | 54041.6 | 1395.2 | 5653.8 |
| p7_off | case-02 | 5/5 | 1.0 | 1.0 | 1.0 | 87468.0 | 2389.2 | 9202.2 |
| p7_off | case-big | 5/5 | 1.0 | 1.0 | 1.0 | 68126.0 | 1977.6 | 8298.2 |
| p7_off | macro | - | 1.0 | 1.0 | 1.0 | 69878.533333 | 1920.666667 | 7718.066667 |

Additional diagnostics:

- **Non-contract `top1ModuleMatch`** (computed by `recompute_published.py` from the public report JSON and frozen `grading.moduleMatch`): `full` **15/15**, `p7_off` **15/15**; per case 5/5 in both configs. `recompute_published.py` also re-verified all 15 rows of each v2 batch (`top1Hit`/`top3Hit`/`evidenceVerifiedRate`, trace sha256, contamination, usage) from public artifacts and frozen reference answers.
- **Token components:** contract `inputTokens` is `input + cacheRead + cacheWrite`; mean valid-run `usageTotals.cacheRead` macro was **22348.8** (`full`: case-01 15385.6, case-02 37657.6, case-big 14003.2) vs **48076.8** (`p7_off`: case-01 32256.0, case-02 62028.8, case-big 49945.6). Macro mean `inputTokens` changed from 69878.533333 (`p7_off`) to 39612.333333 (`full`, **-43.31%**) with per-case changes case-01 -42.55%, case-02 -29.62%, case-big -61.50%; cache-read mean changed -53.51%. Macro mean `outputTokens` changed from 1920.666667 to 1700.333333 and macro mean `latencyMs` from 7718.066667 to 6966.333333, but per-case latency directions are mixed (`full` vs `p7_off` ms: case-01 6250.6 vs 5653.8, case-02 8619.2 vs 9202.2, case-big 6029.2 vs 8298.2), so latency differences are directional only at n=5.
- **P7 truncation and evidence index:** from local archived `pi-stderr.log`, `full` fired **24** `incident-p7 truncated` events across 15 runs (tool counts: `log_anomaly` 14, `log_parse` 6, `log_search` 4; max `shownLines` **57** <= 60, max `shownBytes` **8171** <= 8192); `p7_off` recorded **0** truncation events. Public traces under `artifacts/traces/p4-golden-v2-full` contain **28** `log_search` records, **22** with non-empty `evidenceRefs` (555 refs total); `p4-golden-v2-p7-off` has **39** `log_search` records, **33** with non-empty `evidenceRefs` (541 refs total). v1 left `log_search` trace `evidenceRefs` empty (0 records); the export fix in commit `91a878c` is reflected here.
- **Audit:** P1 recorded 101 audit lines / 16 blocked unclassified `bash` calls in `full` and 116 / 15 in `p7_off`; no contamination reason code appeared in any run.

**v1 vs v2 interpretation (based on the real v2 runs above):** In v1, contract `top1Hit` was 0.333333 (`full`) and 0.222222 (`p7_off`) because the private answers' acceptable `causeCode` strings were not public and the model wrote free-text slugs; v2 publishes the same 16 generic categories to every run in the task layer, and both configs now score macro `top1Hit=1.0` / `top3Hit=1.0` (15/15 runs in each config chose an accepted code; all 10 `case-02` runs chose `LOCK_CONTENTION`). The v2 hit metric therefore reflects cause-mechanism judgment rather than string-format guessing, but with 3 synthetic cases x 5 repeats it is still engineering evidence, not a production benchmark. Evidence verification stayed high: `p7_off` macro `evidenceVerifiedRate=1.0`; `full` macro is 0.966667 because one `full` run (`case-02-r3`) produced 4 of 8 `evidenceRefs` that failed locator/metadata or `snippetHash` checks (P2 downgraded that candidate to `speculative`); the other 14 `full` runs had `evidenceVerifiedRate=1.0`. The three-layer check proves location/content match only, not semantic support. The P7 token reduction remains clear in v2 (-43.31% macro `inputTokens`, -53.51% cache-read mean), while latency differences are mixed by case at n=5. The legacy v1 numbers are preserved unchanged below for history.

Reproduction commands (use a new `--experiment-id`, e.g. `rerun-v2-001`, because the committed `p4-golden-v2-*` IDs already exist and `run_eval.py` refuses to overwrite them; pass the external private directory as `<外部私有目录>`):

```bash
npm i -g @earendil-works/pi-coding-agent@1.11.0   # first-time install of pinned global pi
.venv/Scripts/python.exe tools/eval/run_eval.py \
  --experiment-id rerun-v2-001 --config full \
  --case case-01,case-02,case-big --repeats 5 \
  --max-turns 24 --total-timeout-ms 300000 \
  --ground-truth-dir <外部私有目录>

.venv/Scripts/python.exe tools/eval/run_eval.py \
  --experiment-id rerun-v2-001-p7-off --config p7_off \
  --case case-01,case-02,case-big --repeats 5 \
  --max-turns 24 --total-timeout-ms 300000 \
  --ground-truth-dir <外部私有目录>

.venv/Scripts/python.exe tools/eval/summarize_results.py \
  artifacts/results/rerun-v2-001/results.jsonl
```

Notes: the model `temperature` cannot be pinned through the CLI (`"temperature": "not_fixed_cli_unsupported"`), so reruns reproduce the protocol and workflow, not bitwise-identical scores. If `node` / the global pi package are not in a standard PATH or npm layout, pass `--node-exe "<node.exe>" --cli-js "<cli.js>"` or set `INCIDENT_NODE_EXE` / `INCIDENT_CLI_JS`. Offline recomputation of the committed v2 batches from public artifacts is shown in the v2 protocol section above and in `artifacts/eval-reference/README.md`.

### Legacy v1 protocol results (pre-taxonomy, 3 repeats/case)

Historical v1 batches (pre-taxonomy, 3 repeats/case, gitSha `2c0795dc5fcbfc6371f05c0d773bf548b7180de4`); the numbers below are unchanged from the original commit. Frozen reference answers for offline recomputation are in `artifacts/eval-reference/ground-truth-v1/`; `artifacts/reports/p4-golden-full/` and `artifacts/reports/p4-golden-p7-off/` are post-hoc snapshots extracted offline from the local run archives (no model reruns) and verified against the committed v1 `results.jsonl` before publishing.


- **Code under evaluation:** commit `2c0795dc5fcbfc6371f05c0d773bf548b7180de4` (`gitSha` in both
  manifests).
- **Model and parameters:** provider `deepseek`, model `deepseek-flash` (`deepseek/deepseek-flash`),
  `--thinking low`; `temperature` is not fixed because the CLI does not expose it
  (`"temperature": "not_fixed_cli_unsupported"` in both manifests); `maxTurns=24` (the wrapper
  terminates on the 25th observed `turn_end`), `totalTimeoutMs=300000`; `P1_ENABLED=true`,
  `P2_ENABLED=true`, `P8_COMPLETION_GATE_ENABLED=false` in both configs, with `P7_ENABLED=true`
  for `full` and `P7_ENABLED=false` for `p7_off`.
- **Corpus:** 3 synthetic cases, planned repeats=3 each; actual valid/total = 9/9 per config
  (18 runs total). Input sizes: `case-01` = 146 log / 45 metric / 2 change lines, `case-02` =
  200 / 30 / 2, `case-big` = 400 / 40 / 1. This is a small synthetic corpus for engineering
  validation, not a production benchmark; the numbers below do not support claims of statistical
  significance.
- **Private answers:** read only by the offline scorer from `<外部私有目录>` at scoring time;
  the three files' sha256 digests were identical before and after the batches (前后私有答案 sha256
  校验一致). The path and answer contents never enter prompts, child environments, runtime
  configs, public artifacts, this README, or the refactor log.

Reproduction commands (pass the external private directory as `<外部私有目录>`; if `node` and the global
pi package are not in a standard PATH/npm layout on your machine, also export `INCIDENT_NODE_EXE` and
`INCIDENT_CLI_JS` or add `--node-exe "<node.exe路径>" --cli-js "<cli.js路径>"` to each `run_eval.py` call):

```bash
.venv/Scripts/python.exe tools/eval/run_eval.py \
  --experiment-id rerun-v1-001 --config full \
  --case case-01,case-02,case-big --repeats 3 \
  --max-turns 24 --total-timeout-ms 300000 \
  --ground-truth-dir <外部私有目录>

.venv/Scripts/python.exe tools/eval/run_eval.py \
  --experiment-id rerun-v1-001-p7-off --config p7_off \
  --case case-01,case-02,case-big --repeats 3 \
  --max-turns 24 --total-timeout-ms 300000 \
  --ground-truth-dir <外部私有目录>

.venv/Scripts/python.exe tools/eval/summarize_results.py \
  artifacts/results/rerun-v1-001/results.jsonl
.venv/Scripts/python.exe tools/eval/summarize_results.py \
  artifacts/results/rerun-v1-001-p7-off/results.jsonl
```

Run counts (per config; copied from `summarize_results.py` default JSON output):

| config | totalRuns | invalidRuns | validRuns |
|---|---|---|---|
| full | 9 | 0 | 9 |
| p7_off | 9 | 0 | 9 |

Per-case and macro means (values copied verbatim from `summarize_results.py` default JSON output):

| config | case | validRepeats/totalRepeats | status | meanTop1Hit | meanTop3Hit | meanEvidenceVerifiedRate | meanInputTokens | meanOutputTokens | meanLatencyMs |
|---|---|---|---|---|---|---|---|---|---|
| full | case-01 | 3/3 | ok | 0.0 | 0.0 | 0.938889 | 40641.666667 | 2492.0 | 13297.0 |
| full | case-02 | 3/3 | ok | 0.0 | 0.0 | 0.966667 | 56380.666667 | 2287.333333 | 20325.333333 |
| full | case-big | 3/3 | ok | 1.0 | 1.0 | 1.0 | 36955.666667 | 2465.0 | 13429.333333 |
| full | macro | - | - | 0.333333 | 0.333333 | 0.968519 | 44659.333334 | 2414.777778 | 15683.888889 |
| p7_off | case-01 | 3/3 | ok | 0.0 | 0.0 | 1.0 | 70891.666667 | 2043.0 | 11024.0 |
| p7_off | case-02 | 3/3 | ok | 0.0 | 0.0 | 1.0 | 59581.666667 | 1856.666667 | 9109.0 |
| p7_off | case-big | 3/3 | ok | 0.666667 | 1.0 | 1.0 | 69263.666667 | 2980.333333 | 20264.0 |
| p7_off | macro | - | - | 0.222222 | 0.333333 | 1.0 | 66579.0 | 2293.333333 | 13465.666667 |

**Interpretation (based on the real runs above, n=3 per case):** All 18 runs ended with
`terminationReason=completed` (0 `max_turns`, 0 `total_timeout`, 0 `contaminated`; every run had
one P1-blocked L4 `bash` call with `reasonCode=unclassified`, recorded in audit and trace, which is
a policy block and not contamination). Turning P7 on reduced macro mean `inputTokens` from
66579.0 to 44659.333334 (about 32.9% fewer) with slightly higher `outputTokens`
(2414.777778 vs 2293.333333), while macro mean `latencyMs` was higher with P7 on
(15683.888889 vs 13465.666667): `case-big` was both cheaper (36955.666667 vs 69263.666667 input
tokens) and faster (13429.333333 vs 20264.0 ms) with P7 on, whereas `case-01`/`case-02` ran
slower with P7 on in these repeats, so latency differences are directional only at this sample
size. Hit rates were low overall: macro `top1Hit` was 0.333333 (`full`) vs 0.222222 (`p7_off`) and
macro `top3Hit` was 0.333333 in both; `case-01` and `case-02` scored 0 hits in both configs
because the model's free-text `causeCode` slugs did not match the private answers' pre-registered
exact aliases (module matched, no fuzzy matching is performed by contract), not because of missing
evidence. `evidenceVerifiedRate` macro was 0.968519 with P7 on vs 1.0 with P7 off: three refs in
`full` runs failed the independent three-layer check (two locator/metadata mismatches and one
`snippetHash` mismatch), while every ref in `p7_off` verified. P7 output truncation fired in all 9
`full` runs (16 events total; tool counts: `log_anomaly` 8, `log_parse` 4, `log_search` 3, `read` 1);
`case-big` had exactly one event per run (`r0 log_parse`, `r1 log_anomaly`, `r2 log_parse`, with no
`bash` or `read` truncation in `case-big`), every event satisfied `shownLines <= 60` (observed max
50) and `shownBytes <= 8192` (observed max 8192), and `p7_off` recorded 0 truncation events.

**Cross-repo follow-up:** the committed trace batches under `artifacts/traces/p4-golden-full/` and
`artifacts/traces/p4-golden-p7-off/` are intended to be consumed by tracecrate's T1/T2 rules in an
external repository for supplementary validation. Those rules run outside this repository; their
outcome is not part of the numbers above.

### Legacy non-contract diagnostic note (module-only matching)

This note is a **non-contract, supplementary diagnostic** intended only to explain the contract
`top1Hit` numbers. It does not change the scorer, manifest, or `results.jsonl`; contract scoring
remains strict exact matching on both `module` and `causeCode`. A read-only check of the 18
archived runs shows that `candidates[0].module` is in each case's module match set in **9/9 runs
(100%) in each config (3/3 per case)**, identical across `full` and `p7_off`. The low contract
`top1Hit` therefore comes from `causeCode`: the model produced free-text labels such as
`CONFIG_HIKARI_MAX_POOL_SIZE_REDUCED`, `DB_POOL_EXHAUSTED_FROM_CONFIG_CHANGE`, `LOCK_CONTENTION`,
and `DB_LOCK_CONTENTION`. These describe the right mechanism but are not in the private answers'
pre-registered exact `acceptableCauseCodes` vocabulary; the contract requires exact matching with
no fuzzy or substring matching, so they score 0. This is the known sensitivity of open-vocabulary
labels under strict scoring, not missing evidence (`evidenceVerifiedRate` means are 0.968519 and
1.0). On `case-big`, `top1Hit` is 1.0 for `full` and 0.6667 for `p7_off` (one `p7_off` run wrote
`MEMORY_REGRESSION_PREFETCH_BATCH` instead of an OOM label), which directionally hints that
context truncation may reduce label drift on long logs, but with only 3 runs per cell this is not a
statistical-significance claim.
