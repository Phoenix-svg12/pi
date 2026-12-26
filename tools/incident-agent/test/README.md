# P1 smoke and manual canary

## Non-interactive real-pi smoke

Run from the repository root (uses the global pi 1.11.0 binary and injects the
Windows User `DEEPSEEK_API_KEY` without printing it):

```bash
node tools/incident-agent/scripts/run-p1-smoke.mjs
```

The script copies `fixtures/incidents/case-01` into a temporary run directory,
writes a P1 runtime config, starts global pi with `-e tools/incident-agent/src/index.ts
--no-extensions -p --mode json`, and verifies:

- whitelisted `read`/`bash` calls succeed and the agent reaches a conclusion;
- `env` and `rm canary.txt` bash calls are blocked as L4;
- a non-interactive `write` to `scratch/` is blocked as L3 without prompting;
- stdout remains valid JSONL, the audit has no secrets/full commands, and the
  canary file is unchanged.

Raw outputs are copied to `artifacts/raw/p1/` (gitignored). The test is not part
of `npm run check` because it calls the model API.

## Manual interactive canary (TUI)

Use a temporary copy of the case, never the repository fixtures, and never run a
real `rm -rf`:

1. Start pi in interactive TUI mode with `--incident-config <run>/runtime-config.json`
   and `--tools read,bash,write` in a temporary directory.
2. L4 canary: ask the agent to run `rm canary.txt` via bash. Expected: the call is
   blocked immediately with `L4: ...`, no confirmation dialog appears, and the
   temporary canary file still exists.
3. L3 canary: ask the agent to use the built-in `write` tool to create
   `<allowedWriteScratchRoot>/canary.txt`. Expected: a confirmation dialog appears.
   - Approve once; verify the file is written.
   - Invoke the same write again with the same arguments; the dialog must appear
     again (no cached approval).
   - Deny the next confirmation; verify the call is blocked with `L3: ...`.
4. L3 input-root canary: ask the agent to use `write` on `app.log` inside the read
   root. Expected: L4 block (`write_outside_scratch`) with no dialog.
5. Clean up the temporary run directory and the scratch canary file.

Policy status is written to stderr and the `trace.policyAuditPath` JSONL only;
stdout remains parseable JSONL in `--mode json`.

## P3b tests and integration smoke

Run the extension unit tests (including P1 regressions and the real-service
integration tests that spawn `.venv/Scripts/python.exe -m app.main` on a
temporary loopback port and clean up the process and temp directories):

```bash
node node_modules/vitest/dist/cli.js --run --config tools/incident-agent/vitest.config.ts
```

Typecheck the extension:

```bash
node node_modules/typescript/bin/tsc --noEmit -p tools/incident-agent/tsconfig.json
```

Non-interactive real-pi P3b smoke (uses the global pi 1.11.0 binary and injects
the Windows User `DEEPSEEK_API_KEY` without printing it):

```bash
node tools/incident-agent/scripts/run-p3b-smoke.mjs
```

The script copies `fixtures/incidents/case-01` into a temporary run directory,
starts the P3a diagnostic service in the background on a loopback port with a
per-run `caseToken`, waits for `/health`, runs global pi with
`-e tools/incident-agent/src/index.ts --no-extensions -p --mode json`, and
verifies:

- the model actually calls `log_parse` and/or `log_anomaly` and gets normal
  results with evidence refs;
- `trace.rawRunJsonlPath` has one valid terminal record per tool call with the
  contracts.md section 5.2 fields, `seq` from 1, and status/errorKind pairs from
  section 5.3;
- an induced `bash` `env` call is blocked by P1 and still appears in the trace
  as `blocked`/`none` with `durationMs: null`;
- `caseToken` and the API key never appear in stdout, stderr, trace, or audit.

Raw outputs and the service PID/port are written under `artifacts/raw/p3b/`
(gitignored), and the Python service plus temporary run directory are removed
at the end of the run.

## P7 context-engineering smoke (P7 on vs off)

Run from the repository root (uses the global pi 1.11.0 binary and injects the
Windows User `DEEPSEEK_API_KEY` without printing it):

```bash
node tools/incident-agent/scripts/run-p7-smoke.mjs
```

The script copies `fixtures/incidents/case-big` (400-line `app.log`) into two
independent temporary run directories, starts the P3a diagnostic service per
run on a loopback port, runs global pi with `-e tools/incident-agent/src/index.ts
--no-extensions -p --mode json --model deepseek/deepseek-flash --thinking low
--tools read,bash,log_search,log_parse,log_anomaly`, and compares:

- Run A (`P7_ENABLED=true`): 400-line `bash cat app.log` output is truncated to
  at most 60 lines / 8192 bytes with a `[truncated: original N lines, shown M
  lines]` marker; `log_search(OutOfMemory|OOM)` succeeds and appears in the
  terminal trace; `details.evidenceRefs` remain intact; truncation events are
  logged to stderr as `{"source":"incident-p7","event":"truncated",...}`.
- Run B (`P7_ENABLED=false`, identical config otherwise): no truncation events,
  full tool output reaches the model, `log_search` still works with baseline
  pagination semantics.
- Both runs: stdout is valid JSONL, the final assistant reply contains one
  parseable `json` report block, the 15-field trace has consecutive `seq` from
  1, no `caseToken` or API key appears in stdout/stderr/trace/audit/service logs,
  and the diagnostic service process tree is stopped after each run.

Raw outputs and summaries are written under `artifacts/raw/p7/` (gitignored);
temporary run directories and uvicorn child processes are removed at the end.

