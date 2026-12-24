# P0 Check Report

Date: 2026-12-24
Docs commit before P0: `c7fe9270a9` (`docs: 冻结事故排查 Agent 的 Spec、Plan、Tasks 与 Contracts`)
Scope: P0 preflight only; no P1 business implementation code.

## 0. Summary

- Global pi found by absolute path: `C:/Users/15798/.workbuddy/binaries/node/versions/22.23.4-6/pi`, version **1.11.0**.
- `DEEPSEEK_API_KEY` is present in the current ZCode process (non-empty, length 35), but it is **not** the value currently stored in the Windows User environment variable (SHA-256 fingerprints differ). Using the current process value produced HTTP 401 `authentication_error`; explicitly injecting the Windows User value into the child process made the model call succeed.
- Minimal extension load and echo tool call succeeded with the injected User-level key.
- Hook probe succeeded on global pi 1.11.0; all four hook conclusions are below.
- `npm run check` baseline exits `1` because generated/gitignored `packages/ai/src/providers/data/*.json` files are absent (plus two `TS7006` test errors). Per instruction, no upstream files were modified and the check was not "fixed".

## 1. Global pi and model preflight

Commands:

```bash
"C:/Users/15798/.workbuddy/binaries/node/versions/22.23.4-6/pi" --version
"C:/Users/15798/.workbuddy/binaries/node/versions/22.23.4-6/pi" --list-models deepseek
```

Key output:

```text
1.11.0
provider  model            context  max-out  thinking  images
deepseek  deepseek-flash   1M       384K     yes       yes
deepseek  deepseek-v4-pro  1M       384K     yes       no
```

The wrapper script runs `<basedir>/node` (bundled Node 22.23.4-6) with the globally installed `@earendil-works/pi-coding-agent@1.11.0`, avoiding the shell's Node v25.9.0.

## 2. API key visibility

Commands (no key value printed):

```bash
node -e "const k=process.env.DEEPSEEK_API_KEY; console.log('node nonempty=' + Boolean(k) + ' length=' + (k ? k.length : 0))"
.venv/Scripts/python.exe -I -c "import os; k=os.environ.get('DEEPSEEK_API_KEY'); print('python nonempty=' + str(bool(k)) + ' length=' + str(len(k) if k else 0))"
powershell.exe -NoProfile -NonInteractive -Command '<read User env, print length and SHA-256 only>'
```

Findings:

- Current process: `node nonempty=true length=35`; Python `nonempty=True length=35`.
- Windows User environment variable also has length 35, but its SHA-256 fingerprint differs from the current process value.
- First hello run using the current process value failed at the provider:

```text
STOP: error ERROR: 401: {"message":"Authentication Fails ... authentication_error"}
```

- Reading the Windows User value into the child process with `DEEPSEEK_API_KEY="$(powershell ... User ...)"` and running hello succeeded.
- `pi auth check --provider deepseek` printed `ready`, but that only checks credential presence/readiness, not whether the key is accepted by the provider.

**Blocking item:** the current ZCode process has a stale/invalid key value. Restart ZCode to inherit the newly written User environment variable, or have the evaluation wrapper inject `DEEPSEEK_API_KEY` explicitly from the User environment without logging it.

## 3. Minimal hello extension

Temporary extension: `artifacts/tmp/p0-probe/hello.ts`
Outputs: `artifacts/raw/p0/hello-userkey.jsonl`, `hello-userkey-events.jsonl`, `hello-userkey.stderr.log`

Command shape:

```bash
DEEPSEEK_API_KEY="$(powershell.exe -NoProfile -NonInteractive -Command '[Environment]::GetEnvironmentVariable("DEEPSEEK_API_KEY","User")' | tr -d '\r\n')" \
"C:/Users/15798/.workbuddy/binaries/node/versions/22.23.4-6/pi" \
  -e "E:/Phoenix/AgentProject/pi/artifacts/tmp/p0-probe/hello.ts" \
  --no-extensions -p --mode json \
  --provider deepseek --model deepseek-flash --thinking low \
  --tools hello --no-session \
  "You must call the hello tool exactly once with name P0..."
```

Key output:

- Exit code `0`; 64 JSONL stdout records; stderr empty.
- Extension log:
  `{"kind":"hello_session_start","reason":"startup","mode":"json","hasUI":false}`
  `{"kind":"hello_execute","toolCallId":"call_00_...","name":"P0","mode":"json","hasUI":false}`
- Assistant emitted a `hello` tool call and then final text `Hello, P0!`.
- `tool_execution_end` for `hello` had fields `["type","toolCallId","toolName","result","isError","durationMs"]`, `isError=false`, `durationMs=0`.

## 4. Hook probe (extension: `artifacts/tmp/p0-probe/probe.ts`)

Run command: same global pi invocation with `-e .../probe.ts`, `--tools p0_echo,p0_block`, `-p --mode json`, `--provider deepseek --model deepseek-flash --thinking low`, `--no-session`, and the injected User-level key.
Outputs: `artifacts/raw/p0/probe.jsonl`, `probe-events.jsonl`, `probe.stderr.log`.

Observed event log (key lines):

```json
{"kind":"session_start","reason":"startup","mode":"json","hasUI":false}
{"kind":"tool_execution_start","toolCallId":"call_00_AhTE...","toolName":"p0_echo","keys":["type","toolCallId","toolName","args"],"mode":"json","hasUI":false}
{"kind":"tool_call","toolCallId":"call_00_AhTE...","toolName":"p0_echo","input":{"text":"p0-echo-ok"},"keys":["type","toolName","toolCallId","input"],"mode":"json","hasUI":false}
{"kind":"execute","toolName":"p0_echo","toolCallId":"call_00_AhTE...","text":"p0-echo-ok","mode":"json","hasUI":false}
{"kind":"tool_result","toolCallId":"call_00_AhTE...","toolName":"p0_echo","isError":false,"keys":["type","toolName","toolCallId","input","content","details","isError","usage"],"mode":"json","hasUI":false}
{"kind":"tool_execution_end","toolCallId":"call_00_AhTE...","toolName":"p0_echo","keys":["type","toolCallId","toolName","result","isError","durationMs"],"hasDurationMs":true,"durationMs":0,"isError":false,"marker":null,"mode":"json","hasUI":false}
{"kind":"tool_execution_start","toolCallId":"call_00_gPGr...","toolName":"p0_block","keys":["type","toolCallId","toolName","args"],"mode":"json","hasUI":false}
{"kind":"tool_call","toolCallId":"call_00_gPGr...","toolName":"p0_block","input":{"value":"block-me"},"keys":["type","toolName","toolCallId","input"],"mode":"json","hasUI":false}
{"kind":"marker_set","toolCallId":"call_00_gPGr...","marker":"blocked"}
{"kind":"tool_execution_end","toolCallId":"call_00_gPGr...","toolName":"p0_block","keys":["type","toolCallId","toolName","result","isError"],"hasDurationMs":false,"durationMs":null,"isError":true,"marker":"blocked","mode":"json","hasUI":false}
{"kind":"assistant_message_end","mode":"json","hasUI":false,"stopReason":"stop"}
{"kind":"agent_settled","aborted":false,"mode":"json","hasUI":false}
```

### 4.1 `ctx.mode` / `ctx.hasUI` under `-p --mode json`

Actual values in every observed handler (`session_start`, `tool_call`, `tool_result`, `tool_execution_end`, `message_end`, `agent_settled`):

- `ctx.mode === "json"`
- `ctx.hasUI === false`

### 4.2 `tool_call` returning `{ block: true, reason }`

For the blocked `p0_block` call:

- `tool_result` **did not fire** (only the successful `p0_echo` produced a `tool_result`).
- `tool_execution_end` **did fire**, with `isError: true`.
- `tool_execution_end` field names: `["type","toolCallId","toolName","result","isError"]`; `durationMs` is **absent as a property** (not `0`), so the exporter must use property presence and map missing to `null`.
- `tool_execution_start` fires **before** `tool_call`, even for blocked calls; its fields are `["type","toolCallId","toolName","args"]`.
- The blocked tool's `execute()` was never called (`p0_block` has no execute log).

### 4.3 `registerTool` echo tool via model

- `p0_echo` was declared to the model and called with `{"text":"p0-echo-ok"}` on the real `deepseek-flash` run.
- `execute` returned `echo:p0-echo-ok`; `tool_result` had `isError:false`; the model then proceeded to call `p0_block` and finished with `done`.
- Tool chain works with `--tools p0_echo,p0_block --no-extensions`.

### 4.4 In-memory marker map for P1 / local circuit rejection

Mechanism tested:

- In `tool_call`, before returning `{ block: true, reason }`, the probe stored `markers.set(event.toolCallId, "blocked")` in a module-level `Map` keyed by `toolCallId` for the current run.
- In `tool_execution_end`, the probe read `markers.get(event.toolCallId)`, observed `marker:"blocked"`, then deleted the entry.
- The blocked call had no `tool_result`, yet `tool_execution_end` carried the marker correctly. This confirms the single-writer terminal exporter can classify P1 blocks / local circuit-open rejections from an in-memory per-run `Map<toolCallId, kind>` without writing trace records in the interceptor.

## 5. `npm run check` baseline

Command:

```bash
cd E:/Phoenix/AgentProject/pi
npm run check > artifacts/raw/p0/npm-check.log 2>&1
echo $?   # 1
```

Result: exit `1` (baseline failure, not caused by P0 changes; no source files were modified).

- Passing steps: coding-agent install lock, pinned deps, entry graphs, p4 biome, p4 mutation paths, biome (0 changed files), browser smoke, ts imports, model type comparisons, runtime deps, p4 machine paths.
- Failing steps: `tsc`, `tsc coding-agent examples`, `p4 tsc`.
- Primary errors: all three fail to resolve gitignored generated model data files under `packages/ai/src/providers/data/`:
  `packages/ai/src/providers/*.models.ts(4,20): error TS2307: Cannot find module './data/<provider>.json' ...`
  and `model-data-generated-at.ts` cannot find `./data/.manifest.json`.
- Root `tsc` also reports two implicit-any errors:
  `packages/ai/test/anthropic-mid-conversation-effort.test.ts(263,53): error TS7006: Parameter 'fallback' implicitly has an 'any' type.`
  `packages/ai/test/azure-openai-completions.test.ts(256,17): error TS7006: Parameter 'payload' implicitly has an 'any' type.`
- Full raw output: `artifacts/raw/p0/npm-check.log`.

Do not treat `npm run check` as green until the generated model data is hydrated/available (for example via the repository's model-data hydration step) or the user otherwise supplies the missing generated files. P0 did not modify upstream files to fix this.

## 6. Artifacts

- Probe extensions: `artifacts/tmp/p0-probe/hello.ts`, `artifacts/tmp/p0-probe/probe.ts`
- Raw outputs: `artifacts/raw/p0/`
  - `hello.jsonl` / `hello.stderr.log` / `hello-events.jsonl` (current-process key, 401 failure)
  - `hello-userkey.jsonl` / `hello-userkey.stderr.log` / `hello-userkey-events.jsonl` (injected User key, success)
  - `probe.jsonl` / `probe.stderr.log` / `probe-events.jsonl` (hook probe)
  - `npm-check.log` (baseline check)


---

## 5. 基线 npm run check 复测（已解决，全绿）

首次基线 `npm run check` 退出码 1 的原因为缺失 gitignored 的 `packages/ai/src/providers/data/*.json` 与 `.manifest.json`（连带引起两个测试文件参数类型无法推断的隐式 any）。
在线 `npm run hydrate:model-data` 因外部数据源连接超时不可用；改为离线从全局已安装的 pi 1.11.0 npm 包内已生成的 `dist/providers/data/` 复制全部模型 JSON 与 `.manifest.json` 到 gitignored 的 `packages/ai/src/providers/data/`（**未修改任何 tracked 上游文件**）。

复测命令与结果：
`npm run check` → **exit code = 0（全绿）**，原始输出见 `artifacts/raw/p0/npm-check-after-hydrate2.log`。
`git status --short` 仅 `?? docs/p0-check.md`（提交前）。

后续评测运行约定（已实测通过）：
- 运行器使用全局 pi 1.11.0 绝对路径 `C:/Users/15798/.workbuddy/binaries/node/versions/22.23.4-6/pi`，扩展通过 `-e <扩展.ts> --no-extensions` 加载，无需 build 本地仓库。
- Key 注入：评测/验证 wrapper 读取 Windows User 环境变量中的 `DEEPSEEK_API_KEY` 注入子进程 env（当前 ZCode 进程继承的是旧 Key 会返回 401；注入 User 环境变量 Key 后实测 deepseek-flash 调用成功），不打印、不落盘 Key。
