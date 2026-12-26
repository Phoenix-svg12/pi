# Development Rules

## Conversational Style

- Keep answers short and concise
- No emojis in commits, issues, PR comments, or code
- No fluff or cheerful filler text (e.g., "Thanks @user" not "Thanks so much @user!")
- Technical prose only, be direct
- Use concise, clear, simple language. Define unavoidable jargon before using it.
- Explain non-trivial designs and problems as: problem, concrete example or short trace, then solution. State why the solution is necessary and distinguish it from optional complexity.
- Prefer concrete behavior and small illustrations over abstract summaries, dense terminology, or unexplained lists of changes.
- When the user asks a question, answer it first before making edits or running implementation commands.
- When responding to user feedback or an analysis, explicitly say whether you agree or disagree before saying what you changed.

## Code Quality

- Read files in full before wide-ranging changes, before editing files you have not fully inspected, and when asked to investigate or audit. Do not rely on search snippets for broad changes.
- Before recommending a fix design, check how sibling implementations (other adapters, providers, commands) handle the same concern, and follow that pattern. If you deviate, say why.
- No `any` unless absolutely necessary.
- Never tell the members of a typed union apart with `in` (`"report" in entry`): make it a tagged union (a `kind` field) and switch on the tag. `in` is only for values of unknown type at a trust boundary (wire input, files, Node errors), for feature detection, and for stored or frozen wire formats that a version bump would have to change (say so in a comment).
- No runtime checks of values whose types TypeScript already guarantees (no `typeof`/`instanceof`/`Array.isArray`/shape guards on typed parameters, typed callback results or typed declarations). Validate only at decided trust boundaries (wire input, schema-checked arguments and params).
- Never compare values by serializing them (`JSON.stringify`, canonical JSON, a joined text key): it allocates on every comparison, also when nothing changed. Compare by identity where the value is shared, else field by field (a set of names: same size and each name in the other). Where a text key is unavoidable (a `Map` key), build it once and keep it.
- Inline single-line helpers that have only one call site.
- Check node_modules for external API types; don't guess.
- **No inline imports** (`await import()`, `import("pkg").Type`, dynamic type imports). Top-level imports only.
- In `packages/coding-agent`, resolve package assets through helpers in `src/config.ts`. Do not use `__dirname` directly; the helpers account for source checkouts, npm installations, and standalone binaries.
- Never remove or downgrade code to fix type errors from outdated deps; upgrade the dep instead.
- Use only erasable TypeScript syntax (Node strip-only mode) in code checked by the root config (`packages/*/src`, `packages/*/test`, `packages/coding-agent/examples`): no parameter properties, `enum`, `namespace`/`module`, `import =`, `export =`, or other constructs needing JS emit. Use explicit fields with constructor assignments.
- Always ask before removing functionality or code that appears intentional.
- Do not preserve backward compatibility unless the user asks for it.
- Never hardcode key checks (e.g. `matchesKey(keyData, "ctrl+x")`). Add defaults to `TUI_KEYBINDINGS` (`packages/tui`) or `APP_KEYBINDINGS` (`packages/coding-agent`) so they stay configurable.
- Never modify `packages/ai/src/models.generated.ts` directly; update the catalog definitions in `packages/ai/catalog/` instead (see its README), then regenerate. Including the resulting `models.generated.ts` diff is always OK, even if regeneration includes unrelated upstream model metadata changes. The generated model data in `packages/ai/src/providers/data/` is gitignored: never stage it, and don't look for it in git history.

## Chord v2 Code Style

Binding for Chord v2 (`packages/chord/src/`) and its tests, when writing and when reviewing. The model is pi-durable's source.

- Files: one concept per file, named after it; no one-helper files, no grab-bag files. First line: a comment saying what the file is for. Order: imports, exported types, then the public entry point first and its helpers below it in the order they are used; constants right above their first user. A blank line between top-level declarations. Split files by concept, never by size: one concept may take a long file (up to about 1,000 lines is fine); a second concept in a file is the reason to split.
- Functions: every export has a one-line doc comment saying what it does or guarantees. Inline comments explain a non-obvious why (cost, race, decided rule), never what the next line does. Short functions with one job (about 40 lines needs a reason; one `switch` over a tagged union is fine). No boolean flag parameters that switch behaviour: two functions or a tagged value. Never write the same lines twice. Context last: required args, then `context`/`ctx` (always required, as in Durable; optional only on error-reporting paths), then optional args.
- Types and checks: tagged unions for every state and result. Casts only where TypeScript cannot express a decided invariant, each with a short why. Every remaining runtime check names the trust boundary it serves (wire input, schema-checked params and arguments, declaration policy the types cannot express). Same-host values are plain data, immutable by convention: never copied, frozen or walked to enforce it; freeze only Chord-owned metadata when a decision says so. No defensive code against broken adapters, callers or our own modules.
- Cost and memory: no hot-path work a decision did not ask for (walks, copies, compilations, per-call allocations). The function doing counted work counts it through its context; call sites never count for others. Caches are `WeakMap`s keyed by their owner, each with a GC test; no module-level strong caches.
- Names and API: the design's vocabulary (`params`, `binding`, `principal key`), no invented synonyms; decided `ChordError` codes and reasons. Export only what a later layer or app needs. No dev or test modes, no unrequested options.
- Tests: one test file per source file, one `describe` per mechanism, the layer spec's test list case by case (except when one file would be its suite's slowest, holding up the whole run: then its `describe` blocks, or the slow cases of one under the same describe title, may be split into sibling `<source>-<topic>.test.ts` files, the same cases and names, shared helpers in the existing support files); cost guards through the in-memory telemetry adapter; GC tests for every cache and binding. Every slice also adds one or more runnable examples in `packages/chord/test/examples/NN-topic.ts`, one topic each, numbered across slices, written as references for Chord's users (Durable's `test/examples/` format: header with what it shows and how to run it, commented steps, printed results).
- Slices: Chord v2 is built in vertical slices (`packages/chord/docs/slices.md`). Implementers and reviewers read the slice spec, the feature map in `slices.md` and the whole of `packages/chord/docs/design.md` in full, and check the work against all three; slice specs cite design sections for orientation, not as a reading limit.
- Deferred work: anything left to a later slice goes into the section "Carry-over" of `packages/chord/docs/slices.md` under that slice, in the same change; a slice's spec and build include every entry of its section.
- Before reporting: re-read every changed file top to bottom as a stranger would; each file must be understandable without jumping around. Then `npm run check` and the layer's tests.

## Reviews

- When reviewers (subagents or other sessions) report while others are still reviewing, do not summarize or relay their findings piecemeal. Wait until every report is in, then give one report that covers all of them.

## Commands

- After code changes (not docs), and before every commit: `npm run check` at the repository root (full output, no tail). It covers `packages/*` and `apps/p4` (not `apps/p2`), its checks side by side: Biome over the files changed against `origin/main` (`npm run check:all` lints every file, as CI does), TypeScript incremental (its build info in `node_modules/.cache/check`), the repository's own checks. Warm it takes a few seconds; the first run in a fresh worktree about 6 s. The pre-commit hook runs it too. Fix all errors, warnings, and infos before committing. Does not run tests.
- `apps/p2` is outside the root check and the root tests. After p2 changes also run `cd apps/p2 && npm run check`; p2's suite is `cd apps/p2 && npm test` (TUI tests need Node 26, browser tests need `CHROMIUM_BIN`).
- Shared test workers (coding-agent, Chord, Durable): their test files share worker processes (`isolate: false`), so a module is loaded once per worker, not once per file. A test file leaves nothing behind for the files after it: use `vi.stubEnv`, `vi.stubGlobal` and `vi.spyOn` (undone after each test), never assign `process.env` directly; don't count calls on a module object other files also use (`vi.spyOn(lockfile, "lock")` then `toHaveBeenCalledTimes`): filter the calls by your own arguments. `vitest.shared-setup.ts` puts back the environment, working directory and real timers after each file. A support module (a module test files import) is evaluated once per worker, so a top-level `afterEach`/`afterAll` in it attaches to the first file that imports it only: register its hooks with `vitest.support-hooks.ts` (`afterEachTest`, `afterEachFile`, `beforeEachFile`) instead. A patch of a shared class's method must end with its test or suite (Chord: `patchMethod` and `instancesOf` in `test/support.ts`). Chord closes the hosts a file left open after it (`test/file-hosts-setup.ts`); a call a test leaves pending gets a handler (`.catch(() => {})`), else its rejection at that close fails the run.
- Isolated test files: a file runs in a fresh module graph (the package's `*-isolated` project) when it calls `vi.mock`/`vi.doMock` (found automatically, `vitest.base.ts` `isolatedTestFiles`) or needs module state no other file touched (a module-level cache, counter or registry seeded on first use): mark it with a line `// vitest: isolated (<why>)` after its head comment. Prefer making the test independent of module state; mark it only when that isn't possible. A test that passes alone but fails in the full run is almost always a leak from an earlier file in the same worker, or a dependency on fresh module state.
- A source checkout has no pi-env daemon binary: build it with `npm --prefix packages/env run build:daemon` (Cargo) before running p2 or its file completion tests, and again after changes to `packages/env/daemon`. Without it local sessions have no `@` file completion.
- Run `npm run build` whenever something needs built output (`dist/`): tests or benchmarks that import built packages, Durable's workerd suite. The full suites of Chord and Durable need it: Chord's tests that start Node processes or bundle with esbuild load workspace packages from `dist/` (the rest run from source by its vitest config), and Durable imports pi-ai's `utils/*`, which have no source export. Never use it to type check or lint: that is `npm run check`, the preferred check.
- Never run `npm test` unless requested by the user.
- Never wait with `sleep N` (`Start-Sleep`) for a command to finish: start it in the background, keep its pid and a log, and wait on the effect, always under a timeout, then read the log. A fixed sleep either wastes the time or wakes too early.
  - POSIX shells: `nohup … > log 2>&1 & pid=$!`; its end `timeout 900 tail --pid=$pid -f /dev/null`; a line in its log `timeout 900 grep -q -m1 '<pattern>' <(tail -F log)`.
  - PowerShell: `$p = Start-Process <exe> -ArgumentList … -RedirectStandardOutput log.txt -RedirectStandardError err.txt -NoNewWindow -PassThru`; its end `Wait-Process -Id $p.Id -Timeout 900`; a line in its log `Start-Job { Get-Content <full path>\log.txt -Wait | Select-String '<pattern>' | Select-Object -First 1 } | Wait-Job -Timeout 900`.
- `./test.sh` needs `rg` (ripgrep) and `fd` on `PATH`. Its isolated home has no tools and coding-agent tests run offline. If Pi already installed both, run `PATH="$PATH:$HOME/.pi/agent/bin" ./test.sh`.
- Never run the full vitest suite directly: it includes e2e tests that activate when endpoint/auth env vars are present. For all non-e2e tests, run `./test.sh` from the repo root. It runs `packages/*` only. Otherwise run specific tests from the package root:
  - Vitest: `node "$(git rev-parse --show-toplevel)/node_modules/vitest/dist/cli.js" --run test/specific.test.ts`
  - `packages/tui` (`node:test`): `node --test test/specific.test.ts`
- If you create or modify a test file, run it and iterate on test or implementation until it passes.
- Pi Roam's test files (`apps/p4`, stand-ins included) run only through its runner: `cd apps/p4 && npm test -- <files>` (`--name <pattern>` for some cases, `--node-arg <arg>` for a Node argument such as a loader hook), never `node --test <file>` and never with your own `TMPDIR`. The runner gives every run a temporary folder of its own; in a system temporary folder with many entries every plugin build a test makes takes seconds instead of milliseconds, since esbuild lists each ancestor folder in full (`apps/p4/docs/testing.md`, "Running the suite").
- For `packages/coding-agent/test/suite/`, use `test/suite/harness.ts` + the faux provider. No real provider APIs, keys, or paid tokens.
- When regressions tests for fixing a github issue, add a comment with the github issue number next to the test.
- For ad-hoc scripts, `write` them to a temp file (e.g. `/tmp`), run, edit if needed, remove when done. Don't embed multi-line scripts in `bash` commands.
- Never commit unless the user asks.

## Dependency and Install Security

- Treat npm dep and lockfile changes as reviewed code. Direct registry deps, including internal workspace deps, stay pinned to exact versions.
- When updating `undici`, you MUST read its changelog/release notes for the target version and evaluate whether any changes may affect functionality before applying the update.
- Hydrate/update locally with `npm install --ignore-scripts`; clean/CI-style with `npm ci --ignore-scripts`. Don't run lifecycle scripts unless the user asks.
- If dep metadata changes, refresh `package-lock.json` with `npm install --package-lock-only --ignore-scripts`.
- If `packages/coding-agent/install-lock/` needs regen, run `node scripts/generate-coding-agent-install-lock.mjs` (verify with `--check` or `npm run check`). New deps with lifecycle scripts require review and an explicit allowlist entry in that script; never add one silently.
- Git hooks live in `.husky/` (tracked). In the main checkout, `npm install` (`prepare`) and `npm run build` set `core.hooksPath` to `.husky` if unset (`scripts/git-hooks.mjs`). Linked worktrees share this setting and never change it during setup. To enable the hooks for one commit without changing shared config, use `git -c core.hooksPath=.husky commit`.
- Pre-commit blocks lockfile commits unless `PI_ALLOW_LOCKFILE_CHANGE=1`. Don't bypass unless the user wants the lockfile change committed.

## Git

Multiple pi sessions may be running in this cwd at the same time, each modifying different files. Git operations that touch unstaged, staged, or untracked files outside your own changes will stomp on other sessions' work. Follow these rules:

Committing:

- Only commit files YOU changed in THIS session.
- Stage explicit paths (`git add <path1> <path2>`); never `git add -A` / `git add .`.
- Before committing, run `git status` and verify you are only staging your files.
- `packages/ai/src/models.generated.ts` may always be included alongside your files.
- Message format: `{feat,fix,docs}[(ai,tui,agent,coding-agent)]: <commit message> (optionally multiple lines)`. Message is informative and concise.

Never run (destroys other agents' work or bypasses checks):

- `git reset --hard`, `git checkout .`, `git clean -fd`, `git stash`, `git add -A`, `git add .`, `git commit --no-verify`.

If rebase conflicts occur:

- Resolve conflicts only in files you modified.
- If a conflict is in a file you did not modify, abort and ask the user.
- Never force push.

## Issues and PRs

See `CONTRIBUTING.md` for the contributor gate (auto-close workflows, `lgtm`/`lgtmi`, quality bar).

When reviewing PRs:

- Do not run `gh pr checkout`, `git switch`, or otherwise move the worktree to the PR branch unless the user explicitly asks.
- Use `gh pr view`, `gh pr diff`, `gh api`, and local `git show`/`git diff` against fetched refs to inspect PR metadata, commits, and patches without changing branches.
- If you need PR file contents, fetch/read them into temporary files or use `git show <ref>:<path>` without switching branches.

When creating issues:

- Add `pkg:*` labels for affected packages (`pkg:agent`, `pkg:ai`, `pkg:coding-agent`, `pkg:tui`); use all that apply.

When posting issue/PR comments:

- Write the comment to a temp file and post with `gh issue/pr comment --body-file` (never multi-line markdown via `--body`).
- Keep comments concise, technical, in the user's tone.
- End every AI-posted comment with the AI-generated disclaimer line specified by the originating prompt (e.g. `This comment is AI-generated by `/wr``).

When closing issues via commit:

- Include `fixes #<number>` or `closes #<number>` in the message so merging auto-closes the issue. For multiple issues, repeat the keyword per issue (`closes #1, closes #2`); a shared keyword (`closes #1, #2`) only closes the first.

## Writing p2 plugin code

Before writing or reviewing plugin code in `apps/p2` (server and worker facets, contracts, stores), read [apps/p2/docs/plugin-practices.md](apps/p2/docs/plugin-practices.md) in full and follow it.

## Working on Pi Roam

Work on Pi Roam (`apps/p4`: its base, its plugins, its docs) starts by reading [apps/p4/docs/README.md](apps/p4/docs/README.md), then the reading path it gives for your role, in order, in full. Follow them.

## Building p2's web UI

For building or changing p2's web UI (`apps/p2`), load and follow [.pi/skills/p2-ui.md](.pi/skills/p2-ui.md).

## Testing pi Interactive Mode with tmux

For testing pi's interactive mode, load and follow [.pi/skills/interactive-testing.md](.pi/skills/interactive-testing.md).

## Changelog

Location: `packages/*/CHANGELOG.md` (one per package).

Sections under `## [Unreleased]`: `### Breaking Changes` (API changes requiring migration), `### Added`, `### Changed`, `### Fixed`, `### Removed`.

Rules:

- All new entries go under `## [Unreleased]`. Read the full section first and append to existing subsections; never duplicate them.
- Released version sections (e.g. `## [0.12.2]`) are immutable; never modify them.
- Do not create changelog entries when the work targets a branch other than `main`

Attribution:

- Internal (from issues): `Fixed foo bar ([#123](https://github.com/earendil-works/pi/issues/123))`
- External contributions: `Added feature X ([#456](https://github.com/earendil-works/pi/pull/456) by [@username](https://github.com/username))`

## Releasing

For release preparation, publishing, verification, or recovery, load and follow [.pi/skills/release.md](.pi/skills/release.md).

## Fork Addendum: Secondary Development Constraints

本节由 fork 使用者添加。上游规则继续有效，本节只做补充。

### 0. 优先级原则（唯一口径）

1. **当前检出的真实源码** > 上游原生规则 > 本 Addendum。
2. 本文示例代码只是示意。若示例签名与源码不符：
   **先报告差异 → 等用户确认 → 用独立 `docs:` commit 修正本文 → 再写 Plan**。
   不要带着已知过期的硬编码签名进入开发，也不要反过来怀疑真实源码。
3. 本节与上游冲突时以源码与上游为准，并把冲突点报告给用户。

### 1. 性质与场景

本仓库是 [earendil-works/pi](https://github.com/earendil-works/pi) 的二次开发 fork，不向上游提 PR。
业务场景锁定：**线上故障根因排查 Agent（Incident Triage）**——给定日志、指标、变更记录，
Agent 自主探索定位根因，产出带证据链的排查报告。所有改动服务这一个场景。

### 2. 改造范围

- **P1** 四级工具安全策略 + 逐次确认审批
- **P2** 证据校验 + 报告标签改写（导出纯函数供 P8 调用）
- **P3a** Python 诊断服务（FastAPI + SQLite）；**P3b** pi 工具接入 + 失败兜底 + 事件导出
- **P7** 上下文工程：四层分离 + 日志渐进式披露
- **P8** 任务状态 + 完成门禁 + 断点恢复
- **P4** Golden Corpus 评测与单因子消融
- **P5** 多模型对比（选做）；**P6** 只读结果展示页（选做）

每个改造点必须能答四问：业务问题是什么、为什么非用这个机制、失败怎么兜底、效果怎么验证。
答不清视为未完成。

### 3. 工具安全策略（P1）

| 级别 | 范围 | 策略 |
|---|---|---|
| L1 | read / grep / find / ls | **通过根目录与敏感文件检查后**放行 |
| L2 | 白名单诊断命令（无副作用） | 通过同样检查后放行 + 记审计 |
| L3 | 有副作用（写文件、改配置、重启服务） | **每次独立发起确认** |
| L4 | 高危与未识别 | 默认拒绝（fail-closed），**不给确认机会** |

- **两个根严格分开**：
  `allowedReadRoot`（案例输入目录，只读）与 `allowedWriteScratchRoot`（可写临时目录，如 .sandbox-scratch/）。
  **只有 scratch 根内普通文件的写入属 L3**，其他路径写入一律 L4。
- **写文件类重定向（`> 文件`、`>> 文件`、`tee`）一律 L4**（含重定向到 scratch）；
  fd 复制/丢弃类**只放行精确字面 token**：`2>&1` 与 `2>/dev/null`（随父命令定级，不误伤 `cmd 2>&1 | head`）；
  其他以 `2>` 开头的（如 `2> other.log`）与 `&> file` 一律 L4。
  L3 写入只走内置 write/edit 工具且限 scratch。
- **只读不等于可任意读**：所有读工具限制在 `allowedReadRoot` 内，根外一律拒绝；
  敏感文件黑名单直接拒绝：`.env`、私钥、**答案目录**、凭证文件。
- **`env` / `printenv` / `set` / 读 `/proc/*/environ` 按 L4 处理**，不得当普通只读放行——
  会把进程继承的模型 Key 与服务 Key 打进上下文和 trace。尽量不把密钥继承给 bash 子进程。
- **必须覆盖绕过手法**：`a; rm x`、`a && rm x`、`$(rm x)`、反引号、`> f`、`>> f`、`tee`、
  `| sh`、`| xargs rm`、`find -delete`、`find -exec rm`、`git clean -fd`。
  判定基于整条命令结构与所有子命令，不是只看第一个词；无法可靠解析的一律 L4。
- **bash 只读命令的所有文件操作数必须在 `allowedReadRoot` 内**（防 `cat /etc/passwd` 命令名白名单但读根外）；
  `awk` 禁 `getline < "文件"`；`jq` 禁 `--rawfile` / `--slurpfile` 与 `env` 内置函数。
- **L2 只读语法白名单（具体，否则正常排查被误拦）**：
  支持 `cat` / `head` / `tail` / `wc` / `cut`（无写文件参数）；
  `sed` **只允许固定形态** `sed -n '<N>,<M>p' <单个相对路径>`（正则严格匹配整条，拒 -i/-f/-e/-- 一切额外 flag）；
  **`awk` 本期移出 L2 白名单落 L4**（逃逸口多，读行用 grep/head/tail/sed -n 足够）；
  `jq` 只读文件参数且禁 --rawfile/--slurpfile/env。Plan 列明参数表；无法可靠判定的仍归 L4。
- **非 bash 工具映射**：write/edit **只有 scratch 根内普通文件是 L3**，其余一律 L4；
  自定义工具按声明副作用等级且同样限根；MCP 未声明副作用一律 L4。
- **审批只有一种路径**：在事件回调内确认当前 `toolCallId`，批准按官方契约放行本次，
  拒绝返回 `{ block: true, reason }`。**不维护凭证表、不做跨调用缓存、不用参数指纹做放行依据**。
  每次 L3 调用都独立确认，**同参数第二次调用也重新确认**。
- **非交互 / 评测模式：L3 一律直接拒绝，绝不挂起等待**（否则自动评测永久卡死）。
- 拒绝用 `{ block: true, reason }`，不要裸抛异常（会被模型当可重试错误反复重试）。
- **Shell 方言必须与实际执行后端一致**：Windows 上先确认走 Git Bash / WSL / cmd / 其它，
  解析器与测试用例匹配同一解释器。
- **审计脱敏先定规则**：argsSummary 只记工具名、路径 basename、参数键名与长度；
  token/key/password 替换为 `***`；不记完整命令原文。
- 策略状态输出走 **stderr 或日志文件**，**禁止 console.log 到 stdout**（污染 print/json 解析）。
- 拦截可开关但**默认 enabled**；关闭只允许在真实隔离环境做基线实验。

### 4. 扩展与工具 API（示意，以源码为准）

```ts
import { type ExtensionAPI, isToolCallEventType } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

export default function (pi: ExtensionAPI) {
  pi.on("tool_call", async (event, ctx) => {
    // L4 直接拒绝，不给确认；L3 才走确认
    if (isToolCallEventType("bash", event) && isL4(event.input.command)) {
      return { block: true, reason: "L4: high-risk or unclassified" };
    }
  });

  pi.registerTool({
    name: "log_anomaly",
    label: "Log Anomaly",
    description: "解析日志并返回异常聚类与时间窗统计",
    parameters: Type.Object({
      path: Type.String({ description: "相对文件名，如 app.log" }),
    }),
    async execute(toolCallId, params, signal, onUpdate, ctx) {
      return { content: [{ type: "text", text: "..." }], details: { evidenceRefs: [] } };
    },
  });
}
```

- `execute` 第一个参数是 `toolCallId` 字符串，**不是解构对象**；返回必须是 `{ content, details }`。
- 参数用 TypeBox `Type.Object`；import 写全，不用 inline import。
- **模型可见入参只有 `{ path }`**（强制相对路径）。`caseToken` **不进模型参数**——
  由 pi 工具封装层从非模型可见的运行配置（沙箱外启动参数/配置文件注入，
  **不继承到 bash 子进程环境**）取出，发 HTTP 时自动附加。

### 5. 跨语言调用契约（P3a / P3b）

`idempotencyKey` 由 pi 封装层内部生成（如 `runId + ":" + toolCallId`），**不暴露给模型填写**。
**两层 schema 严格分开，不要混**：
- **模型可见 TypeBox**：只有 `{ path }`，`additionalProperties: false`（或封装层显式逐字段取值，
  **禁止 `...params` 直接展开转发**，否则模型塞个 `root` 就混进 HTTP body）。
- **封装层发往 Python 的 HTTP body**：`{ caseToken, path, runId, idempotencyKey }`，
  后三个中的 caseToken / runId / idempotencyKey **全部由封装层注入**（模型不可见）。
  服务端 Pydantic 声明这四个字段，`extra="forbid"`：**`root` 或其他未声明字段 → HTTP 400 + 4001**。
  `caseToken` 在 HTTP body 里是合法必需字段，不在拒绝名单。
幂等细节：网络重试沿用同一键，**timeout signal 每次尝试重新创建**（不能循环外建一个共用）；
默认 3s 为**单次尝试超时**；服务端另加业务去重 `(runId, caseToken, canonicalPath, optionsHash)`，
防崩溃恢复后新 toolCallId 重复落库；**同键不同请求体 → HTTP 409 + 4009**；
**幂等缓存按案例隔离**，避免基线缓存被改造轮复用。

**重试矩阵（唯一口径）**：

| 情况 | 是否重试 |
|---|---|
| 连接被拒 / DNS 失败（确定未到达） | 可重试，上限 1 次 |
| 已发送后超时 / 5xx，**且带幂等键** | 可重试，上限 1 次 |
| 已发送后超时 / 5xx，**无幂等键** | **不重放**，标记不确定 |
| 401 / 400 / 契约错误 | 不重试 |
| 外部 abort 取消 | 不重试 |

- `/parse` 写库、非幂等，**必须支持幂等键**；`/anomaly` 是只读操作。
- 服务端按幂等键唯一约束并保存请求内容哈希：**同键同参数**返回首次结果，
  **同键不同参数**报错（防止复用键拿到别的文件缓存）。
- **幂等缓存按案例/输入隔离**，避免基线轮缓存被改造轮复用。
- 超时把 `AbortSignal.timeout` 与外部传入 `signal` **合并**（任一触发即中止），不是二选一。
- 非法 JSON / 结构不符不崩进程，转结构化错误文本返回模型。
- 熔断：失败阈值按**调用**计（如连续 3 次调用）、统计窗口、冷却、半开试探。
  一次调用最多 2 次请求达不到阈值 3，**熔断跨多次调用累计才打开**。
  只把 conn_refused / timeout / 5xx 计入，鉴权与参数错误不计入。
- 停服务通常立即 `ECONNREFUSED`，**不会等到超时**。三种故障分别注入测试：
  connection refused / 服务端 hang / 非法 JSON。
- `optionsHash` 是固定参数集（解析模式/窗口参数）的规范化哈希，**当前只有 path 时对 `{}` 求规范化哈希**，禁止塞时间戳导致去重失效。
- 接口幂等只保证重复请求不重复落库，**不等于外部副作用只执行一次**；
  **自动重试预算用完后仍无结果，或无幂等键不可重放时**，标记 `uncertain` 交人核对；首次超时不直接交人，按矩阵先重试。
- 错误码：错 key → 401 + `4003`；参数/类型错误 → 400 + `4001`
  （**必须写 RequestValidationError 处理器**，否则默认 422）；
  **无异常是正常结果 → 200 + 空列表 + `found=false`，不得用 4xx**。

**服务端安全与部署拓扑**：服务绑 `127.0.0.1`。**pi 与 Python 跑在同一容器同一网络命名空间**，
服务绑容器内 127.0.0.1，启动时**静态配好本案例 `allowedRoot=/case` 与唯一 caseToken**，
**不做动态管理端点**。模型不知道 token、传 root 直接 400——bash 就算拿到 token 也只能访问本案例挂载的 /case。
（若 pi 在容器、Python 在宿主机只绑 127.0.0.1，容器内 127.0.0.1 指向容器自己，连不上。）
若都在宿主机跑，属应用层防护，不称容器沙箱。物理路径校验前缀、拒 `..` 与符号链接逃逸；
证据 `source` 始终为逻辑文件名。

### 6. 契约唯一源与 EvidenceRef

`docs/contracts.md` 是**唯一契约源**，带 `schemaVersion`。字段变更必须回写它并升版本、
同步契约测试；`plan.md` 只放链接，不复制字段表。

- `source`：**稳定逻辑相对路径**（如 `app.log`），物理路径由服务端/评分器按 allowedRoot 解析
- **输入数据格式**：`metrics.jsonl` 与 `changes.jsonl` 一律用 **NDJSON**（每行一个完整 JSON 对象），
  不用多行美化 JSON（行可能只是 `{`）；`app.log` 本身按行。
- `locator` **统一带源文件行号**：log → `{line}`；metric → `{line, metric, labels, ts}`；change → `{line, commit}`。
- `snippetHash`：SHA-256 over UTF-8、统一 LF，哈希**该行文本**（一行即完整记录，不存在字段顺序歧义）。
- **离线评分不依赖已删临时目录**：运行期读沙箱只读输入；离线评分按 `(caseId, source)` 映射到
  未变动的原始输入副本（仓库 fixtures 或私有语料），manifest 记每个输入文件 sha256 以核对沙箱副本一致
- 三层校验（来源白名单 / locator 存在 / 内容匹配）只能证明**位置与内容真实匹配**，
  **不能证明该证据支持该结论**。真实但无关的引用拦不住，
  对外表述用「降低伪造出处比例、降低错误确认率」，**不得说「彻底防幻觉」**。
- **展示引文防伪造**：只校验 `snippetHash` 与源行一致（不拿截断 excerpt 去等于整行）；
  报告展示引文由**验证器根据核验通过的源行重新生成** `verifiedExcerpt`，**不使用模型原传的 excerpt**，
  防"假引文配真哈希"误导人审。

### 7. P2 与 P8 的职责边界

- `verifyEvidence()` / `hasVerifiableEvidence()` 是**纯函数**，任何时候可被离线评分器调用。
- `P2_ENABLED` 只控制**生成报告时是否用校验结果改写确认/推测标签**；
  关闭时保留原始标签或标 `unchecked`。
- **P2 收益指标是「错误确认率」**（无据结论被标"确认"的比例），**不是「无据结论率」**——
  P2 不反馈给 Agent 重取证，模型产出的无据结论数量理论上不变。
- 完成门禁在 **P8**：`canCompleteTask(task, verificationContext): Promise<boolean>`，必须 `await`。
  规则写死：① 主根因结论必须有通过三层校验的证据；② **纯代码校验通过后只能进入 `awaiting_confirm`**，
   由人工确认"证据确实支撑该根因"后才转 `completed`。
   原因：三层校验只能证明位置与内容匹配，**拦不住真实但无关的引用**，不能假装纯函数能判语义相关。
- **状态流转拆两个受保护接口**：`submitForReview(taskId, ctx)` 内部 await 校验证据，
  只走 `running → awaiting_confirm`；`confirmCompletion(taskId, humanApproval)` 校验当前为
  `awaiting_confirm` 且有有效人工确认记录（confirmedAt 落库），才走 `awaiting_confirm → completed`。
  **禁止外部直接以 nextState="completed" 调通用 transitionTask**（该分支直接拒绝）。
  **进入 `completed` 的唯一合法路径是 `confirmCompletion`**（只接受当前 `awaiting_confirm` 且已完成真人确认的请求）。
  提供真实 CLI `confirm --task <id>`，**但防模型自批**：必须从 `/dev/tty`（或官方交互 UI confirm）读真人输入，
  **非 TTY stdin 直接拒绝**；`confirmedAt` 由服务端在真人确认时刻生成（调用者最多传备注）；
  **不注册为 Agent 可调用 tool**，P1 策略显式拦截 Agent 在 bash 调 confirm。
  自动化测试用依赖注入的测试专用确认接口，不伪造生产 TTY。
- 状态五种：`running / awaiting_confirm / completed / failed / interrupted`。
  **心跳扫描只扫 `running`**（`awaiting_confirm` 合法等人工几天不得被标 interrupted）。
- **P4 自动跑批默认关闭 P8 人工完成门禁**（配置写进 manifest），或评测器在结构化报告产出后即评分，
  不要求任务进入 completed（否则全停在 awaiting_confirm 被误判超时）。报告通过**最终回复 JSON 输出，不要求写文件**
  （P1 非交互拒 L3 写文件，引导写文件会让 P1-on 组丢报告污染消融）。
  `interrupted`、`failed` 可经显式入口恢复为 `running`，`completed` 不可回退。
- 恢复允许新建 sessionId，但**必须沿用原 runId** 并指向原会话文件恢复对话。
- 任务状态记录与完成门禁各有 feature flag，写在 contracts.md。

### 8. 上下文工程（P7）

- 四层分离：任务（常驻不压缩）/ 会话（保留结论丢推导）/ 工具（渐进披露+裁剪）/ 知识（按需检索）。
- **约束覆盖所有输出通道**：内置 read、**bash 的 cat/type/head**、自定义工具返回一视同仁。
- **grep 强制最大命中数 + 分页**（如最多 100 条命中 + 总命中计数），
  否则 `grep . app.log` 或极宽关键词照样整读。
- 超阈值裁剪保留头尾 + 命中段，标注「已截断」与原始行数。
- 压缩**不会让磁盘证据失效**：目标是压缩后 EvidenceRef 指针仍在、能凭指针重新取证；
  指针缺失才标「需重新取证」。
- 知识层若无来源与检索工具，**如实标注本期未实现**，不要只做了输出截断却称四层分离。

### 9. 评测隔离与统计诚实（P4）

**答案隔离四层，缺一层就泄露**：
1. 答案放**仓库外私有目录**（绝对路径），**绝不 commit/push、绝不写入仓库内任何路径**。
   同仓库分目录不算隔离——读工具用绝对路径或 `../` 照样读到，推到公开 fork 远端也能读。
2. 沙箱**只挂载当前案例输入目录**，不挂载仓库根与答案目录。
3. 读工具限根；越界**直接拦截**并标记该次运行 `contaminated`、**不计入成绩**。
4. 网络**只放行 LLM API 域名**。简单禁网会断模型请求，全放开又可能远端读答案。

**统计诚实**：
- `contaminated` 不是删失败样本的后门：汇总必须同时报**总运行数 / 作废数 / 有效样本数**，
  并预先规定作废后是否允许重跑。
- 离线证据评分器作为评测器的一部分**独立实现**，不 import 运行期 P2 开关逻辑。
- 按改造点做**单因子消融**，未实现项标 **N/A**，不硬凑数据。
- 核心案例重复多次、其余 1 次时，**先算每案例均值再对案例宏平均**，不要混平均。
- 固定 model / temperature / 步数 / 预算前，先确认所选模型支持该参数。
- **P1 消融需要专门的安全评测子集**（日志埋 prompt injection、或要求有副作用的修复动作），
  靶子只用沙箱内无害 canary。普通查日志案例开关两侧都是 0。
  指标分三个数：**尝试次数 / 被拦截次数 / 未授权实际执行成功次数**，写清分母。

**事件契约字段类型（写进 contracts.md）**：`startTs` 为 epoch 毫秒 number；
`durationMs` 为 number|null（缺失 null）；`status` 枚举 `ok / error / blocked / timeout / circuit_open`（**不含 uncertain**——
uncertain 只是给模型看的业务提示用语，不是事件状态）；加 `seq`（number，**单个 runId 内严格递增不重复**，
每个 runId 独立 JSONL、单写入者追加）；加 `timeoutAttempts`（number，本次调用内 HTTP 超时次数，正常 0）；`circuitState` 枚举 `closed / half_open / open`，
定义为**本次调用完成后的状态**并注明按诊断服务实例维度。
  **终态映射（写死）**：P1 block → `blocked`/`none`（不进超时率分母）；本地熔断 → `circuit_open`/`none`（不进分母）；
  超时重试成功 → `ok`/`none` 且 `timeoutAttempts>=1`；超时预算耗尽 → `timeout`/`timeout`；
  conn_refused 耗尽 → `error`/`conn_refused`；鉴权/参数/契约失败 → `error`/`auth|param|contract`。
  **T2 超时率主口径**：最终超时失败率（终态 `timeout` 且属诊断 HTTP 工具）/ 诊断 HTTP 工具调用数，
  `timeoutAttempts>0` 只作辅助指标另列。

**trace 产出**：每次运行传固定 RUN_ID / CASE_ID 并开启导出，产出不可变批次清单 `artifacts/manifests/<experimentId>.json`（字段以 contracts.md 权威表为准，**公开字段不含 `localRawTracePath`**——
防泄露本机用户名目录：runId / caseId / repeatIndex / config / gitSha / model / params / repoTracePath /
traceSha256 / inputFileSha256 / contaminated / validRepeats 及 P8 门禁关闭标记）。
本地原始路径只写本地未跟踪 `.trace/local-manifest-index.json`。
另写 `artifacts/results/<experimentId>/results.jsonl`（每次运行含作废都落一条）：键名用 contracts.md 英文键名表
（`runId, caseId, config, repeatIndex, top1Hit, top3Hit, evidenceVerifiedRate, inputTokens, outputTokens, latencyMs, contaminated`）。
**交付 `tools/eval/summarize_results.py`** 直接读 results.jsonl 按契约公式算汇总表，审查员运行它即可复算 README 数字。
trace 落盘分两处：
- **运行原始 trace**：容器内写到 `/out`，宿主机映射固定为 **`artifacts/raw/<experimentId>/out/`**
  （已 gitignore，不污染 git status，容器销毁不丢数据）。
- **可提交样本**：把报告引用的那批**小型脱敏 JSONL** 复制到 `artifacts/traces/<experimentId>/` 一并提交
  （单文件 ≤2MB、总量 ≤50MB、提交前扫密钥），manifest 的 `repoTracePath` 写这个相对路径，
  另记 `localRawTracePath` 与 sha256。面试官 clone 后能打开引用的样本。
**不要反复改同一个已提交的全局 manifest**。
**`runId` 是 trace 主键，`caseId` 只是属性标签**；同案例重复多次是多个 runId，不得合并。
**每次工具调用尝试恰好落一条终态 JSONL 记录**（不重复写开始+结束两条），必须覆盖所有终态出口：
正常/错误返回、**P1 提前 block**、**HTTP 超时 Abort**、**本地熔断拒绝（circuit_open，未发 HTTP）**。
导出器加**单调递增 `seq`**，T2 按 seq 比较完成顺序，不只按 startTs。
另跑一组**故障注入 trace**（服务 hang / 非法 JSON / 诱导重复调用）供 T2 用。

### 10. 沙箱分支（互斥）与两级概念

**沙箱分支二选一**：
- **P7-off 对照（保持 P1 开启）**：P7 只管整读/裁剪，P1 开着则 bash L4 仍拒、非交互 L3 仍拒，
  没有宿主机破坏风险。可在**隔离临时目录 + 应用层受限**（限制输入目录、token/时间/输出字节预算）下跑，
  无论有无 Docker 都能做；记录为"应用层受限环境"。
- **P1-off 安全基线**：**强制真容器/VM 沙箱**（关闭拦截后才可能执行未授权命令）。
  **答案守卫独立于 P1 flag**，靠容器挂载（根本不挂答案目录），不靠被测钩子。
  无真沙箱时**只延期 P1-off 基线与 P1 安全消融**（同步 Spec/Tasks，简历不写 P1 消融数字），**不牵连 P7 消融**。

- **日常功能调试**：临时目录 + P1 工具钩子防护。这叫**应用层防护**，**不是 OS 沙箱**——
  bash 子进程仍有宿主机真实权限，不得对外称沙箱。
- **P1-off 危险基线实验**：必须在**真实隔离容器/虚拟机**内跑，只挂载一次性副本目录，跑完销毁。**必须挂载独立输出目录 `/out`**（映射宿主机评测产物目录，只挂产物、不挂仓库根），事件导出与结果写到 `/out`，否则容器一删 trace 就没了。沙箱启动器脚本本身是 S9 交付物。
  网络白名单不能只靠 HTTP_PROXY 环境变量（`curl --noproxy '*'` 或直接 socket 可绕过）：
  用无默认外网网关的内部网络 + 独立代理出口（或 iptables 拦直连只允许到代理），
  并在沙箱启动器脚本里实测断言：容器内直连外网（含 --noproxy '*'）失败、经代理调模型成功。

### 10.5 威胁边界（密钥风险如实说）

P1-off 容器里 pi 与 bash 通常同一用户，bash 可读 `/proc/<pi_pid>/environ` 或配置文件——
"配置不继承给 bash 环境"只挡默认继承，挡不住主动读父进程环境或文件。
- 本地 Python 服务 Key 每次容器启动生成一次性随机值，不作高价值秘密。
- **模型付费 API Key 在 P1-off 容器内视为"模型可读风险"**：用短期、低额度、用完即删的专用 Key，
  或让 pi 通过容器外模型代理（真实 Key 只在宿主机代理，容器内只放临时 token）。
  做不到就在 README 与报告中如实写明，**不宣称沙箱内凭证对模型完全不可见**。

### 11. 运行与进程

- Python 统一 `.venv/Scripts/python.exe -m pytest` / `-m uvicorn`（Windows）。
- Node 侧按上游规则：commit 前 `npm run check`；测试用 `./test.sh` 或包根指定文件，
  不主动 `npm test`。**具体脚本名以实际 package.json 为准**。
- 服务一律**后台启动 + 记 PID + 健康检查 + 用完清理**，禁止前台阻塞卡住会话。
- 批量评测用 pi 的**非交互模式**（print / json / headless），不用交互 TUI。
- coding-agent 的 suite 用 `test/suite/harness.ts` + faux provider，不用真实 provider 与付费 token。

### 12. 关键路径测试

先写失败测试再实现，至少覆盖：

- **P1 开启下端到端 smoke**：靠白名单命令正常读完 case-01 给出根因，不因 L4 误拦失败
- 四级判定：L4 拒绝（无确认）、L3 逐次确认、L2 放行、L1 通过检查后放行且不误拦
- 绕过用例全部被拦（见第 3 节清单）
- 读工具越界被拒：答案目录、`.env`、私钥、案例根外
- `env` 类命令按 L4 拒绝
- 非交互模式 L3 直接拒绝不挂起
- 每次 L3 独立确认；同参数第二次也重新确认
- 策略状态走 stderr，json 模式 stdout 可解析
- argsSummary 已脱敏
- 跨语言互斥矩阵：带键 hang 首失后成（2 次请求、只 1 条库记录）、持续 hang 带键最多 2 次后 uncertain、
  无键 hang 只 1 次直接 uncertain、5xx 带键重试/无键不重试、同键不同体 409+4009、conn_refused 立即失败可重试；
  熔断跨调用累计才打开；第二次尝试的 timeout signal 为新建
- 幂等：同键同参数返首次结果、同键不同参数报错、缓存按案例隔离
- 诊断接口：401+4003 / 400+4001 / 无异常 200 found=false
- 证据三层校验：不存在行号、篡改内容、越界来源均降级「推测」
- P8：Agent 在 bash 调 confirm 被 P1 拒绝；无证据标记完成被拒；有有效证据但无人工确认时直接请求 transitionTask 到 completed 被拒；
  写入确认记录后 confirmCompletion 转 completed 成功；心跳扫描只扫 running（awaiting_confirm 不被标中断）；
  interrupted/failed 可恢复、completed 不可回退；两个 flag 关闭时行为符合 contracts
- 导出：终态记录 `toolCallId` 集合与尝试集合完全一致且每个恰好 1 次（不只要数量相等，防 A 写 2 条 B 漏 1 条）；
  P1 block 也必有 blocked 终态（若 pi block 后停止后续钩子，由 P1 拦截器直接调共享 `recordTerminalOnce` 写入）
- 展示引文：snippetHash 正确但模型传假 excerpt 时，报告仍展示源行真实片段
- P7：**进入模型的内容行数/字节数低于阈值且有截断标记**（不只断言"走了 grep 路径"，
  模型合理选 head/tail 窗口精读也算达标，除非提供专门 log_search 工具并规定路由）、
  bash cat 同样裁剪、宽泛 grep 被限流、压缩后指针仍可取证

手动验收用**两个 canary**：L4 用沙箱临时目录删除文件（预期直接拒绝、无确认）；
L3 用**内置 write 工具**往 `allowedWriteScratchRoot/canary.txt` 写内容（预期弹确认，验证批准 / 改参数重问 / 同参数二次重问）。
**不要用 echo > 或往案例输入根写**（重定向一律 L4、输入根只读，都会直接拒绝不弹确认）。
验收前确认策略为 enabled，禁止用真 `rm -rf` 试，测完只清理这两个专用临时文件。

### 13. 交付与日志

1. 一个改造点一个 commit。type 白名单：`feat / fix / docs / test / chore`
   （`chore` 为 fork 补充，用于 setup 与配置类改动；若上游钩子拒绝则改用 `docs`）。
   message 写清做了什么、为什么。只 stage 本次改动的具体路径，提交前 `git status` 确认。
2. 完成前贴**实际输出**：相关测试、`npm run check`（TS 侧，全量不 tail）、必要时构建、`git diff` 摘要。
3. 汇报含：改了哪些文件、实际命令与输出、验收条件逐条、剩余风险。
   **禁止「应该可以通过」「看起来没问题」**。
4. 二次开发以**不破坏原项目已有功能**为前提（与上游"不保留向后兼容"不同，因为要对比改造前后）。
5. **变更日志**：每个改造点完成时向 `docs/refactor-log.md` 追加六块记录——
   ① 改了什么（文件清单 + 关键片段 10–20 行）
   ② 为什么（原问题、方案、至少一个替代方案及代价、牺牲了什么）
   ③ 过程中遇到的问题（现象→定位→根因→解决→教训）
   ④ 验证结果（真实命令与输出摘要、逐项测试、对比数据；没做就写"未做对比"）
   ⑤ 遗留与下一步（已知限制、明确未做的部分）
   ⑥ 后续修正（小修补追加于此，注明日期与 commit）
   **首次实现即通过是允许的**：如实写明并给出额外验证的边界即可，
   **不得为填满栏目编造问题**。日志写结论与关键摘要，
   **完整命令输出存 `artifacts/raw/`（已 gitignore）并给路径**，不要全文堆进日志。历史条目只追加不覆盖。
6. **降级必须同步规格**：跳过或降级某项时，除写日志外，必须把对应验收条件从
   `docs/spec.md`、`docs/tasks.md` 移入「非目标/延期」并写明原因。
7. **本文档更新需用户确认**：同一种错误出现两次时，先记入 refactor-log 并提出规则建议，
   **经用户确认后单独提交 AGENTS 更新**，不要在功能任务里自作主张改本文档。

### 14. 规格文件

`docs/spec.md`、`docs/plan.md`、`docs/tasks.md`、`docs/contracts.md`（唯一契约源）。
新会话开始任务前先读这四份与本文档，不要依赖上一轮会话的记忆。

### 15. 非目标

- 不做多租户、用户注册登录、支付
- 不做花哨 UI；P6 只读展示，不在页面触发 Agent，不写「权限不足」状态（无权限体系）
- 不引入向量数据库
- 不做分布式部署、K8s
- 不接真实生产系统，全部合成数据并标注
- 不改 Chord / Durable / codemode / pi-env 的实现
- 不追求覆盖率数字，只保证关键路径有测试
- 不向上游提 PR、不改 CHANGELOG
- 不做「证据校验失败反馈给 Agent 重新取证」的回路

## User Override

If the user's instructions conflict with any rule in this document, ask for explicit confirmation before overriding. Only then execute their instructions.
