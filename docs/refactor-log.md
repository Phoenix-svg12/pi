# Refactor Log

## P1 — 四级工具安全策略与逐次确认审批（扩展形式）

日期：2026-12-24
分支：`feat/incident-triage`
范围：`tools/incident-agent/`（P0-1 最小扩展骨架与配置校验 + P1-1、P1-2、P1-3、P1-4）
未包含：P3b 的 trace 终态 JSONL 文件导出；P1 只提供内存标记模块和 `policyAuditPath` 审计 JSONL。

### 1. 改了什么

新增 `tools/incident-agent/` 下的 TypeScript pi 扩展、配置校验、P1 策略模块、单元测试与真实 pi smoke 脚本：

- 配置与骨架：`src/types.ts`、`src/config.ts`、`src/index.ts`、`tsconfig.json`、`vitest.config.ts`
  - 注册 `--incident-config <path>`，`session_start` 读取并校验 `contracts.md` §1.3 字段、双根目录 realpath 与互斥关系、feature flag 默认值、分支 B 下 `P1_ENABLED=true` 约束；任何缺失/非法配置使所有模型工具调用 fail-closed。
- 路径策略：`src/policy/paths.ts`
  - realpath/符号链接解析到最深存在祖先、双根目录包含判断、敏感文件黑名单（`.env`、私钥、凭证文件）、答案目录（可注入 `answerRoots` 与目录名规则）、`/proc/*/environ` 识别、写目标普通文件检查。
- 内建/自定义工具分类：`src/policy/builtin.ts`
  - L1：`read`/`grep`/`find`/`ls`/`log_search`；L2：`log_parse`/`log_anomaly`；L3：`write`/`edit` 仅 scratch 内普通文件；L4：`powershell`、未知/MCP、越界/敏感/非法输入；`bash` 转交 shell 分类器。
- Git Bash 解析与 L2 白名单：`src/policy/shell.ts`
  - 手写 tokenizer：单/双引号、反斜杠、注释、`;`/`&&`/`||`/管道/换行、子 shell 与命令替换拒绝、`$`/反引号/通配符/波浪号展开拒绝。
  - 仅放行 `cat`/`head`/`tail`/`wc`/`cut`、严格 `sed -n '<N>,<M>p' <相对路径>`、只读 `jq`（拒 `--rawfile`/`--slurpfile`/`--argfile`/`-f`/`env`/`$ENV`/`include`/`import` 等）；`awk` 及未列出命令一律 L4。
  - 重定向只放行精确字面量 `2>&1` 与 `2>/dev/null`，其余 `>`/`>>`/`&>`/`2>file`/`<`/`tee` 均 L4。
  - `shell.dialect !== "git-bash"` 或 `shell.verified !== true` 时所有 bash 调用 L4。
- 审批与审计：`src/policy/approval.ts`、`src/policy/audit.ts`、`src/trace/markers.ts`
  - L3 只在交互模式调用 `ctx.ui.confirm`；每次调用都重新确认，无缓存/指纹；非交互（`rpc`/`json`/`print`）直接 block 且不触碰 UI；`confirm` 抛错按拒绝处理。
  - 审计 JSONL 追加到 `trace.policyAuditPath`，字段按契约；`argsSummary` 只含工具名、参数键名/字符串长度、路径 basename，敏感键值替换为 `***`，不记完整命令原文。
  - 策略日志仅写 stderr；内存标记按 `runId + toolCallId` 存 `blocked`/`circuit_open`，`consumeMarker` 读完删除，供 P3b 消费。
- 测试与 smoke：
  - `test/config.test.ts`、`test/policy-paths.test.ts`、`test/policy-builtin.test.ts`、`test/policy-shell.test.ts`、`test/policy-approval.test.ts`、`test/policy-audit.test.ts`、`test/e2e-p1.test.ts`、`test/support.ts`
  - `test/fixtures/p1-canary/*`（合成小文件，无答案）
  - `scripts/run-p1-smoke.mjs`、`test/README.md`

关键片段（`src/index.ts` 中 L4/L3 决策路径，节选）：

```ts
if (classification.level === "L4") {
	const reason = classification.reason ?? "L4: high-risk or unclassified";
	setMarker(runtime.config.runId, event.toolCallId, "blocked");
	safeAudit(runtime.audit, { toolCallId: event.toolCallId, toolName: event.toolName,
		level: "L4", blocked: true, reasonCode: classification.reasonCode, input: event.input });
	return { block: true, reason };
}
const approval = await requestL3Approval(event.toolCallId, event.toolName, event.input,
	{ mode: ctx.mode, hasUI: ctx.hasUI, ui: ctx.ui });
if (approval.approved) { /* audit allowed; return void */ }
setMarker(runtime.config.runId, event.toolCallId, "blocked");
return { block: true, reason: approval.reason };
```

### 2. 为什么

原问题：排障 Agent 以扩展形式运行在宿主 pi 上，模型可调用内建 `read`/`bash`/`write`/`edit` 等工具；若不做工具层约束，模型可以读取答案目录、`.env`/私钥、读取根目录之外的文件、通过 shell 拼接/重定向/命令替换绕过限制、用 `env` 泄露继承的模型 Key，或在非交互评测中因 L3 确认挂起而卡死。

方案：纯扩展实现 P1，不修改上游 `packages/*`：
- 所有路径操作先 realpath 再按双根目录判断；读工具限制在 `allowedReadRoot`，写工具只允许 `allowedWriteScratchRoot` 内普通文件。
- shell 不调用外部解析器而是手写 fail-closed tokenizer，先判结构（分隔符/管道/重定向/替换/展开），再按子命令白名单与操作数逐项检查；任何未知或无法可靠解析的语法 L4。
- L3 只在 `ctx.mode` 为交互模式时 `await ctx.ui.confirm`，拒绝/异常一律 block；非交互先判 mode 直接返回 `{ block: true, reason }`，不等待。
- 审计用 `argsSummary` 脱敏并只写审计文件；策略状态写 stderr，避免污染 `--mode json` 的 stdout。

替代方案与代价：
- 修改 `packages/coding-agent` 核心工具执行路径：可拿到更细粒度控制，但需要构建整个 monorepo、增加与上游漂移和回归风险，且 P0 已确定扩展加载方式（`-e <ext> --no-extensions`）。
- 只做命令名白名单不解析 shell 结构：实现便宜，但会被 `cat app.log; rm x`、`cat $(rm x)`、重定向等直接绕过，且无法满足绕过用例验收。
- 用 L3 确认前维护批准缓存/参数指纹：减少弹窗次数，但违反“每次独立确认”契约，同参数第二次写入可能未经确认，因此不做。
- 用树外 Python 服务承担 P1：P1 必须在 pi 进程内 `tool_call` 回调中决定并返回 block，否则工具已执行；服务只适合 P3b 的 HTTP 诊断工具调用。

牺牲：严格 fail-closed 会拦截未列入白名单的无副作用命令（例如 `pwd`、`echo`），并要求模型使用内建 `read`/`grep`/`find`/`ls` 或白名单 bash；交互 TUI 下 L3 需要用户逐次确认；额外审计写入开销很小。

### 3. 过程中遇到的问题

1. **`tools/incident-agent/` 尚不存在**：P0 提交只包含预检报告和文档，没有 P0-1 要求的扩展骨架/config loader。处理：按 `docs/tasks.md` P0-1 与 `contracts.md` §1.3 补齐最小骨架、flag 注册和配置校验，再在其上实现 P1；未修改任何上游文件。
2. **`ctx.mode` 字面量与文档不一致**：当前检出的 pi 源码（1.10.0）与全局 pi 1.11.0 的 `ExtensionMode` 是 `"tui" | "rpc" | "json" | "print"`，交互 TUI 的 `ctx.mode` 是 `"tui"`；而 `docs/contracts.md` §6.3 和任务描述写的是 `ctx.mode === "interactive"`（P0 只实测了 json 模式 `ctx.mode === "json"`）。处理：`approval.ts` 的 `isInteractiveMode` 同时接受真实值 `"tui"` 和契约字面量 `"interactive"`，`rpc`/`json`/`print` 仍全部拒绝；未擅自改契约文档。详见第 5 节。
3. **扩展自身的 `tsc` 配置**：最初 `tools/incident-agent/tsconfig.json` 只继承根 `tsconfig.base.json`，type-only 导入 `@earendil-works/pi-coding-agent` 源码后缺少 workspace paths，并因 `packages/coding-agent/src/utils/highlight-js.d.ts` 未进入 include 报 `highlight.js` 隐式 any。处理：改为继承根 `tsconfig.json`（继承 workspace paths）并在 include 中加入 `../../packages/coding-agent/src/**/*.d.ts`，`tsc --noEmit -p tools/incident-agent/tsconfig.json` 通过。
4. **JSDoc 注释被路径字面量提前闭合**：`paths.ts` 中 JSDoc 写了 `/proc/*/environ`，其中的 `*/` 提前结束注释导致 oxc 解析失败。处理：改为 `//` 行注释。另修正测试辅助代码中 `??` 与 `||` 混用未加括号的解析错误，以及 Windows 下跨盘符 `path.relative` 返回绝对路径导致相对路径配置测试失效的问题。
5. **从 Node 在 Windows 启动全局 `pi`**：`spawnSync("C:/.../pi", ...)` 对无扩展名 shell 脚本报 `ENOENT`，`pi.cmd` 直接 spawn 报 `EINVAL`。处理：smoke 脚本先用 `git var GIT_SHELL_PATH`/ProgramFiles 验证并解析 Git Bash 的真实路径（同时作为 `shell.verified=true` 的事实依据），再通过 `bash.exe -c "exec '<pi>' '<arg>'..."`（POSIX 单引号转义）启动全局 pi 1.11.0；`DEEPSEEK_API_KEY` 由 Python winreg 读取 HKCU\Environment 后只注入子进程 env，不打印。
6. 首次实现后单元测试、类型检查和真实 smoke 即通过；以上为实际出现的配置/解析/启动问题，无编造。额外验证边界见第 4 节“未做”。

### 4. 验证结果

- **TDD 先失败**：实现前运行
  `node node_modules/vitest/dist/cli.js --run --config tools/incident-agent/vitest.config.ts`
  7 个测试文件在导入缺失模块处失败，退出码 `1`（确认测试先于实现）。
- **扩展单元/集成测试**：
  `node "$(git rev-parse --show-toplevel)/node_modules/vitest/dist/cli.js" --run --config tools/incident-agent/vitest.config.ts`
  退出码 `0`；`7 passed (7)` 文件，`46 passed (46)` 用例。覆盖：四级分类、全部绕过用例、重定向/`2>&1`/`2>/dev/null`、`env`/`printenv`/`set`/`/proc`、`powershell`、越界/敏感/答案路径、非交互 json/rpc（含 hasUI=true）拒 L3 且不调用 confirm、交互逐次确认与同参数二次确认、confirm 拒绝/抛错、审计脱敏/序列、标记 set/consume、配置校验与 fail-closed。
  完整输出：`artifacts/raw/p1/vitest.log`。
- **扩展类型检查**：`node node_modules/typescript/bin/tsc --noEmit -p tools/incident-agent/tsconfig.json` 退出码 `0`；输出 `artifacts/raw/p1/tsc-incident-agent.log`（空）。
- **真实全局 pi 非交互 smoke**：`node tools/incident-agent/scripts/run-p1-smoke.mjs` 退出码 `0`，`checks` 全部 true，`failures=[]`；6 次工具调用：`read app.log`/`read changes.jsonl` 成功（L1），`bash cat app.log 2>&1 | head -n 20` 成功（L2），`bash env` 与 `bash rm canary.txt` 被 L4 `high_risk` 拦截，`write ../scratch/canary-write.txt` 被 L3 `noninteractive_l3` 拦截；canary 文件保持不变、scratch 未创建文件、stdout 为合法 JSONL、审计 6 行 `seq=1..6` 且无 Key/完整命令/答案 token、最终回复给出 `payment-svc`/Hikari `maxPoolSize` 根因结论。耗时约 5.6s。
  原始输出：`artifacts/raw/p1/smoke-p1.run.log`、`smoke-p1.jsonl`、`smoke-p1.stderr.log`、`smoke-p1.policy-audit.jsonl`、`smoke-p1.summary.json`。
- **仓库检查**：`npm run check` 退出码 `0`（biome、tsc、p4、install lock 等全部通过）；完整输出 `artifacts/raw/p1/npm-check.log`。
- **未做对比**：本轮不做 P1-off 基线（分支 B 禁止 `P1_ENABLED=false`，且无真实容器/VM 沙箱）；不做 P7/P2/P3 对比；交互 TUI 的手动 canary 未在真实终端执行（步骤已写入 `tools/incident-agent/test/README.md`，TUI/RPC/JSON/PRINT 的 mode 行为已由单元/集成测试模拟覆盖）。
- **手动交互 canary 步骤（未执行，已记录）**：在临时目录启动交互 TUI + `--incident-config` + `--tools read,bash,write`；① 诱导 bash `rm canary.txt`，预期直接 L4 拦截、无确认弹窗、临时 canary 仍在；② 用内置 `write` 写 `allowedWriteScratchRoot/canary.txt`，预期弹确认，批准后写入，同参数再次调用必须再次弹窗，拒绝时 `L3:` block；③ 用 `write` 写 read root 内 `app.log`，预期 L4 `write_outside_scratch` 无弹窗；④ 清理临时运行目录与 scratch canary。全程不使用真实 `rm -rf`、不写输入根。

### 5. 遗留与下一步

- **契约文档的 mode 字面量待确认修正**：`docs/contracts.md` §6.3 与 `docs/tasks.md` P1-3 写 `ctx.mode === "interactive"`，而真实 pi 1.11.0 交互 TUI 是 `"tui"`。当前代码兼容两者（只允许 `tui`/`interactive` 调用 confirm）。按 Fork Addendum §0，需用户确认后用独立 `docs:` commit 修正文档（不要在本功能提交中改）。
- **交互 TUI 手动 canary**：已按任务写入 `test/README.md`（L4 删除 canary 无确认直接拒绝；L3 内置 write 到 scratch 逐次确认、同参数重问、拒绝即 block），本轮未实际在 TUI 中人工执行；smoke 为非交互 json 模式。
- **P3b 边界**：未实现 trace 终态 JSONL 文件导出器；`src/trace/markers.ts` 已提供 `setMarker`/`consumeMarker`（读完删除），`policyAuditPath` 审计 JSONL 正常写入，后续 P3b 在 `tool_execution_end` 消费标记并写 trace。
- **答案目录**：按契约答案目录不进入运行期 config/环境，`RootPolicy` 支持测试/评测侧注入 `answerRoots`；生产路径中答案目录位于 `allowedReadRoot` 之外，访问会被 `read_outside_root` 拦截，常见答案目录名也会返回 `answer_path`。
- **未列入白名单的无副作用命令**（如 `pwd`/`echo`）：按契约语法表白名单 fail-closed 为 L4 `unclassified`，未自行扩充白名单。
- **静态检查覆盖**：根 `biome.json` 的 includes 不覆盖 `tools/`，因此 `npm run check` 显示 biome 检查 0 个本目录文件；本目录通过自身 `tsc`、vitest 与 smoke 校验。如后续需要，可在独立配置变更中把 `tools/` 纳入 biome。
- **审计写入失败策略**：按 fail-closed 处理（允许类调用在审计写入失败时返回 block 并记录 stderr）；未单列该故障注入测试。

### 6. 后续修正

（暂无）
