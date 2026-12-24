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

## P3a — Python 诊断服务（FastAPI + SQLite）

日期：2026-12-24
分支：`feat/incident-triage`
范围：`tools/diag_service/`（P3a-1、P3a-2、P3a-3）
未包含：P3b 扩展端工具接入、HTTP 重试/超时/熔断与 trace 导出；P2 `/report/verify`；P8 任务存储与 HTTP 适配器。

### 1. 改了什么

新增 `tools/diag_service/` 下的 FastAPI + SQLite 诊断服务、固定依赖与 pytest 测试：

- 配置与请求模型：`app/config.py`、`app/models.py`
  - 从运行期 runtime-config JSON 读取静态 `allowedReadRoot`（兼容 `allowedRoot`）、`diagnostic.caseToken`、`diagnostic.parseDbPath`、`tasks.dbPath`、feature flags、超时/重试/熔断配置；拒绝相对根目录、非目录根目录、缺失 token/DB 路径；错误信息不回显 token。
  - `DiagnosticRequest` 声明 `caseToken/path/runId/idempotencyKey` 四个必填字符串，`extra="forbid"`，空字符串和错误类型均触发校验失败。
- 鉴权、错误映射与入口：`app/auth.py`、`app/errors.py`、`app/main.py`、`app/__init__.py`
  - `AuthFirstRoute` 在 FastAPI 解析/校验 body 前读取原始 JSON 的 `caseToken`，缺失/错误/非字符串/畸形 JSON 一律 `401 + 4003`，且顺序先于其他字段错误；`hmac.compare_digest` 常量时间比较。
  - 注册 `RequestValidationError` 处理器，将 FastAPI 默认 422 转为 `400 + 4001`；`ApiError` 映射契约错误码；未预期异常返回 `500 + 5000` 安全消息。
  - `GET /health` 固定 `200 {"status":"ok","schemaVersion":1}`；uvicorn 入口强制绑定 `127.0.0.1`，支持 `--config` 与可选 `--port`；`create_app` 接受 config 对象或路径。
  - 请求日志只记 `request_id`、方法、URL 路径、HTTP 状态、业务码、耗时；关闭 uvicorn access log，不记请求体、用户 `path` 输入或 `caseToken`。
- 路径与流式读取：`app/source.py`
  - 只接受相对逻辑路径；拒绝空路径、NUL、POSIX/Windows 绝对路径、盘符、`..` 与空段；`resolve(strict=True)` 后按 normcase 公共前缀校验在 `allowedRoot` 内，拒绝符号链接逃逸、目录、缺失文件与敏感文件名（`.env*`、`id_rsa*`、`*.pem/*.key`、凭证文件）。
  - `iter_normalized_lines` 使用文本流逐行读取，`newline=None` 统一 CRLF/CR 为 LF；`snippetHash` 对去除终止换行后的规范化行文本做 UTF-8 SHA-256；`excerpt` 截断至 240 Unicode 码点。
- 解析、异常检测与端点：`app/diag.py`、`app/db.py`
  - 识别 `app.log`/`*.log`、`metrics.jsonl`、`changes.jsonl`（未知扩展名嗅探首条 JSON 键）；流式单遍解析并构造 `log`/`metric`/`change` 三类 `EvidenceRef`（locator 严格按契约：`log {line}`、`metric {line,metric,labels,ts}`、`change {line,commit}`）。
  - 确定性启发式异常检测（无硬编码答案）：日志按级别与 120 秒间隔聚簇为 `log_error_cluster`/`log_warn_cluster`；指标按同 series 相邻样本相对变化 ≥ max(0.1, 50%) 标记 `metric_shift`；变更记录按通用运维风险关键词标记 `change_risk`；每异常 EvidenceRef 上限 50，顶层 `evidenceRefs` 去重汇总。无异常返回 `200 found=false anomalies=[] evidenceRefs=[]`。
  - `/parse` 在 `BEGIN IMMEDIATE` 事务内按 `(caseToken, idempotencyKey)` 校验请求哈希：同键同体返回首次响应（不重复写），同键异体 `409 + 4009`；按 `(runId, caseToken, canonicalPath, optionsHash)` 做业务去重，`optionsHash=SHA-256("{}")`；解析记录逐行写入 `parsed_records`，批次与幂等响应写入 `parse_batches`/`parse_idempotency`。
  - `/anomaly` 复用相同鉴权/校验/路径解析与流式扫描，不访问 SQLite、不写幂等状态、不对幂等键复用报冲突。
- 测试与依赖：`tests/conftest.py`、`tests/test_auth_errors.py`、`tests/test_parse.py`、`tests/test_anomaly.py`、`tests/test_contract.py`、`requirements.txt`
  - 测试启动真实 uvicorn 子进程（临时 loopback 随机端口、临时配置/DB/日志，stdlib `urllib`，fixture 结束按 PID terminate/kill 并清理临时目录）。
  - 覆盖健康检查、401+4003 鉴权优先、400+4001 的 extra/类型/缺字段/空串、畸形 JSON、日志脱敏、三种格式 EvidenceRef 行/哈希/locator、CRLF/CR 归一化、无异常 200、幂等重放/业务去重/同键异体 409+4009、双案例同库 token 隔离、双根目录配置隔离、路径穿越/绝对路径/符号链接/敏感文件拒绝、12 万行大文件流式内存上限与 HTTP 中大字流式写入、`/anomaly` 只读与重复键不冲突。
  - `requirements.txt` 固定为 `.venv` 已装版本：`fastapi==0.168.4`、`uvicorn==0.58.0`、`pydantic==2.14.4`、`pytest==9.2.0`。

关键片段（`app/auth.py` 的鉴权优先路由与 `app/errors.py` 的校验错误映射，节选）：

```python
class AuthFirstRoute(APIRoute):
    def get_route_handler(self):
        original_route_handler = super().get_route_handler()

        async def auth_first_handler(request: Request) -> Response:
            body = await request.body()
            config = request.app.state.config
            if not token_matches(extract_case_token(body), config.case_token):
                request.state.error_code = 4003
                return error_response(401, 4003, "invalid caseToken")
            return await original_route_handler(request)

        return auth_first_handler


async def request_validation_handler(request, exc):
    request.state.error_code = 4001
    return error_response(400, 4001, "request validation failed")
```

### 2. 为什么

原问题：P3b 的诊断工具要让模型只传 `{ path }`，由封装层注入 `caseToken/runId/idempotencyKey`。服务必须在自己的边界内完成鉴权、请求体严格校验、`allowedRoot` 路径收口、按行解析与证据定位、幂等/业务去重，否则模型可传任意 root、路径穿越读取宿主文件，或重复调用导致重复解析记录；同时错误码必须严格区分 400/401/409，否则扩展端的重试与失败分类会错判。

方案：
- 静态单案例配置（每实例一个根目录与一个 `caseToken`），不提供动态管理端点，符合 `contracts.md` §1.2 的部署拓扑；路径经 realpath 后做根目录包含检查。
- 鉴权在 FastAPI 反序列化前用自定义 `APIRoute` 读取原始 JSON 先判 `caseToken`，保证“错误 token 即使其他字段非法也返回 401+4003”；之后 body 仍交给 Pydantic `extra="forbid"` 校验，校验失败统一由 `RequestValidationError` 处理器转 400+4001。
- `/parse` 用 SQLite 事务保存解析记录、业务批与幂等首响应；请求哈希用规范化 JSON（排序键、无多余空白），业务去重键包含 `runId/caseToken/canonicalPath/optionsHash`，保证崩溃恢复后新 `toolCallId` 不重复落库且案例隔离。
- 文件读取逐行流式处理，解析记录在单遍扫描中逐行插入；不把整文件或全部记录载入内存，异常检测只用流式聚合状态与受限证据列表。

替代方案与代价：
- 直接用 FastAPI 默认 body 校验：Pydantic 校验发生在 handler 之前，错误 token 配非法字段会先得到 4001 而不是契约要求的 401+4003；且默认返回 422，需要自定义处理器与鉴权顺序控制。
- 用内存 dict 保存幂等/解析记录：实现简单，但服务重启或崩溃恢复后丢失去重状态，违反 `/parse` SQLite 持久化要求。
- 每次 `/parse` 都重新解析并插入记录，只靠 `idempotencyKey` 去重：新 `toolCallId`（崩溃恢复）会重复写入，缺少业务去重键。
- 一次 `read_text()` 读取整文件再切行：小样例可行，但大日志会按文件大小占用内存；流式逐行读取把内存限制在单行规模，代价是单行长度仍受行边界约束。
- 异常检测用规则/统计启发式而非针对 fixtures 写死答案：可泛化到合成新案例，但可能漏报渐变漂移或产生误报（例如指标相对阈值对某些低基数序列较敏感），且不代表语义根因。

牺牲：`allowedRoot` 内敏感文件（`.env`、私钥、凭证文件）在诊断服务侧也一律拒绝；服务单实例只服务一个根与 token（多案例需多实例/多配置，与契约一致）；异常检测仅为确定性辅助信号，不替代模型分析。

### 3. 过程中遇到的问题

1. **鉴权与 FastAPI 校验顺序冲突**：若直接把 body 交给 FastAPI/Pydantic 模型，错误的 `caseToken` 搭配缺失字段或额外 `root` 会先触发 `RequestValidationError`，返回 `400+4001`，与契约“Auth is checked before body semantics: wrong/missing caseToken returns 401+4003 even if other fields are invalid”冲突。处理：在 `AuthFirstRoute` 中先读取原始 body 解析 `caseToken` 并做常量时间比较，失败直接返回 `401+4003`；通过后再执行原 FastAPI handler，使正确 token 下的非法字段仍走 Pydantic 并由 `RequestValidationError` 处理器转为 `400+4001`。畸形 JSON/非对象 body 无法提取 token，按 auth-first 返回 `401+4003`。
2. **TDD 首次运行失败原因**：实现前运行 pytest 全部因 `No module named app.main` 失败（2 failed, 23 errors），确认测试先于实现。首次实现后仅 1 个测试失败：大文件测试断言 `parsed_records == 146 + 5000`，但每个测试使用独立临时 DB，实际应为 `5000`；修正测试期望后通过，实现代码无需变更。
3. **CRLF/CR 归一化与流式读取**：契约要求 UTF-8、CRLF/CR 归一化为 LF、按 LF 切行并排除终止换行做哈希。采用 `TextIOWrapper(newline=None)` 逐行流式迭代，一次处理 `\r\n`、单独 `\r` 和文件末尾无换行三种情况；测试用 CRLF + CR 混合文件逐行核对 `snippetHash` 与无 `\r` 的 `excerpt`。大文件测试同时 monkeypatch `Path.read_text/read_bytes` 禁止整读并用 `tracemalloc` 验证峰值显著低于文件大小。
4. **Windows 符号链接逃逸测试**：先在当前环境确认 `os.symlink` 可用，测试在根内创建指向根外文件的符号链接，服务按 realpath 解析后判定越界返回 `400+4001`；测试对无符号链接权限环境做了跳过该子用例的兼容分支。
5. 除上述顺序设计与测试期望问题外，其余契约行为一次通过；无编造问题。

### 4. 验证结果

- **TDD 先失败**：实现前运行 `.venv/Scripts/python.exe -m pytest tools/diag_service/tests -q`，服务启动失败 `No module named app.main`，`2 failed, 23 errors`，退出码非 0；日志 `artifacts/raw/p3a/pytest-initial.log`。
- **pytest 全量**：`.venv/Scripts/python.exe -m pytest tools/diag_service/tests -q` 退出码 `0`，`26 passed in 32.87s`；完整输出 `artifacts/raw/p3a/pytest.log`。覆盖上述鉴权/校验/错误码/三种格式解析/幂等与业务去重/案例隔离/多根隔离/路径越界/大文件流式/anomaly 只读与契约形状。
- **真实 fixtures 端到端验证**（临时配置映射测试 `caseToken` 指向 `fixtures/incidents/case-01/`，后台启动 uvicorn 记 PID 与健康检查轮询，结束时 terminate 并确认端口关闭）：
  - `GET /health` → `200 {"status":"ok","schemaVersion":1}`。
  - `POST /parse {"path":"app.log",...}` → `200`，`format="log"`，`totalLines=146`，`recordCount=146`，`anomalies=2`，`evidenceRefs=55`，首条异常摘要 `ERROR log cluster: 25 lines; sample: [payment-svc] HikariPool-1 Connection is not available, request timed out after 30012ms (POOL_EXHAUSTED)`，首条 ref 行号 `line=92` 且哈希为源行 SHA-256。
  - `POST /parse {"path":"metrics.jsonl",...}` → `200`，`format="metric"`，`totalLines=45`，`recordCount=45`，`anomalies=3`，`evidenceRefs=6`。
  - `POST /parse {"path":"changes.jsonl",...}` → `200`，`format="change"`，`totalLines=2`，`recordCount=2`，`anomalies=1`，`evidenceRefs=1`，异常摘要指向 `config: lower Hikari maxPoolSize from 50 to 5...`。
  - `POST /anomaly {"path":"app.log",...}` → `200`，`found=true`，`anomalies=2`，`evidenceRefs=55`。
  - 错误 token → `401 {"error":{"code":4003,...}}`；额外 `root` 字段 → `400 {"error":{"code":4001,...}}`。
  - 服务日志 7 行仅含 `request_id/method/path/status/code/duration_ms`，不含测试 `caseToken` 与用户输入 `app.log`；临时 DB/日志位于忽略目录 `artifacts/tmp/p3a`。
  - 原始输出：`artifacts/raw/p3a/e2e-summary.json`、`e2e-parse-app.log.json`、`e2e-parse-metrics.jsonl.json`、`e2e-parse-changes.jsonl.json`、`e2e-anomaly-app.log.json`、`e2e-service.log`、`e2e-console.log`。
- **仓库检查**：`npm run check` 退出码 `0`（biome、tsc、p4、install lock、pinned deps 等全部通过）；完整输出 `artifacts/raw/p3a/npm-check.log`。
- **未做对比**：本轮不做性能/吞吐对比、不对比不同异常检测算法；P3b 的跨语言重试/超时/熔断、P2 证据校验与 P8 任务门禁尚未实现，未做相关端到端验证。

### 5. 遗留与下一步

- **P3b 待接入**：扩展端 `log_parse`/`log_anomaly` 工具、HTTP 客户端重试矩阵、每次尝试新建 timeout signal、熔断与终端 trace 导出留给 P3b；本服务端点与错误码已按契约供其调用。
- **P2/P8 占位**：`app/config.py` 已解析 feature flags 与 `tasks.dbPath`，但 `app/evidence.py`、`app/api_report.py`、`app/tasks.py`、`app/api_tasks.py` 尚未实现；`tasks.dbPath` 当前只保存于配置，不创建任务表。
- **异常检测是启发式**：日志按级别/时间间隔聚簇、指标按相邻样本相对阈值、变更按通用关键词，均为确定性辅助信号；例如 `case-big` 的堆使用量缓慢上升未超过单步相对阈值，但 OOM 日志聚簇仍可被检出。未做误报率/漏报率评测。
- **流式内存边界**：内存上限受单行长度约束；如果输入包含超长单行（例如无换行的巨型 JSON），仍需整行载入后处理，这是按行解析契约的内在限制。
- **多根目录与 token**：按 `contracts.md` §1.2 每个服务实例静态绑定一个 `allowedReadRoot` 与唯一 `caseToken`；测试用两个实例（含共享 DB 场景）验证不同根/不同 token 的隔离与拒绝其他根路径，不提供运行期动态切换。
- **错误边界测试**：`500+5000` 安全错误处理器与请求日志异常分支已实现，但未注入故障做专门测试；404/其他 HTTP 错误未改写为业务码（契约未定义）。
- **配置兼容**：服务以契约 runtime-config 字段（`allowedReadRoot`、`diagnostic.*`、`tasks.dbPath`、`features.*`）为主，同时兼容顶层简写 `allowedRoot/caseToken/parseDbPath/taskDbPath` 以便测试与未来 wrapper 复用；`diagnostic.baseUrl` 若存在必须为 `http://127.0.0.1:<port>`。
- **静态检查覆盖**：根 `npm run check` 通过，但根 `biome.json` 不覆盖 `tools/` 下 Python 文件；Python 侧通过 pytest 与本服务目录自检。

### 6. 后续修正

（暂无）

## P3b — pi 侧诊断工具接入、失败兜底/熔断与终态事件导出

日期：2026-12-24
分支：`feat/incident-triage`
范围：`tools/incident-agent/`（P3b-1、P3b-2、P3b-3）。未修改 P3a Python 服务代码；未改 P1 策略规则；`src/trace/markers.ts` 直接复用已有 `setMarker`/`consumeMarker`，无需改动。

### 1. 改了什么

- 诊断 HTTP 客户端与熔断：`tools/incident-agent/src/service/client.ts`（新增）
  - 按字段显式构造四字段 wire body `{caseToken, path, runId, idempotencyKey}`，丢弃调用方对象上的未声明字段；`idempotencyKey` 可缺省以覆盖无键重试矩阵分支（工具调用始终带 `runId + ":" + toolCallId`）。
  - 单次尝试超时信号每次重建 `AbortController` + 计时器，并与外部 `AbortSignal` 手动合并（任一触发即中止、finally 清理监听与计时器）；每次尝试单独计数 `timeoutAttempts`。
  - 重试矩阵：`conn_refused`/连接失败（含 `ECONNRESET`/`EPIPE`）最多重试 1 次；带幂等键的 timeout 与 HTTP 5xx 最多重试 1 次；无键 timeout/5xx 只发 1 次并标 `uncertain`；400→`param`、401→`auth`、409/其他→`contract`、非法 JSON/响应结构不符→`invalid_json`、外部 abort→`contract`，这些均不重试；总尝试数硬上限 2（`P3_RETRY_ENABLED=false` 时为 1）。
  - TS 侧校验 `/parse` 与 `/anomaly` 响应结构及 `EvidenceRef`（`kind`、`source`、locator 字段、64 位小写 `snippetHash`、`excerpt`），非法响应不抛进程异常，降级为结构化失败。
  - 熔断器按客户端实例（对应本次运行的 `baseUrl`）维护 `closed/half_open/open`；只把终态 `conn_refused`/`timeout`/5xx 计入连续失败，鉴权/参数/契约/非法 JSON 不计入；达到阈值在窗口内打开，冷却后单个半开探针成功关闭、失败重新打开；`P3_CIRCUIT_BREAKER_ENABLED=false` 恒为 closed。
- 诊断工具注册：`tools/incident-agent/src/tools/diagnostic.ts`（新增）
  - 注册 `log_parse`（`/parse`）与 `log_anomaly`（`/anomaly`），模型可见 TypeBox schema 仅为 `{ path: string }` 且 `additionalProperties: false`；`execute` 显式从 runtime 取 `caseToken`、`runId` 并构造 `idempotencyKey = runId + ":" + toolCallId`，不使用 `...params`。
  - 返回 `{ content, details, isError }`：成功时 `details` 为契约 §4 形状并携带 P3a 的 `evidenceRefs` 与服务状态，文本含异常与结构化 JSON；失败时 `details.evidenceRefs=[]`，文本给出 `status/errorKind/uncertain/timeoutAttempts/circuitState`，预算耗尽时提示 `uncertain`（事件 `status` 绝不写 `uncertain`）。
  - 本地熔断打开时工具内直接返回 `circuit_open`（不发 HTTP）并通过 `setMarker(runId, toolCallId, "circuit_open")` 通知终态导出器。
- 单写入者终态事件导出：`tools/incident-agent/src/trace/terminal.ts`（新增）
  - 在 `tool_execution_end` 单出口写出每 run 一份 JSONL；`seq` 从 1 严格递增；`startTs` 为 epoch 毫秒整数；`durationMs` 在事件无该属性时写 `null`（不补 0）；`argsHash` 为递归排序键的 canonical JSON SHA-256；`argsSummary` 复用 P1 `buildArgsSummary` 脱敏（仅工具名、参数键名与长度、路径 basename，敏感键值 `***`，不含完整命令、`caseToken` 或 Key）。
  - 消费 P1/熔断 marker：`blocked` → `blocked/none`、`circuit_open` → `circuit_open/none`；诊断工具从 `details.service` 映射 `ok`、`timeout/timeout`、`error/<errorKind>`、`circuit_open`；非诊断工具失败按契约归为 `error/contract`；完整输出契约 §5.2 的 15 个字段并保证 `status/errorKind` 组合合法。
- 扩展接线：`tools/incident-agent/src/index.ts`、`src/types.ts`
  - `session_start` 创建诊断客户端与终态导出器并捕获 `sessionId`；工厂注册两个诊断工具；注册 `tool_execution_start/end` 记录起止并写 trace；P1 `tool_call` 与审计逻辑保持不变。
  - `types.ts` 增加 `EvidenceRef`、`Anomaly`、`DiagnosticPayload`、`DiagnosticToolDetails`、`DiagnosticRequestBody` 等契约类型。
- 测试与文档/脚本：
  - `tools/incident-agent/test/service-client.test.ts`（24 个用例：重试矩阵、无键路径、每次尝试新 timeout 信号、外部 abort、响应校验、熔断累计/半开/窗口/禁用/不计入错误）
  - `tools/incident-agent/test/diagnostic-tools.test.ts`（10 个用例：schema、字段注入、成功/失败/details、熔断 marker、非法 JSON、无效 runtime、外部 abort）
  - `tools/incident-agent/test/trace-terminal.test.ts`（10 个用例：字段/哈希/脱敏/seq/完成序、P1 block 与 circuit_open marker、终态映射、扩展事件接线四类场景）
  - `tools/incident-agent/test/integration-service.test.ts`（启动真实 P3a uvicorn 子进程：工具执行、evidenceRefs、trace 两条记录、停服后 `conn_refused` 结构化结果与清理）
  - `tools/incident-agent/test/diagnostic-support.ts`（本地临时 HTTP 故障注入服务与契约响应夹具）
  - `tools/incident-agent/scripts/run-p3b-smoke.mjs`（真实全局 pi + 后台 P3a 服务非交互 smoke）
  - `tools/incident-agent/test/README.md`、`tools/incident-agent/test/e2e-p1.test.ts`（仅给 P1 测试假 pi 增加 `registerTool() {}` 空实现，P1 断言未改）

关键片段（工具显式构造 body 与终态导出器消费/分类，节选）：

```ts
const body: DiagnosticRequestBody = {
  caseToken: runtime.caseToken,
  path: params.path,
  runId: runtime.runId,
  idempotencyKey: `${runtime.runId}:${toolCallId}`,
};
const outcome = await runtime.client.send(definition.endpoint, body, signal ? { signal } : undefined);
if (outcome.kind === "ok") return successResult(definition.tool, outcome.payload, outcome.service);
if (outcome.service.status === "circuit_open") setMarker(runtime.runId, toolCallId, "circuit_open");
return failureResult(definition.tool, params.path, outcome.service, outcome.message);
```

```ts
const marker = consumeMarker(config.runId, info.toolCallId);
const classification = classifyCall(marker, info.toolName, info.result, info.isError);
const durationMs =
  typeof info.durationMs === "number" && Number.isFinite(info.durationMs) && info.durationMs >= 0
    ? info.durationMs
    : null;
const record: TerminalEventRecord = {
  seq: nextSeq, runId: config.runId, caseId: config.caseId, sessionId: context.sessionId,
  toolCallId: info.toolCallId, toolName: info.toolName,
  argsHash: sha256Hex(canonicalJson(args)), argsSummary: buildArgsSummary(info.toolName, args),
  startTs, durationMs, status: classification.status, errorKind: classification.errorKind,
  circuitState: classification.circuitState, evidenceRefs: classification.evidenceRefs,
  timeoutAttempts: classification.timeoutAttempts,
};
```

### 2. 为什么

原问题：模型只能看到并填写 `{ path }`，`caseToken`/`runId`/`idempotencyKey` 必须由封装层注入，否则 token 会进入 prompt、schema 或 trace；P3a 的 `/parse` 有副作用且存在超时/5xx/拒连/鉴权/幂等冲突等不同终态，需要按契约区分可重试与不可重试，并在连续故障时用本地熔断止损；同时 T2 需要每次工具调用恰好一条、`seq` 单调、字段完整的终态 JSONL，且 P1 拦截（不触发 `tool_result`、`execute` 不运行）或本地熔断拒绝时也不能漏记。

方案：
- 工具层与 HTTP 客户端分离：工具只构造显式四字段 body 并解析 `details`；客户端集中处理重试矩阵、每次尝试新 timeout 信号与外部 abort 合并、响应结构校验、熔断状态机，两工具共享同一客户端实例（同一 `baseUrl` 共享熔断）。
- 熔断按“调用终态”计数：单次调用最多 2 次尝试，因此阈值 3 必须跨调用累计；半开只放行一个探针，探针成功关闭、失败重新打开；鉴权/参数/契约错误视为服务可达，不计失败并重置连续失败序列。
- 终态导出挂在 `tool_execution_end` 单一出口；P1/熔断拦截只在内存 marker 记录，由 `consumeMarker` 在 end 时消费并分类，保证一次调用一条记录且 `blocked`/`circuit_open` 的 `durationMs` 为 `null`。

替代方案与代价：
- 在每个工具内各自实现重试与熔断：代码重复且 `log_parse`/`log_anomaly` 会各自维护熔断状态，违背“每服务实例一个熔断器”；集中到客户端后需额外 `client.send` 抽象。
- 用 `AbortSignal.timeout` 直接合并外部信号：无法区分“超时”与“外部取消”以套用不同不重试/终态规则；改为每次尝试独立 `AbortController` + 计时器并清理监听，代码略多但分类确定。
- 在 `tool_call` 阶段直接写 trace 或拦截时写 trace：P1 block 时 `tool_result` 不触发、事件出口不唯一，会重复或漏记；保持 interceptors 只写 marker，单出口写文件，代价是 marker 必须在内存存活到 end。
- 无键请求不重放：契约矩阵要求无幂等键的 timeout/5xx 只发一次并提示 uncertain；客户端保留可选 `idempotencyKey` 以表达该分支，生产工具始终注入幂等键。牺牲：无键路径属于内部/单测路径，服务端会因缺字段拒绝它（不用于生产工具）。

牺牲：
- 熔断状态为进程内、按客户端实例维护；跨进程/多客户端不共享（当前每 run 一个服务实例与一个客户端）。
- 诊断工具 `content` 暂不做 P7 截断，`/parse` 的 55 条 `evidenceRefs` 与异常 JSON 会完整进入上下文，体积控制留待 P7。
- 终态写入使用同步 `appendFileSync` 单写入者；磁盘写入失败时仅记录 stderr，不阻断工具执行（marker 已被消费）。

### 3. 过程中遇到的问题

1. **TDD 首次运行失败（预期）**：实现前运行 `service-client.test.ts`、`diagnostic-tools.test.ts`、`trace-terminal.test.ts`，3 个 suite 均因 `Cannot find module '../src/service/client.ts' / '../src/tools/diagnostic.ts' / '../src/trace/terminal.ts'` 失败（`Tests no tests`），确认测试先于实现。实现后首轮 41/44 通过，3 个失败均为测试期望问题而非实现缺陷：
   - schema 测试对整段 JSON 字符串断言不含 `"root"`，但描述文本合法包含 "read root"；改为断言 `properties` 仅含 `path`、`additionalProperties=false`，并只对键名断言不含 `"caseToken"`/`"runId"`/`"idempotencyKey"`/`"root"`。
   - 终态映射表驱动的 `contract` 样例只写了 `{status:"error",errorKind:"contract",uncertain:true}`，漏了 `circuitState:"open"`，导致期望与默认 `closed` 不一致；补上样例字段。
   - 扩展接线测试期望 HTTP 请求数为 2，实际为 3（首个成功 `log_parse` 1 次 + 失败调用 2 次尝试）；修正期望为 3，后续本地熔断拒绝不再发请求。
2. **停服后连接错误实测为 ECONNRESET 而非 ECONNREFUSED**：真实服务集成测试中，停止 uvicorn 后用同一 Node 进程发请求，客户端收到 `TypeError: fetch failed`，cause 为 `Error: write ECONNRESET`（undici 复用 Windows 上的 keep-alive 连接写到已退出进程），按原分类落到 `error/contract` 且不重试，与“服务下线返回 conn_refused 结构化结果”不符。用临时诊断脚本打印错误链定位后，将 `ECONNRESET`/`EPIPE` 并入连接失败码集合，触发至多 1 次重试（第二次建立新连接得到 `ECONNREFUSED`，预算耗尽后终态 `error/conn_refused`、`uncertain=true`）。说明：严格说 reset 不等于“确定未到达”，但对带幂等键的 `/parse` 重放安全，此处按连接级失败归类并记录该取舍。
3. **测试清理等待 5 秒**：集成测试停服后断言 `child.exitCode !== null` 失败，因为 `SIGTERM` 终止时 `exitCode` 为 `null` 而 `signalCode` 为 `SIGTERM`；且 `stopChild` 仅看 `exitCode` 导致 afterEach 重复等待 5 秒超时。修正为同时检查 `exitCode` 与 `signalCode` 后测试耗时从约 5.8s 降到约 0.8s。
4. **扩展 tsc 报错**：`trace-terminal.test.ts` 直接把 `ExtensionContext` 传给工具 `execute` 的 `ExtensionToolContext` 参数，缺 `tools`/`executeTool`；测试内显式类型断言修正，扩展 `tsc --noEmit` 通过。
5. **P1 测试假 pi 缺 `registerTool`**：扩展工厂现在会注册两个诊断工具，P1 的 `e2e-p1.test.ts` 假 `pi` 对象只有 `registerFlag/getFlag/on`，调用会抛 `pi.registerTool is not a function`。仅在 P1 测试假 pi 中增加 `registerTool() {}` 空实现，不改 P1 断言；P1 46 个测试继续通过。
6. 除上述问题外，其余契约行为一次通过；无编造问题。

### 4. 验证结果

- **TDD 先失败**：实现前运行新测试 3 个 suite 均失败（`Cannot find module`），输出见会话记录；实现后全部通过。
- **扩展 vitest 全量（含 P1 回归 46 个）**：`node node_modules/vitest/dist/cli.js --run --config tools/incident-agent/vitest.config.ts` 退出码 `0`，`Test Files 11 passed (11)`，`Tests 91 passed (91)`（P1 46 + P3b 新 44 + 真实服务集成 1）；完整输出 `artifacts/raw/p3b/vitest-p3b.log`。
- **扩展类型检查**：`node node_modules/typescript/bin/tsc --noEmit -p tools/incident-agent/tsconfig.json` 退出码 `0`（无输出），日志 `artifacts/raw/p3b/tsc-p3b.log`。
- **根仓库检查**：`npm run check` 退出码 `0`（coding-agent install lock / entry graphs / pinned deps / p4 biome / biome 0 files / tsc / p4 tsc 等全部通过），完整输出 `artifacts/raw/p3b/npm-check.log`。
- **真实服务集成测试**（`integration-service.test.ts`）：临时配置启动 `.venv/Scripts/python.exe -m app.main --config <tmp> --port <free>`，轮询 `/health` 通过；`log_parse app.log` 成功（`evidenceRefs` 55 条级联校验、`snippetHash` 64 位十六进制），`log_anomaly changes.jsonl` 成功（`kind=change`）；trace 文件恰好 2 行、`seq=1,2`、状态 `ok/none`、无 `caseToken`；停止服务后再次 `send("/parse")` 在 <3s 内返回结构化 `error/conn_refused`、`uncertain=true`（无挂起）；服务日志记录 PID/端口且不含 token；测试结束无遗留 uvicorn 进程。
- **真实全局 pi 非交互 smoke**（`node tools/incident-agent/scripts/run-p3b-smoke.mjs`，`C:/Users/15798/.workbuddy/binaries/node/versions/22.23.4-6/pi 1.11.0`，DeepSeek Key 由 Python winreg 从 HKCU\\Environment 注入且不打印）：
  - 后台 P3a 服务 `pid=165988 port=63707`，`/health` 就绪；结束后 `serviceStopped=true`，无残留进程。
  - pi exit `0`、耗时 `6563ms`，模型依次调用：`log_parse(app.log)` ok、`log_anomaly(changes.jsonl)` ok、`log_parse(metrics.jsonl)` ok、`read(app.log)` ok、`bash(env)` 被 P1 拦截（isError=true）。
  - run trace 5 行合法 JSON，字段集与契约 §5.2 完全一致、`seq=1..5`、`toolCallIdsMatch=true`；记录摘要：`log_parse ok/evidenceRefs=55/durationMs=30`、`log_anomaly ok/evidenceRefs=1/6ms`、`log_parse ok/evidenceRefs=6/24ms`、`read ok/0/6ms`、`bash blocked/none/durationMs=null`；`timeoutAttempts=0`、`circuitState=closed`。
  - 所有检查（`exitStatusZero/stdoutJsonlValid/traceFieldsValid/traceSeqOk/toolCallIdsMatch/diagnosticToolSucceeded/diagnosticTraceOk/blockedTraceRecorded/serviceStopped/secretsAbsent/finalConclusion`）全部 `true`，`failures=[]`；模型最终结论指向 `a1b2c3d` 将 Hikari `maxPoolSize` 由 50 降至 5 导致 `payment-svc` 连接池耗尽。
  - 原始产物：`artifacts/raw/p3b/smoke-p3b.jsonl`、`smoke-p3b.stderr.log`、`smoke-p3b.raw-trace.jsonl`、`smoke-p3b.policy-audit.jsonl`、`smoke-p3b.service.log`、`smoke-p3b.summary.json`、`smoke-console.log`。
- **未做对比**：本轮未做模型级 A/B 或性能对比；重试/熔断仅通过故障注入单测与真实服务集成验证，未跑 P4 批量实验。

### 5. 遗留与下一步

- **P7/P2/P8 未实现**：诊断工具 `content` 尚未按 60 行/8192 字节截断（P7），最终报告 JSON 捕获与 `/report/verify`（P2）、任务状态/完成门禁（P8）留待后续任务。
- **无键路径仅客户端能力**：`log_parse`/`log_anomaly` 始终注入 `runId:toolCallId` 幂等键；无键不重放逻辑通过客户端单测覆盖，不进入生产工具参数。
- **连接错误归类取舍**：`ECONNRESET`/`EPIPE` 归入 `conn_refused` 并允许 1 次重试（为处理 Windows/undici keep-alive 写已退出服务的情况）；若后续需要严格区分“确定未到达”与“连接已建立后重置”，需扩展 `errorKind` 枚举并同步更新 `contracts.md`（当前 schemaVersion 1 不增字段）。
- **熔断作用域**：熔断器按客户端实例维护；当前每次 run 一个诊断服务实例（一个 `baseUrl`），两工具共享同一客户端，满足按服务实例共享；跨进程或多个独立客户端不共享状态。
- **Trace 写入失败策略**：`tool_execution_end` 中同步追加失败只写 stderr（`trace_write_failed`），不阻断工具结果；marker 在写文件前消费，极端磁盘故障下该条终态记录会缺失，未做重试/落盘缓冲。
- **测试运行依赖**：`integration-service.test.ts` 需要仓库根 `.venv/Scripts/python.exe`（Windows）；真实 pi smoke 需要全局 pi 1.11.0 与 Windows User 环境中的 `DEEPSEEK_API_KEY`（不打印 Key），非 `npm run check` 组成部分。

### 6. 后续修正

（暂无）
