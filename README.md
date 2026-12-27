<p align="center">
  <img src="docs/hero.jpg" width="100%" alt="Incident Triage Agent —— 基于 Pi 二次开发的线上故障根因排查 Agent">
</p>

<div align="center">

[![Fork CI](https://github.com/Phoenix-svg12/pi/actions/workflows/fork-ci.yml/badge.svg?branch=main)](https://github.com/Phoenix-svg12/pi/actions/workflows/fork-ci.yml) [![fork of earendil-works/pi](https://img.shields.io/badge/fork%20of-earendil--works%2Fpi-1b2a49?style=flat-square&logo=github&logoColor=white)](https://github.com/earendil-works/pi) [![TypeScript](https://img.shields.io/badge/TypeScript-3178c6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/) [![Python](https://img.shields.io/badge/Python-3776ab?style=flat-square&logo=python&logoColor=white)](https://www.python.org/) [![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/) [![License MIT](https://img.shields.io/badge/license-MIT-05c8a8?style=flat-square)](LICENSE)

</div>

- **是什么**：在 Pi 的 coding-agent 扩展机制上构建的**只读受限现场**线上故障根因排查 Agent —— TypeScript 扩展 + Python FastAPI 诊断服务。
- **解决什么**：模型只用受控只读 / 搜索工具分析案例目录（`app.log` + NDJSON 指标 / 变更记录），输出带可验证证据指针（`EvidenceRef`）的结构化根因报告；工具调用四级权限、任务状态机与人工确认、上下文截断与证据索引、服务端三层证据校验。
- **结果**：30 次真实模型运行 30/30 正常完成、0 污染、0 超时；开启上下文工程后输入 token 降低 43.3%。合成案例离线评测，非生产 benchmark。

> **二次开发声明**：本仓库是开源项目 [`earendil-works/pi`](https://github.com/earendil-works/pi) 的二次开发 fork，**不是原创框架**。上游基线提交：`8c9aa787aa4c4f57491f692a10b56f9bd355732b`（`PI_UPSTREAM_BASE_SHA`），主开发分支：`main`（由 `feat/incident-triage` 经内部 PR 合入，上游基线保留在 `main` 之前的基线提交中可供对比）。下方保留了上游原始 README，本次新增的代码、服务与评测说明集中在 `tools/incident-agent/`、`tools/diag_service/`、`tools/eval/` 与 `docs/`。

沙箱采用分支 **B**（无 Docker，应用层根路径与四级工具策略强制隔离，`P1_ENABLED` 始终为 `true`）。

**快速导航**

- [改造点与实现概览](#改造点与实现概览)
- [真实评测摘要（合成案例，非生产 benchmark）](#真实评测摘要合成案例非生产-benchmark)
- [目录、测试与运行](#目录测试与运行)
- [非目标与延期项（诚实边界）](#非目标与延期项诚实边界)

---

## 改造点与实现概览

| 模块 | 位置 | 做了什么 | 关键设计 |
|---|---|---|---|
| **P1 工具安全策略** | `tools/incident-agent/src/policy/` | 四级工具分级：L1 只读限根放行、L2 诊断与 bash 白名单语法放行、L3 scratch 内写入逐次确认（非交互拒绝）、L4 默认拒绝 | 防 shell 拼接/命令替换/重定向逃逸；`caseToken` 不入模型参数或 bash env；审计脱敏，越界尝试计污染 |
| **P3a 诊断服务** | `tools/diag_service/` | Python FastAPI `/parse`、`/anomaly` 与 `/health`；SQLite 解析缓存与幂等去重 | `caseToken` 先鉴权再校验 body（`401+4003` / `400+4001`）；`extra="forbid"` 拒绝未声明字段（如 `root`）；无异常返回 `found=false` |
| **P3b 工具接入与终态导出** | `src/service/client.ts`、`src/tools/diagnostic.ts`、`src/trace/terminal.ts` | 注册 `log_parse` / `log_anomaly`（模型仅传 `{path}`，封装层注入四字段 body）；按错误类型重试与熔断降级；单出口 `tool_execution_end` 导出 15 字段终态 JSONL | 幂等键 `runId:toolCallId`；区分 `timeout` 与 `conn_refused`；被 P1 拦截的工具只产生终态 `blocked` 事件；无 `eventId` 字段 |
| **P7 最小上下文工程** | `src/context/truncate.ts`、`log-search.ts`、`evidence-registry.ts` | `tool_result` 统一截断（默认 60 行 / 8192 UTF-8 bytes 先命中者，保留头尾与异常片段，带 `[truncated: ...]` 标记）；`log_search` 分页限流（默认/上限 100）与内置 `grep` limit clamp；跨 compaction 证据索引注入与 `需重新取证` 标记 | `details.evidenceRefs` 与 `structuredContent` 不截断；`log_search` 行首提供完整 64 位 `sha256` 与完整 `locator`，结构化诊断输出按完整元素边界截断（保留完整 `snippetHash` 与 `locator`）；知识检索（RAG）层明确未实现（N/A） |
| **P2 证据校验与改写** | `tools/diag_service/app/evidence.py`、`api_report.py`、`src/report/capture.ts` | 三层校验（来源白名单与根约束、`locator` 行存在及 metric/change 元数据匹配、归一化行 SHA-256 匹配）；`POST /report/verify`；在 `message_end` 改写最终报告 `confidence` 并生成真实源行 `verifiedExcerpt`（≤240 码点） | `verifiedExcerpt` 只由服务端生成，剥离模型伪造引文；校验失败/超时不给 `confirmed`（降级 `unchecked` 或 `speculative`）；纯校验函数不读 `P2_ENABLED` |
| **P8 最小任务状态** | `tools/diag_service/app/tasks.py`、`api_tasks.py`、`src/tasks/client.ts` | SQLite `tasks` 五状态状态机（`running / awaiting_confirm / completed / failed / interrupted`）；`submitForReview` 门禁校验主根因证据；`confirmCompletion` 注入确认接口生成服务端 `confirmedAt`；心跳只扫 `running`；恢复保留 `runId`/`sessionFile` | `confirmCompletion` **无 HTTP 路由、无 Agent 工具**；`completed` 终态不可回滚且通用 transition 不可达；生产 TTY 确认 CLI 明确延期，测试用 DI provider |
| **P4 隔离评测** | `tools/eval/` | 每 run 隔离 case 副本、独立 loopback 服务与 `--session-dir`；外部 Python wrapper 控 `maxTurns` 与总超时并杀进程树；独立离线 scorer（不 import `diag_service`）；`summarize_results.py` 复算 | 私有答案放仓库外且不进 prompt/env/config；公开不可变 manifest 不含 `localRawTracePath`；部分污染失效与先 case 均值再 macro 汇总 |

## 真实评测摘要（合成案例，非生产 benchmark）

模型固定 `deepseek/deepseek-flash`、`--thinking low`（CLI 不支持固定 temperature）；`maxTurns=24`、`totalTimeoutMs=300000`，`P8_COMPLETION_GATE_ENABLED=false`。

**v2 协议（当前主结果，代码 `gitSha=5f0ac2229f99628d020287ec0452ce0fa2428967`）**：任务层 system prompt 公开 16 类通用 `causeCode` 分类词表（只含类别定义、不含案例映射），每个 run 额外发布 `artifacts/reports/<experimentId>/<runId>.json` 并提供冻结参考 JSON（`artifacts/eval-reference/`）以支持离线复算。三个合成故障案例（连接池耗尽、下游超时+重试放大干扰、大日志 OOM）各跑 5 次，对比 `full`（P7 开）与 `p7_off`（仅关 P7，P1/P2 保持开）共 30 次真实模型运行；30/30 正常完成、0 污染、0 超时。

- **契约命中指标**：`full` 与 `p7_off` macro `top1Hit/top3Hit` 均为 `1.000`（各 15/15 命中）；macro `evidenceVerifiedRate` 为 `0.966667`（`full`，仅 1 个 run 有 4/8 条 `evidenceRefs` 未通过位置/哈希校验并被 P2 降级为 `speculative`）与 `1.000`（`p7_off`）。
- **非契约诊断**：`top1ModuleMatch` 两配置均为 **15/15**；任何人 clone 后可用 `recompute_published.py` 基于公开报告 JSON、原始 fixtures 与冻结参考 JSON 复算两批全部 15 行指标（已实测全部通过）。
- **P7 上下文收益**：`full` 相比 `p7_off` macro 输入 token 从 **69,878.533333 降到 39,612.333333（-43.31%）**（其中 `cacheRead` 均值从 48,076.8 降到 22,348.8，-53.51%）；输出 token 1700.333333 vs 1920.666667；macro 延迟 6966.333333 vs 7718.066667 ms，但各 case 方向不一致，每格仅 5 次样本，仅作方向性观察。
- **历史 v1**：v1 协议（未公开 `causeCode` 别名表、每 case 3 次）的 `0.333/0.222` 等旧数字保留在 `tools/eval/README.md` 的 Legacy 小节中，不再作为主结果。

## 目录、测试与运行

```text
tools/incident-agent/   # Pi TS 扩展：P1 策略、P3b 工具与导出、P7 上下文、P2/P8 接线（独立 vitest 与 tsconfig）
tools/diag_service/     # Python FastAPI 诊断与证据校验、P8 任务状态服务（pytest）
tools/eval/             # Python 隔离评测 wrapper、独立离线 scorer 与汇总复算脚本
fixtures/incidents/     # 合成案例输入（case-01 / case-02 / case-big）
docs/contracts.md       # 跨语言与事件/报告/manifest 唯一契约源
docs/refactor-log.md    # 每个改造点的六块变更、踩坑与实测记录
```

测试与静态检查（仓库根目录，需先准备 Python `.venv` 依赖与离线模型数据）：

```bash
# TypeScript 扩展测试与类型检查
node node_modules/vitest/dist/cli.js --run --config tools/incident-agent/vitest.config.ts
node node_modules/typescript/bin/tsc --noEmit -p tools/incident-agent/tsconfig.json

# Python 测试（含 P2/P3a/P8 与 P4 wrapper/scorer）
.venv/Scripts/python.exe -m pytest tools/diag_service/tests tools/eval/tests -q

# 上游仓库级检查
npm run check
```

当前自动测试规模：TS vitest **172** 项（16 个测试文件）、Python pytest **139** 项（`tools/diag_service/tests` 与 `tools/eval/tests`），合计 **311** 项；本轮修复后已全部实测通过。

真实运行需准备一份运行时 JSON（字段见 `docs/contracts.md` §1，含独立 loopback `baseUrl`、`caseToken`、双根路径、`shell.verified` 预检结果），启动 Python 服务后通过全局 Pi 1.11.0 加载扩展：

```bash
# 先启动诊断服务（tools/diag_service 目录下，使用项目 .venv 解释器）
python -m app.main --config <runtime-config.json> --port <port>

# 非交互运行扩展（--incident-config 指向 case 目录外的运行时配置文件）
pi -e tools/incident-agent/src/index.ts --no-extensions -p --mode json \
  --provider deepseek --model deepseek-flash --thinking low \
  --incident-config <runtime-config.json> "<任务提示词>"
```

完整评测命令与复算方法见 [`tools/eval/README.md`](tools/eval/README.md)；离线 scorer 需要仓库外的私有答案目录参数（`<外部私有目录>`），仓库内不含答案内容。

## 非目标与延期项（诚实边界）

- **分支 B 禁用 P1-off**：无 Docker 隔离环境下关闭安全策略的基线按契约延期；`p7_off` 对照也保持 P1 开启。
- **P5 多模型对比 / P6 只读展示页面**：未做（可选/非目标）。
- **P8 生产人工确认 TTY CLI**：延期。当前实现状态机、证据门禁与依赖注入确认接口；`confirmCompletion` 不暴露 HTTP 路由，也不注册给模型。
- **知识检索层（RAG）**：明确未实现（N/A）。本项目的证据可靠性来自确定性的 `EvidenceRef` 三层位置与哈希校验，而非向量语义检索。

<details>
<summary><b>上游原始 README（点击展开，原样保留自 <a href="https://github.com/earendil-works/pi">earendil-works/pi</a>）</b></summary>

<p align="center">
  <a href="https://pi.dev">
    <img alt="pi logo" src="https://pi.dev/logo-auto.svg" width="128">
  </a>
</p>
<p align="center">
  <a href="https://discord.com/invite/3cU7Bz4UPx"><img alt="Discord" src="https://img.shields.io/badge/discord-community-5865F2?style=flat-square&logo=discord&logoColor=white" /></a>
  <a href="https://www.npmjs.com/package/@earendil-works/pi-coding-agent"><img alt="npm" src="https://img.shields.io/npm/v/@earendil-works/pi-coding-agent?style=flat-square" /></a>
</p>

> New issues and PRs from new contributors are auto-closed by default. Maintainers review auto-closed issues daily. See [CONTRIBUTING.md](CONTRIBUTING.md).

### Pi

Pi is a minimal, extensible agent harness that you can make your own.

Adapt Pi to your workflows, not the other way around. Customize Pi with [extensions](packages/coding-agent/docs/extensions.md), [skills](packages/coding-agent/docs/skills.md), [prompt templates](packages/coding-agent/docs/prompt-templates.md), and [themes](packages/coding-agent/docs/themes.md). Bundle them as [Pi packages](packages/coding-agent/docs/packages.md) and share via npm or git.

Pi ships with powerful defaults but skips features like sub-agents and plan mode. Ask Pi to build what you want, or install a package that does it your way.

Use Pi [interactively](packages/coding-agent/docs/usage.md), automate it in [print or JSON mode](packages/coding-agent/docs/cli.md), control it over [RPC](packages/coding-agent/docs/rpc.md), or build apps with the [Pi TypeScript SDK](packages/coding-agent/docs/sdk.md). See [OpenClaw](https://github.com/OpenClaw/OpenClaw) for a real-world integration.

#### Getting started

Install the command-line interface:

```bash
curl -fsSL https://pi.dev/install.sh | sh
```

On Windows:

```shell
powershell -c "irm https://pi.dev/install.ps1 | iex"
```

The installer pins all dependencies and updates Pi with `pi update`. Alternatively, install directly with npm, which does not pin transitive dependencies:

```bash
npm install -g --ignore-scripts @earendil-works/pi-coding-agent
```

Pi requires Node.js 22.19 or newer. The macOS, Linux, and Windows installers can install it if needed. Pi does not require dependency lifecycle scripts for a normal npm installation.

Start Pi in the directory where you want it to work:

```bash
cd /path/to/project
pi
```

For a built-in AI provider, run `/login` inside Pi to connect a subscription or API key. Then give Pi a task.

See the [documentation](https://pi.dev/docs/latest) for full setup and usage instructions, or [visit pi.dev](https://pi.dev) for demos.

#### Run with Nix

```bash
nix run github:earendil-works/pi/stable
```

`stable` points at the latest release. Install it with `nix profile add github:earendil-works/pi/stable` and update with `nix profile upgrade pi`. Use a release tag such as `github:earendil-works/pi/v1.0.0` to pin a version, or `github:earendil-works/pi` for unreleased changes on `main`. Nix builds Pi from source.

Supports ARM64 and x86-64 on Linux and macOS. Use `nix build .` or `nix run .` to build or run your checkout.

Nix builds are offline, so the bundled model data comes from a pi.dev model catalog revision pinned in `nix/model-catalog.json`. At runtime, Pi still overlays newer catalog data from pi.dev as usual. The Nix workflow replaces the pin on `main` when it no longer matches the checkout, for example after a provider is added or gains a new model type. To refresh it by hand:

```bash
npm run update:model-catalog-pin
```

#### Packages

This monorepo contains the Pi CLI and its supporting libraries.

| Package | Description |
|---------|-------------|
| **[@earendil-works/chord](packages/chord)** | Object runtime for apps across processes: contracts, documents, a store, links, plugins with hot reload, HTTP, workers, web and terminal clients |
| **[@earendil-works/pi-telemetry](packages/telemetry)** | Vendor-neutral telemetry contracts, reference adapter, conformance tests, and typed schemas |
| **[@earendil-works/pi-ai](packages/ai)** | Unified multi-provider LLM API (OpenAI, Anthropic, Google, etc.) |
| **[@earendil-works/pi-durable](packages/durable)** | Durable conversation, task, and document runtime |
| **[@earendil-works/pi-agent-core](packages/agent)** | Agent runtime with tool calling and state management |
| **[@earendil-works/pi-coding-agent](packages/coding-agent)** | Interactive coding agent CLI |
| **[@earendil-works/pi-tui](packages/tui)** | Terminal UI library with differential rendering |

For Slack/chat automation and workflows see [earendil-works/pi-chat](https://github.com/earendil-works/pi-chat).

#### Permissions & Containerization

Pi does not include a built-in permission system for restricting filesystem, process, network, or credential access. By default, it runs with the permissions of the user and process that launched it.

If you need stronger boundaries, containerize or sandbox Pi. See [packages/coding-agent/docs/containerization.md](packages/coding-agent/docs/containerization.md) for three patterns:

- **Gondolin extension**: keep `pi` and provider auth on the host while routing built-in tools and `!` commands into a local Linux micro-VM.
- **Plain Docker**: run the whole `pi` process in a local container for simple isolation.
- **OpenShell**: run the whole `pi` process in a policy-controlled sandbox.

#### Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [AGENTS.md](AGENTS.md) for project-specific rules (for both humans and agents).  Longer term plans for Pi can also be found in [RFCs](https://rfc.earendil.com/keyword/pi).

#### Development

```bash
npm install --ignore-scripts  # Install all dependencies without running lifecycle scripts
npm run build         # Refresh model data, then build all packages
npm run build:offline # Rebuild using existing model data without network access
npm run check         # Lint, format, and type check
./test.sh            # Run tests (skips LLM-dependent tests without API keys)
./pi-test.sh         # Run pi from sources (can be run from any directory)
```

##### Using local packages outside the monorepo

Build every public package into one coherent local artifact set:

```bash
npm run pack:packages -- --out .artifacts/pi-packages
```

This refreshes model data before building `pi-ai`. To avoid network access when
model data is already hydrated, pass `--offline-model-data`.

Then configure an external project to consume one package and resolve all of
its Pi dependencies from the same artifact set. npm is the default:

```bash
node scripts/use-local-packages.mjs \
  --manifest .artifacts/pi-packages/manifest.json \
  --consumer ../my-project \
  --package @earendil-works/pi-durable \
  --package @earendil-works/pi-agent-core
cd ../my-project
npm install --ignore-scripts
```

For a pnpm project, point `--consumer` at the workspace root:

```bash
node scripts/use-local-packages.mjs \
  --manifest .artifacts/pi-packages/manifest.json \
  --consumer ../my-project \
  --package @earendil-works/pi-agent-core \
  --package-manager pnpm
cd ../my-project
pnpm install --ignore-scripts
```

Repeat `--package` for each direct dependency. The command updates the
consumer's `package.json` with content-addressed local `file:` references. It
writes transitive overrides to `package.json` for npm or `pnpm-workspace.yaml`
for pnpm. Keep the artifact directory available while installing or updating
the consumer. Re-run both commands after changing Pi source.

#### Building standalone binaries from release source

GitHub releases include a versioned source archive covered by the release's `SHA256SUMS` file. Extract it and run the same build script used for the official standalone binaries:

```bash
VERSION="<release-version>"
tar -xzf "pi-${VERSION}-source.tar.gz"
cd "pi-${VERSION}"
./scripts/build-binaries.sh --offline-model-data --platform linux-x64 --out "$PWD/out"
```

The archive includes release model data and native prebuilds. `--offline-model-data` uses that model data without refreshing provider catalogs. The script installs dependencies and builds the executable with its runtime assets; pass `--skip-install` if dependencies are already provided.

#### Supply-chain hardening

We treat npm dependency changes as reviewed code changes.

- Direct external dependencies are pinned to exact versions. Internal workspace packages remain version-ranged.
- `.npmrc` sets `save-exact=true` and `min-release-age=2` to avoid same-day dependency releases during npm resolution.
- `package-lock.json` is the dependency ground truth. Pre-commit blocks accidental lockfile commits unless `PI_ALLOW_LOCKFILE_CHANGE=1` is set.
- `npm run check` verifies pinned direct deps, native TypeScript import compatibility, and the generated coding-agent install lock.
- The pi.dev installer installs from `packages/coding-agent/install-lock/`, generated from the root lockfile, to pin transitive deps. The npm package does not pin transitive deps.
- Local release smoke tests and npm publication use the same tarball packer; npm publishes the validated tarballs rather than repacking workspace directories.
- Local release installs, documented npm installs, and `pi update --self` use `--ignore-scripts` where supported.
- CI installs with `npm ci --ignore-scripts`, and a scheduled GitHub workflow runs `npm audit --omit=dev` plus `npm audit signatures --omit=dev`.
- Install lock generation has an explicit allowlist for dependency lifecycle scripts; new lifecycle-script deps fail checks until reviewed.

#### Share your OSS coding agent sessions

If you use Pi or other coding agents for open source work, please share your sessions.

Public OSS session data helps improve coding agents with real-world tasks, tool use, failures, and fixes instead of toy benchmarks.

For the full explanation, see [this post on X](https://x.com/badlogicgames/status/2037811643774652911).

To publish sessions, use [`badlogic/pi-share-hf`](https://github.com/badlogic/pi-share-hf). Read its README.md for setup instructions. All you need is a Hugging Face account, the Hugging Face CLI, and `pi-share-hf`.

You can also watch [this video](https://x.com/badlogicgames/status/2041151967695634619), where I show how I publish my `pi-mono` sessions.

I regularly publish my own `pi-mono` work sessions here:

- [badlogicgames/pi-mono on Hugging Face](https://huggingface.co/datasets/badlogicgames/pi-mono)

#### License

MIT

##### Forks and the Google AI Ultra plan sign-in

pi's Google AI Ultra plan sign-in uses a Google OAuth client that Google approved for pi only (`PI_GOOGLE_AI_ULTRA_CLIENT` in [`packages/coding-agent/src/core/client-identity.ts`](packages/coding-agent/src/core/client-identity.ts)). Forks and other apps built on pi's packages must register their own Google OAuth client and replace pi's. `@earendil-works/pi-ai` ships no client; see "OAuth Providers" in [`packages/ai/README.md`](packages/ai/README.md#oauth-providers).

<p align="center">
  <a href="https://pi.dev">pi.dev</a> domain graciously donated by
  <br /><br />
  <a href="https://exe.dev"><img src="packages/coding-agent/docs/images/exy.png" alt="Exy mascot" width="48" /><br />exe.dev</a>
</p>

</details>
