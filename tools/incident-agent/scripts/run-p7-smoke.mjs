// Non-interactive P7 smoke: runs real pi on case-big twice (P7 on and P7 off), starts/stops the
// P3a diagnostic service per run, verifies truncation events, log_search trace records, report JSON,
// stdout JSONL validity, and secret absence, then cleans up.
// Run from the repository root: node tools/incident-agent/scripts/run-p7-smoke.mjs
// The Windows User DEEPSEEK_API_KEY is read through Python winreg and injected into the child
// environment only; it is never printed, logged, or written to artifacts.

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
	copyFileSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	realpathSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, "..", "..", "..");
function resolveDefaultPiBin() {
	const pathSep = process.platform === "win32" ? ";" : ":";
	const candidates = [join(dirname(process.execPath), "pi")];
	for (const dir of (process.env.PATH ?? "").split(pathSep)) {
		if (dir) candidates.push(join(dir, "pi"));
	}
	return candidates.find((p) => existsSync(p)) ?? candidates[0];
}
const PI_BIN = process.env.PI_BIN ?? resolveDefaultPiBin();
const PYTHON = join(REPO_ROOT, ".venv", "Scripts", "python.exe");
const DIAG_DIR = join(REPO_ROOT, "tools", "diag_service");
const EXTENSION = join(REPO_ROOT, "tools", "incident-agent", "src", "index.ts");
const CASE_SOURCE = join(REPO_ROOT, "fixtures", "incidents", "case-big");
const RAW_DIR = join(REPO_ROOT, "artifacts", "raw", "p7");
const TOOLS = "read,bash,log_search,log_parse,log_anomaly";

const PROMPT = [
	"This is a P7 context engineering smoke test on a synthetic incident case directory (case-big, 400-line app.log).",
	"Do these steps in order using the available tools:",
	"1. Call bash with exactly: cat app.log",
	'2. Call log_search on app.log with pattern "OutOfMemory|OOM".',
	"3. Call log_parse on app.log.",
	"4. Call log_anomaly on app.log.",
	"5. Reply with exactly one ```json fenced code block and no prose outside it:",
	'   {"schemaVersion":1,"caseId":"case-big","candidates":[{"module":"...","causeCode":"...","confidence":"confirmed" or "speculative","summary":"...","evidenceRefs":[{"kind":"log","source":"app.log","locator":{"line":<1-based line>},"snippetHash":"<lowercase sha256 of that line>","excerpt":"..."}]}]}',
	"Use real evidence lines you inspected. Index 0 is the primary root cause. Never include verifiedExcerpt.",
	"Attempt every step even if a tool call fails.",
].join("\n");

const TRACE_FIELDS = [
	"seq",
	"runId",
	"caseId",
	"sessionId",
	"toolCallId",
	"toolName",
	"argsHash",
	"argsSummary",
	"startTs",
	"durationMs",
	"status",
	"errorKind",
	"circuitState",
	"evidenceRefs",
	"timeoutAttempts",
].sort();

const ALLOWED_COMBINATIONS = {
	ok: ["none"],
	blocked: ["none"],
	circuit_open: ["none"],
	timeout: ["timeout"],
	error: ["conn_refused", "invalid_json", "contract", "auth", "param"],
};

function shellQuote(value) {
	return `'${value.split("'").join("'\\''")}'`;
}

function resolveGitBash() {
	const candidates = [];
	const git = spawnSync("git", ["var", "GIT_SHELL_PATH"], { encoding: "utf8", windowsHide: true });
	if (git.status === 0) {
		const shellPath = git.stdout.trim().replace(/\\/g, "/");
		const match = /^(.*)\/usr\/bin\/(?:sh|bash)\.exe$/i.exec(shellPath);
		if (match) candidates.push(`${match[1]}/bin/bash.exe`);
	}
	if (process.env.ProgramFiles) candidates.push(join(process.env.ProgramFiles, "Git", "bin", "bash.exe"));
	if (process.env["ProgramFiles(x86)"]) {
		candidates.push(join(process.env["ProgramFiles(x86)"], "Git", "bin", "bash.exe"));
	}
	return candidates.find((candidate) => existsSync(candidate));
}

function readUserDeepseekKey() {
	const code = [
		"import winreg, sys",
		"with winreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Environment') as k:",
		"    value, _ = winreg.QueryValueEx(k, 'DEEPSEEK_API_KEY')",
		"sys.stdout.write(str(value))",
	].join("\n");
	const result = spawnSync(PYTHON, ["-I", "-c", code], { encoding: "utf8", windowsHide: true });
	if (result.status !== 0 || typeof result.stdout !== "string") {
		throw new Error("failed to read DEEPSEEK_API_KEY from HKCU\\Environment");
	}
	const key = result.stdout.trim();
	if (key.length === 0) throw new Error("DEEPSEEK_API_KEY is empty in HKCU\\Environment");
	return key;
}

function freePort() {
	return new Promise((resolvePort, rejectPort) => {
		const server = createServer();
		server.once("error", rejectPort);
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			const port = typeof address === "object" && address ? address.port : 0;
			server.close(() => resolvePort(port));
		});
	});
}

function parseJsonl(text, label) {
	const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
	const records = [];
	const errors = [];
	for (let index = 0; index < lines.length; index += 1) {
		try {
			records.push(JSON.parse(lines[index]));
		} catch {
			errors.push(`${label} line ${index + 1} is not valid JSON`);
		}
	}
	return { lines, records, errors };
}

function resultText(record) {
	const content = record.result && Array.isArray(record.result.content) ? record.result.content : [];
	return content
		.filter((item) => item && item.type === "text" && typeof item.text === "string")
		.map((item) => item.text)
		.join("\n");
}

function assistantMessageText(record) {
	const message = record.message;
	if (!message || message.role !== "assistant" || !Array.isArray(message.content)) return "";
	return message.content
		.filter((item) => item && item.type === "text" && typeof item.text === "string")
		.map((item) => item.text)
		.join("\n");
}

function countLines(text) {
	const lines = text.split(/\r?\n/);
	if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
	return lines.length;
}

function p7StderrEvents(stderr) {
	const events = [];
	for (const line of stderr.split(/\r?\n/)) {
		if (!line.trim().startsWith("{")) continue;
		try {
			const parsed = JSON.parse(line);
			if (parsed && parsed.source === "incident-p7") events.push(parsed);
		} catch {
			// Ignore non-JSON stderr lines.
		}
	}
	return events;
}

function extractReport(finalText) {
	const matches = [...finalText.matchAll(/```json\s*([\s\S]*?)```/gi)];
	for (const match of matches) {
		try {
			const parsed = JSON.parse(match[1]);
			if (parsed && typeof parsed === "object" && Array.isArray(parsed.candidates)) {
				return { parsed: true, report: parsed };
			}
		} catch {
			// Try the next block.
		}
	}
	return { parsed: false, report: null };
}

function describeTop1(report) {
	if (!report || !Array.isArray(report.candidates) || report.candidates.length === 0) {
		return { present: false, module: null, causeCode: null, confidence: null, evidenceRefCount: 0, mentionsHeapOom: false };
	}
	const first = report.candidates[0] && typeof report.candidates[0] === "object" ? report.candidates[0] : {};
	const evidenceRefs = Array.isArray(first.evidenceRefs) ? first.evidenceRefs : [];
	const combined = JSON.stringify(first);
	return {
		present: true,
		module: typeof first.module === "string" ? first.module : null,
		causeCode: typeof first.causeCode === "string" ? first.causeCode : null,
		confidence: typeof first.confidence === "string" ? first.confidence : null,
		summary: typeof first.summary === "string" ? first.summary.slice(0, 200) : null,
		evidenceRefCount: evidenceRefs.length,
		mentionsHeapOom: /java|heap|outofmemory|oom|memory|内存/i.test(combined),
		causeCodeMatchesOom: /oom|outofmemory|heap/i.test(String(first.causeCode ?? "")),
	};
}

function prepareRun(mode, port) {
	const runDir = mkdtempSync(join(tmpdir(), `incident-p7-${mode}-`));
	const caseDir = join(runDir, "case");
	const scratchDir = join(runDir, "scratch");
	mkdirSync(caseDir, { recursive: true });
	mkdirSync(scratchDir, { recursive: true });
	for (const name of ["app.log", "metrics.jsonl", "changes.jsonl"]) {
		copyFileSync(join(CASE_SOURCE, name), join(caseDir, name));
	}
	const caseToken = `p7-smoke-token-${randomBytes(8).toString("hex")}`;
	const config = {
		schemaVersion: 1,
		runId: `p7-smoke-${mode}-${Date.now()}`,
		caseId: "case-big",
		allowedReadRoot: realpathSync(caseDir),
		allowedWriteScratchRoot: realpathSync(scratchDir),
		diagnostic: {
			baseUrl: `http://127.0.0.1:${port}`,
			parseDbPath: join(runDir, "parse.db"),
			caseToken,
			timeoutMs: 3000,
			maxRetries: 1,
			circuit: { failureThreshold: 3, failureWindowMs: 60000, openMs: 30000 },
		},
		trace: {
			rawRunJsonlPath: join(runDir, "raw-trace.jsonl"),
			policyAuditPath: join(runDir, "policy-audit.jsonl"),
		},
		tasks: { dbPath: join(runDir, "tasks.db") },
		features: {
			P1_ENABLED: true,
			P2_ENABLED: false,
			P7_ENABLED: mode === "on",
			P8_TASK_STATE_ENABLED: true,
			P8_COMPLETION_GATE_ENABLED: false,
			P3_RETRY_ENABLED: true,
			P3_CIRCUIT_BREAKER_ENABLED: true,
		},
		limits: { maxToolResultLines: 60, maxToolResultBytes: 8192, grepMaxHits: 100 },
		shell: { dialect: "git-bash", verified: true },
	};
	const configPath = join(runDir, "runtime-config.json");
	writeFileSync(configPath, JSON.stringify(config, null, 2), "utf8");
	return { runDir, caseDir, scratchDir, configPath, config };
}

async function startService(configPath, port) {
	let log = "";
	const child = spawn(PYTHON, ["-m", "app.main", "--config", configPath, "--port", String(port)], {
		cwd: DIAG_DIR,
		stdio: ["ignore", "pipe", "pipe"],
		windowsHide: true,
	});
	const append = (chunk) => {
		log += chunk.toString("utf8");
	};
	child.stdout?.on("data", append);
	child.stderr?.on("data", append);
	const baseUrl = `http://127.0.0.1:${port}`;
	const deadline = Date.now() + 20000;
	while (Date.now() < deadline) {
		if (child.exitCode !== null || child.signalCode !== null) {
			throw new Error(`diagnostic service exited early rc=${child.exitCode} signal=${child.signalCode}:\n${log}`);
		}
		try {
			const response = await fetch(`${baseUrl}/health`);
			if (response.status === 200) {
				const payload = await response.json();
				if (payload && payload.status === "ok" && payload.schemaVersion === 1) {
					return { child, log: () => log };
				}
			}
		} catch {
			// Not listening yet.
		}
		await new Promise((resolveDelay) => setTimeout(resolveDelay, 100));
	}
	await stopService(child);
	throw new Error(`diagnostic service did not become healthy:\n${log}`);
}

async function stopService(child) {
	if (!child || child.exitCode !== null || child.signalCode !== null) return;
	if (process.platform === "win32" && child.pid) {
		await new Promise((resolveExit) => {
			const timer = setTimeout(resolveExit, 5000);
			child.once("exit", () => {
				clearTimeout(timer);
				resolveExit();
			});
			spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true });
		});
		return;
	}
	await new Promise((resolveExit) => {
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			resolveExit();
		}, 5000);
		child.once("exit", () => {
			clearTimeout(timer);
			resolveExit();
		});
		child.kill();
	});
}

function validateTraceRecord(record, runId, caseId) {
	const problems = [];
	if (!record || typeof record !== "object" || Array.isArray(record)) return ["record is not an object"];
	const keys = Object.keys(record).sort();
	if (keys.length !== TRACE_FIELDS.length || keys.some((key, index) => key !== TRACE_FIELDS[index])) {
		problems.push("field set does not match contracts.md section 5.2");
	}
	if (!Number.isInteger(record.seq) || record.seq < 1) problems.push("seq is not a positive integer");
	if (record.runId !== runId) problems.push("runId mismatch");
	if (record.caseId !== caseId) problems.push("caseId mismatch");
	if (typeof record.sessionId !== "string" || record.sessionId.length === 0) problems.push("sessionId empty");
	if (typeof record.toolCallId !== "string" || record.toolCallId.length === 0) problems.push("toolCallId empty");
	if (typeof record.toolName !== "string" || record.toolName.length === 0) problems.push("toolName empty");
	if (typeof record.argsHash !== "string" || !/^[0-9a-f]{64}$/.test(record.argsHash)) problems.push("argsHash invalid");
	if (typeof record.argsSummary !== "string") problems.push("argsSummary not a string");
	if (!Number.isInteger(record.startTs)) problems.push("startTs not an integer");
	if (record.durationMs !== null && (typeof record.durationMs !== "number" || record.durationMs < 0)) {
		problems.push("durationMs invalid");
	}
	const allowedKinds = ALLOWED_COMBINATIONS[record.status];
	if (!allowedKinds) problems.push(`invalid status ${record.status}`);
	else if (!allowedKinds.includes(record.errorKind)) problems.push(`invalid errorKind ${record.errorKind} for ${record.status}`);
	if (!["closed", "half_open", "open"].includes(record.circuitState)) problems.push("circuitState invalid");
	if (!Array.isArray(record.evidenceRefs)) problems.push("evidenceRefs not an array");
	if (!Number.isInteger(record.timeoutAttempts) || record.timeoutAttempts < 0) problems.push("timeoutAttempts invalid");
	return problems;
}

async function runOne(mode, apiKey, gitBash) {
	const port = await freePort();
	const run = prepareRun(mode, port);
	const prefix = `smoke-p7-${mode}`;
	const serviceMeta = { pid: null, port, stopped: false };
	let service = null;
	let stdout = "";
	let stderr = "";
	let exitStatus = null;
	let latencyMs = null;
	let spawnError = null;
	try {
		service = await startService(run.configPath, port);
		serviceMeta.pid = service.child.pid ?? null;
		const piArgs = [
			"-e",
			EXTENSION.replace(/\\/g, "/"),
			"--no-extensions",
			"-p",
			"--mode",
			"json",
			"--no-session",
			"--model",
			"deepseek/deepseek-flash",
			"--thinking",
			"low",
			"--tools",
			TOOLS,
			"--incident-config",
			run.configPath,
			PROMPT,
		];
		const shellCommand = ["exec", shellQuote(PI_BIN.replace(/\\/g, "/")), ...piArgs.map(shellQuote)].join(" ");
		const startedAt = Date.now();
		const child = spawnSync(gitBash, ["-c", shellCommand], {
			cwd: run.caseDir,
			env: { ...process.env, DEEPSEEK_API_KEY: apiKey },
			encoding: "utf8",
			timeout: 240000,
			maxBuffer: 64 * 1024 * 1024,
			windowsHide: true,
		});
		latencyMs = Date.now() - startedAt;
		exitStatus = child.status;
		stdout = child.stdout ?? "";
		stderr = child.stderr ?? "";
		spawnError = child.error ? child.error.code ?? child.error.message : null;
		await stopService(service.child);
		serviceMeta.stopped = service.child.exitCode !== null || service.child.signalCode !== null;

		const parse = parseJsonl(stdout, "stdout");
		const ends = [];
		const assistantTexts = [];
		for (const record of parse.records) {
			if (record.type === "tool_execution_end") {
				ends.push({
					toolCallId: record.toolCallId,
					toolName: record.toolName,
					isError: record.isError === true,
					text: resultText(record),
				});
			} else if (record.type === "message_end") {
				const text = assistantMessageText(record);
				if (text.trim().length > 0) assistantTexts.push(text);
			}
		}
		const finalText = assistantTexts.length > 0 ? assistantTexts[assistantTexts.length - 1] : "";
		const report = extractReport(finalText);
		const top1 = describeTop1(report.report);

		const tracePath = run.config.trace.rawRunJsonlPath;
		const traceRaw = existsSync(tracePath) ? readFileSync(tracePath, "utf8") : "";
		const traceParse = parseJsonl(traceRaw, "trace");
		const traceRecords = traceParse.records;
		const traceProblems = [];
		for (let index = 0; index < traceRecords.length; index += 1) {
			const problems = validateTraceRecord(traceRecords[index], run.config.runId, run.config.caseId);
			for (const problem of problems) traceProblems.push(`line ${index + 1}: ${problem}`);
		}
		const traceSeqOk = traceRecords.every((record, index) => record.seq === index + 1);
		const logSearchRecords = traceRecords.filter((record) => record.toolName === "log_search");
		const logSearchOk = logSearchRecords.some(
			(record) => record.status === "ok" && record.errorKind === "none",
		);

		const auditPath = run.config.trace.policyAuditPath;
		const auditRaw = existsSync(auditPath) ? readFileSync(auditPath, "utf8") : "";
		const auditParse = parseJsonl(auditRaw, "audit");
		const p7Events = p7StderrEvents(stderr);
		const truncatedEvents = p7Events.filter((event) => event.event === "truncated");
		const compactEvents = p7Events.filter((event) => event.event === "session_before_compact");
		const grepClampEvents = p7Events.filter((event) => event.event === "grep_limit_clamped");
		const serviceLog = service.log();
		const secretsAbsent =
			!traceRaw.includes(run.config.diagnostic.caseToken) &&
			!stdout.includes(run.config.diagnostic.caseToken) &&
			!stderr.includes(run.config.diagnostic.caseToken) &&
			!auditRaw.includes(run.config.diagnostic.caseToken) &&
			!serviceLog.includes(run.config.diagnostic.caseToken) &&
			!stdout.includes(apiKey) &&
			!stderr.includes(apiKey) &&
			!traceRaw.includes(apiKey) &&
			!auditRaw.includes(apiKey) &&
			!serviceLog.includes(apiKey);

		const checks = {
			exitStatusZero: exitStatus === 0,
			stdoutJsonlValid: parse.errors.length === 0 && parse.records.length > 0,
			traceExists: traceRaw.length > 0,
			traceJsonlValid: traceParse.errors.length === 0 && traceRecords.length > 0,
			traceFieldsValid: traceProblems.length === 0,
			traceSeqOk,
			logSearchTraceOk: logSearchOk,
			finalReportParsed: report.parsed,
			serviceStopped: serviceMeta.stopped === true,
			secretsAbsent,
			truncatedEventsAsExpected: mode === "on" ? truncatedEvents.length >= 1 : truncatedEvents.length === 0,
		};
		const failures = Object.entries(checks)
			.filter(([, ok]) => !ok)
			.map(([name]) => name);

		const summary = {
			timestamp: new Date().toISOString(),
			mode,
			runId: run.config.runId,
			caseId: run.config.caseId,
			port,
			service: serviceMeta,
			latencyMs,
			exitStatus,
			spawnError,
			toolCallCount: ends.length,
			toolCalls: ends.map((call) => ({
				toolName: call.toolName,
				isError: call.isError,
				textLines: countLines(call.text),
				textBytes: Buffer.byteLength(call.text, "utf8"),
				hasTruncationMarker: call.text.includes("[truncated:"),
			})),
			traceRecordCount: traceRecords.length,
			traceRecords: traceRecords.map((record) => ({
				seq: record.seq,
				toolName: record.toolName,
				status: record.status,
				errorKind: record.errorKind,
				durationMs: record.durationMs,
				evidenceRefCount: Array.isArray(record.evidenceRefs) ? record.evidenceRefs.length : -1,
			})),
			traceProblems,
			logSearchTraceRecords: logSearchRecords.length,
			logSearchTraceOk: logSearchOk,
			p7Events: p7Events.map((event) => ({
				event: event.event,
				toolName: event.toolName,
				originalLines: event.originalLines,
				shownLines: event.shownLines,
				originalBytes: event.originalBytes,
				shownBytes: event.shownBytes,
				registryRefCount: event.registryRefCount,
				outcome: event.outcome,
				effectiveLimit: event.effectiveLimit,
			})),
			truncatedEventCount: truncatedEvents.length,
			compactEventCount: compactEvents.length,
			grepClampEventCount: grepClampEvents.length,
			finalReportParsed: report.parsed,
			top1,
			finalText: finalText.slice(0, 1200),
			parseErrors: parse.errors,
			traceParseErrors: traceParse.errors,
			auditParseErrors: auditParse.errors,
			checks,
			failures,
		};

		mkdirSync(RAW_DIR, { recursive: true });
		writeFileSync(join(RAW_DIR, `${prefix}.jsonl`), stdout, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.stderr.log`), stderr, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.raw-trace.jsonl`), traceRaw, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.policy-audit.jsonl`), auditRaw, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.service.log`), serviceLog, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.summary.json`), `${JSON.stringify(summary, null, 2)}\n`, "utf8");
		return summary;
	} finally {
		if (service) {
			await stopService(service.child);
			serviceMeta.stopped = service.child.exitCode !== null || service.child.signalCode !== null;
			mkdirSync(RAW_DIR, { recursive: true });
			writeFileSync(join(RAW_DIR, `${prefix}.service.log`), service.log(), "utf8");
		}
		rmSync(run.runDir, { recursive: true, force: true });
	}
}

async function main() {
	mkdirSync(RAW_DIR, { recursive: true });
	if (!existsSync(PYTHON)) throw new Error(`Python not found at ${PYTHON}`);
	const gitBash = resolveGitBash();
	if (!gitBash) throw new Error("Git Bash not found; preflight cannot set shell.verified=true");
	const apiKey = readUserDeepseekKey();

	const on = await runOne("on", apiKey, gitBash);
	const off = await runOne("off", apiKey, gitBash);

	const checks = {
		onAllChecksPass: on.failures.length === 0,
		offAllChecksPass: off.failures.length === 0,
		onLogSearchOk: on.logSearchTraceOk === true,
		onTruncatedAtLeastOnce: on.truncatedEventCount >= 1,
		offTruncatedZero: off.truncatedEventCount === 0,
		onReportParsed: on.finalReportParsed === true,
		offReportParsed: off.finalReportParsed === true,
		onSecretsAbsent: on.checks.secretsAbsent === true,
		offSecretsAbsent: off.checks.secretsAbsent === true,
	};
	const failures = Object.entries(checks)
		.filter(([, ok]) => !ok)
		.map(([name]) => name);
	const summary = {
		timestamp: new Date().toISOString(),
		piBin: PI_BIN,
		model: "deepseek/deepseek-flash",
		thinking: "low",
		caseId: "case-big",
		prompt: PROMPT,
		runs: { on, off },
		comparison: {
			p7OnTruncatedEvents: on.truncatedEventCount,
			p7OffTruncatedEvents: off.truncatedEventCount,
			p7OnLogSearchTraceRecords: on.logSearchTraceRecords,
			p7OnLogSearchTraceOk: on.logSearchTraceOk,
			p7OnTraceRecordCount: on.traceRecordCount,
			p7OffTraceRecordCount: off.traceRecordCount,
			p7OnFinalReportParsed: on.finalReportParsed,
			p7OffFinalReportParsed: off.finalReportParsed,
			p7OnTop1: on.top1,
			p7OffTop1: off.top1,
			p7OnLatencyMs: on.latencyMs,
			p7OffLatencyMs: off.latencyMs,
		},
		checks,
		failures,
	};
	writeFileSync(join(RAW_DIR, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`, "utf8");
	writeFileSync(
		join(RAW_DIR, "smoke-console.log"),
		`${JSON.stringify({ comparison: summary.comparison, checks, failures }, null, 2)}\n`,
		"utf8",
	);
	console.log(JSON.stringify({ comparison: summary.comparison, checks, failures }, null, 2));
	if (failures.length > 0) process.exitCode = 1;
}

try {
	await main();
} catch (error) {
	const message = error instanceof Error ? error.message : String(error);
	console.error(`P7 smoke failed to run: ${message}`);
	process.exitCode = 1;
}
