// Non-interactive P2 smoke: runs global pi on case-01 with the diagnostic service and P2 enabled,
// verifies the rewritten report on stdout, checks direct /report/verify valid/tampered/auth cases,
// validates trace/stdout JSONL and secret absence, then cleans up.
// Run from the repository root: node tools/incident-agent/scripts/run-p2-smoke.mjs
// The Windows User DEEPSEEK_API_KEY is read through Python winreg and injected into the child
// environment only; it is never printed, logged, or written to artifacts.

import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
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
import { isDeepStrictEqual } from "node:util";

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
const CASE_SOURCE = join(REPO_ROOT, "fixtures", "incidents", "case-01");
const RAW_DIR = join(REPO_ROOT, "artifacts", "raw", "p2");
const TOOLS = "read,bash,log_search,log_parse,log_anomaly";

const PROMPT = [
	"This is a P2 evidence verification smoke test on a synthetic incident case (case-01).",
	"Investigate the root cause and then reply with ONLY one ```json fenced code block, with no prose outside it.",
	"Steps:",
	'1. Call log_search with {"path":"app.log","pattern":"POOL_EXHAUSTED","limit":5}. The content lines look like "L<line>: <text> [sha256=<64 lowercase hex>]". The first hit is real evidence; copy its exact line number and exact sha256 hash.',
	'2. Call log_search with {"path":"changes.jsonl","pattern":"maxPoolSize","limit":5}. You may include this change line as a second evidenceRef only if you copy its exact line number, commit, and sha256 from the tool content.',
	'3. Reply with exactly one ```json block matching this shape: {"schemaVersion":1,"caseId":"case-01","candidates":[{"module":"<service>","causeCode":"POOL_EXHAUSTED","confidence":"confirmed","summary":"<brief root cause>","evidenceRefs":[{"kind":"log","source":"app.log","locator":{"line":<first hit line>},"snippetHash":"<exact sha256 shown for that first hit>","excerpt":"<short excerpt>"}]}]}',
	"Rules: index 0 is the primary root cause; include at least that one log evidenceRef; use the exact line and exact sha256 from the log_search content; never include verifiedExcerpt; do not include any evidenceRef whose exact sha256 you did not copy from log_search; no prose outside the JSON block.",
	"Attempt the tool calls even if one fails.",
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

function assistantMessageText(record) {
	const message = record.message;
	if (!message || message.role !== "assistant" || !Array.isArray(message.content)) return "";
	return message.content
		.filter((item) => item && item.type === "text" && typeof item.text === "string")
		.map((item) => item.text)
		.join("\n");
}

function p2StderrEvents(stderr) {
	const events = [];
	for (const line of stderr.split(/\r?\n/)) {
		if (!line.trim().startsWith("{")) continue;
		try {
			const parsed = JSON.parse(line);
			if (parsed && parsed.source === "incident-p2") events.push(parsed);
		} catch {
			// Ignore non-JSON stderr lines.
		}
	}
	return events;
}

function normalizedSourceLines(text) {
	if (text.length === 0) return [];
	const normalized = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
	const lines = normalized.split("\n");
	if (lines[lines.length - 1] === "") lines.pop();
	return lines;
}

function sha256(text) {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function verifiedExcerptFor(line) {
	if (line.length <= 240) return line;
	return `${line.slice(0, 239)}…`;
}

function analyzeFinalReport(text) {
	const matches = [...text.matchAll(/```json([\s\S]*?)```/g)];
	const singleBlock = matches.length === 1;
	const trimmed = text.trim();
	const cleanNoProse = singleBlock && trimmed.startsWith("```json") && trimmed.endsWith("```");
	if (!singleBlock) {
		return { parsed: false, report: null, singleBlock, cleanNoProse, blockCount: matches.length };
	}
	let report;
	try {
		report = JSON.parse(matches[0][1].trim());
	} catch {
		return { parsed: false, report: null, singleBlock, cleanNoProse, blockCount: matches.length };
	}
	const parsed =
		report && typeof report === "object" && !Array.isArray(report) && Array.isArray(report.candidates) && report.candidates.length >= 1;
	return {
		parsed,
		report: parsed ? report : null,
		singleBlock,
		cleanNoProse,
		blockCount: matches.length,
	};
}

function describeTop1(report) {
	if (!report || !Array.isArray(report.candidates) || report.candidates.length === 0) {
		return { present: false };
	}
	const first = report.candidates[0] && typeof report.candidates[0] === "object" ? report.candidates[0] : {};
	const refs = Array.isArray(first.evidenceRefs) ? first.evidenceRefs : [];
	return {
		present: true,
		module: typeof first.module === "string" ? first.module : null,
		causeCode: typeof first.causeCode === "string" ? first.causeCode : null,
		confidence: typeof first.confidence === "string" ? first.confidence : null,
		summary: typeof first.summary === "string" ? first.summary.slice(0, 200) : null,
		evidenceRefCount: refs.length,
		refs: refs.map((ref) => ({
			kind: ref && typeof ref.kind === "string" ? ref.kind : null,
			source: ref && typeof ref.source === "string" ? ref.source : null,
			line: ref && ref.locator && typeof ref.locator.line === "number" ? ref.locator.line : null,
			hasVerifiedExcerpt: Boolean(ref && typeof ref.verifiedExcerpt === "string"),
		})),
	};
}

function primaryExcerptsMatchSource(report, caseDir) {
	if (!report || !Array.isArray(report.candidates) || report.candidates.length === 0) return false;
	const first = report.candidates[0];
	if (!first || typeof first !== "object" || !Array.isArray(first.evidenceRefs) || first.evidenceRefs.length === 0) {
		return false;
	}
	for (const ref of first.evidenceRefs) {
		if (!ref || typeof ref !== "object") return false;
		if (typeof ref.source !== "string" || !["app.log", "metrics.jsonl", "changes.jsonl"].includes(ref.source)) {
			return false;
		}
		if (!ref.locator || typeof ref.locator.line !== "number" || !Number.isInteger(ref.locator.line) || ref.locator.line < 1) {
			return false;
		}
		if (typeof ref.verifiedExcerpt !== "string") return false;
		const filePath = join(caseDir, ref.source);
		if (!existsSync(filePath)) return false;
		const lines = normalizedSourceLines(readFileSync(filePath, "utf8"));
		const line = lines[ref.locator.line - 1];
		if (typeof line !== "string") return false;
		if (ref.verifiedExcerpt !== verifiedExcerptFor(line)) return false;
	}
	return true;
}

function prepareRun(port) {
	const runDir = mkdtempSync(join(tmpdir(), "incident-p2-smoke-"));
	const caseDir = join(runDir, "case");
	const scratchDir = join(runDir, "scratch");
	mkdirSync(caseDir, { recursive: true });
	mkdirSync(scratchDir, { recursive: true });
	for (const name of ["app.log", "metrics.jsonl", "changes.jsonl"]) {
		copyFileSync(join(CASE_SOURCE, name), join(caseDir, name));
	}
	const caseToken = `p2-smoke-token-${randomBytes(8).toString("hex")}`;
	const config = {
		schemaVersion: 1,
		runId: `p2-smoke-${Date.now()}`,
		caseId: "case-01",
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
			P2_ENABLED: true,
			P7_ENABLED: true,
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
					return { child, baseUrl, log: () => log };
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

async function postJson(url, body) {
	const response = await fetch(url, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify(body),
	});
	let payload = null;
	try {
		payload = await response.json();
	} catch {
		payload = null;
	}
	return { status: response.status, payload };
}

function buildDirectRefs(caseDir) {
	const logLines = normalizedSourceLines(readFileSync(join(caseDir, "app.log"), "utf8"));
	const changeLines = normalizedSourceLines(readFileSync(join(caseDir, "changes.jsonl"), "utf8"));
	const logLine = logLines[91];
	const changeLine = changeLines[0];
	const change = JSON.parse(changeLine);
	return {
		logLine,
		changeLine,
		logRef: {
			kind: "log",
			source: "app.log",
			locator: { line: 92 },
			snippetHash: sha256(logLine),
			excerpt: logLine.slice(0, 80),
			verifiedExcerpt: "假的引文",
		},
		changeRef: {
			kind: "change",
			source: "changes.jsonl",
			locator: { line: 1, commit: change.commit },
			snippetHash: sha256(changeLine),
			excerpt: changeLine.slice(0, 80),
			verifiedExcerpt: "fake change quote",
		},
	};
}

async function runDirectVerification(baseUrl, caseDir, caseToken) {
	const { logLine, changeLine, logRef, changeRef } = buildDirectRefs(caseDir);
	const validReport = {
		schemaVersion: 1,
		caseId: "case-01",
		candidates: [
			{
				module: "payment-svc",
				causeCode: "POOL_EXHAUSTED",
				confidence: "confirmed",
				summary: "direct valid report",
				evidenceRefs: [logRef, changeRef],
			},
			{
				module: "other-svc",
				causeCode: "OTHER",
				confidence: "confirmed",
				summary: "empty evidence candidate",
				evidenceRefs: [],
			},
		],
	};

	const valid = await postJson(`${baseUrl}/report/verify`, {
		caseToken,
		runId: "direct-valid",
		report: validReport,
	});
	const validCandidate = valid.payload?.report?.candidates?.[0];
	const validSecond = valid.payload?.report?.candidates?.[1];
	const validRefs = validCandidate?.evidenceRefs ?? [];

	const tamperedRef = { ...logRef, snippetHash: `${logRef.snippetHash.slice(0, 63)}${logRef.snippetHash.endsWith("0") ? "1" : "0"}`, verifiedExcerpt: "fake excerpt" };
	const tamperedReport = {
		schemaVersion: 1,
		caseId: "case-01",
		candidates: [
			{
				module: "payment-svc",
				causeCode: "POOL_EXHAUSTED",
				confidence: "confirmed",
				summary: "tampered hash report",
				evidenceRefs: [tamperedRef],
			},
		],
	};
	const tampered = await postJson(`${baseUrl}/report/verify`, {
		caseToken,
		runId: "direct-tampered",
		report: tamperedReport,
	});

	const missingLineReport = {
		schemaVersion: 1,
		caseId: "case-01",
		candidates: [
			{
				module: "payment-svc",
				causeCode: "POOL_EXHAUSTED",
				confidence: "confirmed",
				summary: "missing line report",
				evidenceRefs: [
					{
						kind: "log",
						source: "app.log",
						locator: { line: 99999 },
						snippetHash: logRef.snippetHash,
						excerpt: "missing line",
						verifiedExcerpt: "fake excerpt",
					},
				],
			},
		],
	};
	const missingLine = await postJson(`${baseUrl}/report/verify`, {
		caseToken,
		runId: "direct-missing-line",
		report: missingLineReport,
	});

	const wrongToken = await postJson(`${baseUrl}/report/verify`, {
		caseToken: "wrong-token-p2-smoke",
		runId: "direct-wrong-token",
		report: { invalid: true },
	});

	const tamperedCandidate = tampered.payload?.report?.candidates?.[0];
	const tamperedRefs = tamperedCandidate?.evidenceRefs ?? [];
	const missingCandidate = missingLine.payload?.report?.candidates?.[0];
	const missingRefs = missingCandidate?.evidenceRefs ?? [];
	const checks = {
		validStatus200: valid.status === 200,
		validConfirmed: validCandidate?.confidence === "confirmed",
		validSecondSpeculative: validSecond?.confidence === "speculative",
		validLogExcerptReal: validRefs[0]?.verifiedExcerpt === logLine,
		validChangeExcerptReal: validRefs[1]?.verifiedExcerpt === changeLine,
		validNoFakeExcerpt:
			!JSON.stringify(valid.payload).includes("假的引文") &&
			!JSON.stringify(valid.payload).includes("fake change quote"),
		validMainVerified: valid.payload?.verification?.mainRootCauseVerified === true,
		tamperedStatus200: tampered.status === 200,
		tamperedSpeculative: tamperedCandidate?.confidence === "speculative",
		tamperedNoVerifiedExcerpt: tamperedRefs.every((ref) => !("verifiedExcerpt" in ref)),
		tamperedNoFakeExcerpt: !JSON.stringify(tampered.payload).includes("fake excerpt"),
		tamperedMainFalse: tampered.payload?.verification?.mainRootCauseVerified === false,
		tamperedRefFlags: tampered.payload?.verification?.candidates?.[0]?.refs?.[0]?.hashMatches === false && tampered.payload?.verification?.candidates?.[0]?.refs?.[0]?.verified === false,
		missingLineStatus200: missingLine.status === 200,
		missingLineSpeculative: missingCandidate?.confidence === "speculative",
		missingLineNoVerifiedExcerpt: missingRefs.every((ref) => !("verifiedExcerpt" in ref)),
		missingLineNoFakeExcerpt: !JSON.stringify(missingLine.payload).includes("fake excerpt"),
		missingLineMainFalse: missingLine.payload?.verification?.mainRootCauseVerified === false,
		wrongTokenStatus401: wrongToken.status === 401,
		wrongTokenCode4003: wrongToken.payload?.error?.code === 4003,
	};
	const failures = Object.entries(checks)
		.filter(([, ok]) => !ok)
		.map(([name]) => name);
	return {
		checks,
		failures,
		valid: {
			status: valid.status,
			confidence: validCandidate?.confidence ?? null,
			secondConfidence: validSecond?.confidence ?? null,
			verifiedExcerptsReal:
				validRefs[0]?.verifiedExcerpt === logLine && validRefs[1]?.verifiedExcerpt === changeLine,
			mainRootCauseVerified: valid.payload?.verification?.mainRootCauseVerified === true,
			refs: valid.payload?.verification?.candidates?.[0]?.refs ?? [],
		},
		tampered: {
			status: tampered.status,
			confidence: tamperedCandidate?.confidence ?? null,
			noVerifiedExcerpt: tamperedRefs.every((ref) => !("verifiedExcerpt" in ref)),
			mainRootCauseVerified: tampered.payload?.verification?.mainRootCauseVerified === true,
			refs: tampered.payload?.verification?.candidates?.[0]?.refs ?? [],
		},
		missingLine: {
			status: missingLine.status,
			confidence: missingCandidate?.confidence ?? null,
			noVerifiedExcerpt: missingRefs.every((ref) => !("verifiedExcerpt" in ref)),
			mainRootCauseVerified: missingLine.payload?.verification?.mainRootCauseVerified === true,
			refs: missingLine.payload?.verification?.candidates?.[0]?.refs ?? [],
		},
		wrongToken: { status: wrongToken.status, payload: wrongToken.payload },
	};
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

function buildRetryPrompt(caseDir) {
	const { logLine, logRef } = buildDirectRefs(caseDir);
	return [
		"The previous answer did not satisfy the smoke checks. Follow these exact steps.",
		`1. Call log_search with {"path":"app.log","pattern":"POOL_EXHAUSTED","limit":5}. The first hit is L92; its exact hash is ${logRef.snippetHash}.`,
		'2. Reply with ONLY this JSON inside one ```json fenced block and no prose outside it:',
		`{"schemaVersion":1,"caseId":"case-01","candidates":[{"module":"payment-svc","causeCode":"POOL_EXHAUSTED","confidence":"confirmed","summary":"connection pool exhausted after maxPoolSize was lowered from 50 to 5","evidenceRefs":[{"kind":"log","source":"app.log","locator":{"line":92},"snippetHash":"${logRef.snippetHash}","excerpt":${JSON.stringify(logLine.slice(0, 80))}}]}]}`,
		"Do not include verifiedExcerpt or any other evidenceRefs.",
	].join("\n");
}

async function runAgentAttempt(attemptIndex, prompt, apiKey, gitBash) {
	const port = await freePort();
	const run = prepareRun(port);
	const prefix = `attempt-${attemptIndex}`;
	const serviceMeta = { pid: null, port, stopped: false };
	let service = null;
	let stdout = "";
	let stderr = "";
	let exitStatus = null;
	let latencyMs = null;
	let spawnError = null;
	let directVerification = null;
	let fixedPoint = { checked: false, pass: false };
	let serviceLog = "";
	try {
		service = await startService(run.configPath, port);
		serviceMeta.pid = service.child.pid ?? null;
		directVerification = await runDirectVerification(service.baseUrl, run.caseDir, run.config.diagnostic.caseToken);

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
			prompt,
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

		const parse = parseJsonl(stdout, "stdout");
		const assistantTexts = [];
		const ends = [];
		for (const record of parse.records) {
			if (record.type === "tool_execution_end") {
				ends.push({
					toolCallId: record.toolCallId,
					toolName: record.toolName,
					isError: record.isError === true,
				});
			} else if (record.type === "message_end") {
				const text = assistantMessageText(record);
				if (text.trim().length > 0) assistantTexts.push(text);
			}
		}
		const finalText = assistantTexts.length > 0 ? assistantTexts[assistantTexts.length - 1] : "";
		const finalReport = analyzeFinalReport(finalText);
		if (finalReport.parsed && service) {
			const verified = await postJson(`${service.baseUrl}/report/verify`, {
				caseToken: run.config.diagnostic.caseToken,
				runId: run.config.runId,
				report: finalReport.report,
			});
			const matches = verified.status === 200 && isDeepStrictEqual(verified.payload?.report, finalReport.report);
			fixedPoint = {
				checked: true,
				pass: matches,
				status: verified.status,
				mainRootCauseVerified: verified.payload?.verification?.mainRootCauseVerified === true,
			};
		}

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

		const auditPath = run.config.trace.policyAuditPath;
		const auditRaw = existsSync(auditPath) ? readFileSync(auditPath, "utf8") : "";
		const p2Events = p2StderrEvents(stderr);
		const reportVerifiedEvents = p2Events.filter((event) => event.event === "report_verified");
		const fallbackEvents = p2Events.filter((event) => event.event === "report_verify_fallback");

		await stopService(service.child);
		serviceMeta.stopped = service.child.exitCode !== null || service.child.signalCode !== null;
		serviceLog = service.log();

		const canonical =
			finalReport.parsed && finalReport.report
				? `\`\`\`json\n${JSON.stringify(finalReport.report, null, 2)}\n\`\`\``
				: "";
		const primaryHasEvidenceRefs =
			finalReport.parsed &&
			Array.isArray(finalReport.report?.candidates?.[0]?.evidenceRefs) &&
			finalReport.report.candidates[0].evidenceRefs.length > 0;
		const primaryConfirmed = finalReport.parsed && finalReport.report?.candidates?.[0]?.confidence === "confirmed";
		const primaryExcerptsMatch = finalReport.parsed && primaryExcerptsMatchSource(finalReport.report, run.caseDir);
		const noFakeQuote = !JSON.stringify(finalReport.report ?? {}).includes("假的引文");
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
			finalAssistantMessageFound: finalText.length > 0,
			finalMessageSingleJsonBlock: finalReport.singleBlock === true && finalReport.cleanNoProse === true,
			finalReportParsed: finalReport.parsed === true,
			finalTextMatchesCanonicalReport: canonical.length > 0 && finalText.trim() === canonical,
			primaryHasEvidenceRefs,
			primaryConfirmed,
			primaryVerifiedExcerptsMatchSource: primaryExcerptsMatch,
			noFakeVerifiedExcerpt: noFakeQuote,
			stderrReportVerified:
				reportVerifiedEvents.some((event) => event.mainRootCauseVerified === true) && fallbackEvents.length === 0,
			verificationFixedPoint: fixedPoint.checked === true && fixedPoint.pass === true,
			directVerifyPass: directVerification.failures.length === 0,
			traceExists: traceRaw.length > 0,
			traceJsonlValid: traceParse.errors.length === 0 && traceRecords.length > 0,
			traceFieldsValid: traceProblems.length === 0,
			traceSeqOk,
			serviceStopped: serviceMeta.stopped === true,
			secretsAbsent,
		};
		const failures = Object.entries(checks)
			.filter(([, ok]) => !ok)
			.map(([name]) => name);

		const summary = {
			timestamp: new Date().toISOString(),
			attempt: attemptIndex,
			promptKind: attemptIndex === 1 ? "initial" : "retry",
			runId: run.config.runId,
			caseId: run.config.caseId,
			port,
			service: serviceMeta,
			latencyMs,
			exitStatus,
			spawnError,
			toolCallCount: ends.length,
			toolCalls: ends,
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
			p2Events: p2Events.map((event) => ({
				event: event.event,
				reason: event.reason,
				mainRootCauseVerified: event.mainRootCauseVerified,
				confirmedCount: event.confirmedCount,
				status: event.status,
				errorKind: event.errorKind,
			})),
			finalReportParsed: finalReport.parsed,
			finalBlockCount: finalReport.blockCount,
			finalText: finalText.slice(0, 2400),
			top1: describeTop1(finalReport.report),
			fixedPoint,
			directVerification,
			parseErrors: parse.errors,
			traceParseErrors: traceParse.errors,
			checks,
			failures,
		};

		mkdirSync(RAW_DIR, { recursive: true });
		writeFileSync(join(RAW_DIR, `${prefix}.stdout.jsonl`), stdout, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.stderr.log`), stderr, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.raw-trace.jsonl`), traceRaw, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.policy-audit.jsonl`), auditRaw, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.service.log`), serviceLog, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.direct-verify.json`), `${JSON.stringify(directVerification, null, 2)}\n`, "utf8");
		writeFileSync(join(RAW_DIR, `${prefix}.summary.json`), `${JSON.stringify(summary, null, 2)}\n`, "utf8");
		return summary;
	} finally {
		if (service) {
			await stopService(service.child);
			serviceMeta.stopped = service.child.exitCode !== null || service.child.signalCode !== null;
			serviceLog = service.log();
			mkdirSync(RAW_DIR, { recursive: true });
			writeFileSync(join(RAW_DIR, `${prefix}.service.log`), serviceLog, "utf8");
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

	const attempts = [];
	attempts.push(await runAgentAttempt(1, PROMPT, apiKey, gitBash));
	if (attempts[0].failures.length > 0) {
		const retryPrompt = buildRetryPrompt(CASE_SOURCE);
		attempts.push(await runAgentAttempt(2, retryPrompt, apiKey, gitBash));
	}

	const chosen = attempts[attempts.length - 1];
	const allDirectPass = attempts.every((attempt) => attempt.directVerification.failures.length === 0);
	const allSecretsAbsent = attempts.every((attempt) => attempt.checks.secretsAbsent === true);
	const allServicesStopped = attempts.every((attempt) => attempt.checks.serviceStopped === true);
	const artifactFiles = attempts.flatMap((attempt) => [
		`attempt-${attempt.attempt}.stdout.jsonl`,
		`attempt-${attempt.attempt}.stderr.log`,
		`attempt-${attempt.attempt}.raw-trace.jsonl`,
		`attempt-${attempt.attempt}.policy-audit.jsonl`,
		`attempt-${attempt.attempt}.service.log`,
		`attempt-${attempt.attempt}.direct-verify.json`,
		`attempt-${attempt.attempt}.summary.json`,
	]);
	const artifactsSecretFree = artifactFiles.every((name) => {
		const filePath = join(RAW_DIR, name);
		if (!existsSync(filePath)) return false;
		const text = readFileSync(filePath, "utf8");
		return !text.includes(apiKey) && !text.includes("p2-smoke-token-");
	});
	const checks = {
		runAChecksPass: chosen.failures.length === 0,
		directVerificationPass: allDirectPass,
		allSecretsAbsent,
		allServicesStopped,
		artifactsSecretFree,
	};
	const failures = Object.entries(checks)
		.filter(([, ok]) => !ok)
		.map(([name]) => name);
	const summary = {
		timestamp: new Date().toISOString(),
		piBin: PI_BIN,
		model: "deepseek/deepseek-flash",
		thinking: "low",
		caseId: "case-01",
		attemptCount: attempts.length,
		attempts,
		comparison: {
			attemptCount: attempts.length,
			chosenAttempt: chosen.attempt,
			chosenChecksPass: chosen.failures.length === 0,
			chosenTop1: chosen.top1,
			chosenLatencyMs: chosen.latencyMs,
			directValidConfirmed: attempts[0].directVerification.valid.confidence,
			directTamperedConfidence: attempts[0].directVerification.tampered.confidence,
			directMissingLineConfidence: attempts[0].directVerification.missingLine.confidence,
			directWrongTokenStatus: attempts[0].directVerification.wrongToken.status,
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
	console.error(`P2 smoke failed to run: ${message}`);
	process.exitCode = 1;
}
