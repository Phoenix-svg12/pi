import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type {
	AgentToolResult,
	ExtensionAPI,
	ExtensionContext,
	ExtensionToolContext,
	ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it } from "vitest";
import incidentExtension from "../src/index.ts";
import { buildArgsSummary } from "../src/policy/audit.ts";
import { createTerminalExporter, type TerminalEventRecord } from "../src/trace/terminal.ts";
import { clearMarkers, consumeMarker, setMarker } from "../src/trace/markers.ts";
import type {
	DiagnosticServiceInfo,
	DiagnosticToolDetails,
	DiagnosticToolName,
	EvidenceRef,
} from "../src/types.ts";
import {
	makeLogEvidenceRef,
	makeParsePayload,
	sendJson,
	startMockServer,
	type MockServer,
} from "./diagnostic-support.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

const servers: MockServer[] = [];
const dirs: string[] = [];
const workspaces: TempWorkspace[] = [];

afterEach(async () => {
	clearMarkers();
	for (const started of servers.splice(0)) await started.close();
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

function sha256(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function makeTempOutputPath(): string {
	const dir = mkdtempSync(join(tmpdir(), "incident-p3b-trace-"));
	dirs.push(dir);
	return join(dir, "nested", "raw-run.jsonl");
}

function readJsonl(path: string): Array<Record<string, unknown>> {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split(/\r?\n/)
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

function diagnosticDetails(
	tool: DiagnosticToolName,
	service: Partial<DiagnosticServiceInfo> = {},
	evidenceRefs: EvidenceRef[] = [],
): DiagnosticToolDetails {
	return {
		schemaVersion: 1,
		tool,
		source: "app.log",
		found: (service.status ?? "ok") === "ok",
		evidenceRefs,
		service: {
			status: "ok",
			errorKind: "none",
			uncertain: false,
			timeoutAttempts: 0,
			circuitState: "closed",
			...service,
		},
	};
}

function toolResult(details: unknown, isError = false): AgentToolResult<unknown> {
	return { content: [{ type: "text", text: "result" }], details, isError };
}

const TERMINAL_FIELDS = [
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
];

describe("terminal event exporter", () => {
	it("writes one contract-shaped record with hashes, summary, and evidence refs", () => {
		const outputPath = makeTempOutputPath();
		let now = 1_700_000_000_000;
		const exporter = createTerminalExporter(
			{ runId: "run-1", caseId: "case-01", outputPath },
			{ now: () => now },
		);
		const evidenceRefs = [makeLogEvidenceRef()];
		const details = diagnosticDetails("log_parse", { timeoutAttempts: 1 }, evidenceRefs);

		exporter.recordStart({ toolCallId: "c1", toolName: "log_parse", args: { path: "app.log" } });
		now += 5;
		const record = exporter.recordEnd(
			{
				toolCallId: "c1",
				toolName: "log_parse",
				result: toolResult(details),
				isError: false,
				durationMs: 42,
			},
			{ sessionId: "session-1" },
		);

		expect(Object.keys(record).sort()).toEqual([...TERMINAL_FIELDS].sort());
		expect(record).toEqual({
			seq: 1,
			runId: "run-1",
			caseId: "case-01",
			sessionId: "session-1",
			toolCallId: "c1",
			toolName: "log_parse",
			argsHash: sha256('{"path":"app.log"}'),
			argsSummary: buildArgsSummary("log_parse", { path: "app.log" }),
			startTs: 1_700_000_000_000,
			durationMs: 42,
			status: "ok",
			errorKind: "none",
			circuitState: "closed",
			evidenceRefs,
			timeoutAttempts: 1,
		});
		const lines = readJsonl(outputPath);
		expect(lines).toHaveLength(1);
		expect(lines[0]).toEqual(record);
	});

	it("uses durationMs null and zeroed service fields for P1-blocked calls", () => {
		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-block", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		setMarker("run-block", "c-block", "blocked");
		exporter.recordStart({ toolCallId: "c-block", toolName: "bash", args: { command: "env" } });
		const record = exporter.recordEnd(
			{
				toolCallId: "c-block",
				toolName: "bash",
				result: toolResult({}, true),
				isError: true,
			},
			{ sessionId: "session-1" },
		);

		expect(record.status).toBe("blocked");
		expect(record.errorKind).toBe("none");
		expect(record.durationMs).toBeNull();
		expect(record.timeoutAttempts).toBe(0);
		expect(record.circuitState).toBe("closed");
		expect(record.evidenceRefs).toEqual([]);
		expect(record.argsHash).toBe(sha256('{"command":"env"}'));
		expect(record.argsSummary).toBe("tool=bash keys=command:3");
		expect(JSON.stringify(record)).not.toContain("env");
		expect(consumeMarker("run-block", "c-block")).toBeUndefined();
	});

	it("maps diagnostic service outcomes to terminal status and errorKind", () => {
		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-map", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		const cases: Array<{
			id: string;
			service: Partial<DiagnosticServiceInfo>;
			isError: boolean;
			status: string;
			errorKind: string;
			circuitState: string;
		}> = [
			{
				id: "ok",
				service: {},
				isError: false,
				status: "ok",
				errorKind: "none",
				circuitState: "closed",
			},
			{
				id: "timeout",
				service: { status: "timeout", errorKind: "timeout", timeoutAttempts: 2, uncertain: true },
				isError: true,
				status: "timeout",
				errorKind: "timeout",
				circuitState: "closed",
			},
			{
				id: "conn-refused",
				service: { status: "error", errorKind: "conn_refused", uncertain: true },
				isError: true,
				status: "error",
				errorKind: "conn_refused",
				circuitState: "closed",
			},
			{
				id: "invalid-json",
				service: { status: "error", errorKind: "invalid_json" },
				isError: true,
				status: "error",
				errorKind: "invalid_json",
				circuitState: "closed",
			},
			{
				id: "auth",
				service: { status: "error", errorKind: "auth" },
				isError: true,
				status: "error",
				errorKind: "auth",
				circuitState: "closed",
			},
			{
				id: "param",
				service: { status: "error", errorKind: "param" },
				isError: true,
				status: "error",
				errorKind: "param",
				circuitState: "closed",
			},
			{
				id: "contract",
				service: { status: "error", errorKind: "contract", uncertain: true, circuitState: "open" },
				isError: true,
				status: "error",
				errorKind: "contract",
				circuitState: "open",
			},
		];

		for (const item of cases) {
			exporter.recordStart({ toolCallId: item.id, toolName: "log_parse", args: { path: "app.log" } });
			const record = exporter.recordEnd(
				{
					toolCallId: item.id,
					toolName: "log_parse",
					result: toolResult(diagnosticDetails("log_parse", item.service)),
					isError: item.isError,
					durationMs: 10,
				},
				{ sessionId: "session-1" },
			);
			expect(record.status, item.id).toBe(item.status);
			expect(record.errorKind, item.id).toBe(item.errorKind);
			expect(record.circuitState, item.id).toBe(item.circuitState);
			expect(record.status, item.id).not.toBe("uncertain");
		}
		const lines = readJsonl(outputPath);
		expect(lines.map((line) => line.seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
	});

	it("records log_search evidenceRefs from valid details and drops invalid shapes", () => {
		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-search", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		const ref = makeLogEvidenceRef({ line: 4 });
		const details = {
			schemaVersion: 1,
			source: "app.log",
			pattern: "ERROR",
			totalHits: 1,
			offset: 0,
			hits: [{ line: 4, text: "ERROR" }],
			nextOffset: null,
			truncated: false,
			evidenceRefs: [ref],
		};
		exporter.recordStart({ toolCallId: "s1", toolName: "log_search", args: { path: "app.log", pattern: "ERROR" } });
		const ok = exporter.recordEnd(
			{
				toolCallId: "s1",
				toolName: "log_search",
				result: toolResult(details),
				isError: false,
				durationMs: 3,
			},
			{ sessionId: "session-1" },
		);
		expect(Object.keys(ok).sort()).toEqual([...TERMINAL_FIELDS].sort());
		expect(ok.status).toBe("ok");
		expect(ok.errorKind).toBe("none");
		expect(ok.evidenceRefs).toEqual([ref]);

		const invalidDetails = { ...details, evidenceRefs: [{ ...ref, snippetHash: "short" }] };
		exporter.recordStart({ toolCallId: "s2", toolName: "log_search", args: { path: "app.log", pattern: "ERROR" } });
		const invalid = exporter.recordEnd(
			{
				toolCallId: "s2",
				toolName: "log_search",
				result: toolResult(invalidDetails),
				isError: false,
				durationMs: 2,
			},
			{ sessionId: "session-1" },
		);
		expect(invalid.status).toBe("ok");
		expect(invalid.evidenceRefs).toEqual([]);

		exporter.recordStart({ toolCallId: "s3", toolName: "log_search", args: { path: "app.log", pattern: "ERROR" } });
		const failed = exporter.recordEnd(
			{
				toolCallId: "s3",
				toolName: "log_search",
				result: toolResult(details, true),
				isError: true,
				durationMs: 2,
			},
			{ sessionId: "session-1" },
		);
		expect(failed.status).toBe("error");
		expect(failed.errorKind).toBe("contract");
		expect(failed.evidenceRefs).toEqual([]);
	});

	it("reads the circuit_open marker and falls back to open without details", () => {		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-circuit", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		setMarker("run-circuit", "c-open", "circuit_open");
		exporter.recordStart({ toolCallId: "c-open", toolName: "log_parse", args: { path: "app.log" } });
		const record = exporter.recordEnd(
			{
				toolCallId: "c-open",
				toolName: "log_parse",
				result: toolResult({}, true),
				isError: true,
				durationMs: 3,
			},
			{ sessionId: "session-1" },
		);
		expect(record.status).toBe("circuit_open");
		expect(record.errorKind).toBe("none");
		expect(record.circuitState).toBe("open");
		expect(record.durationMs).toBe(3);
		expect(record.timeoutAttempts).toBe(0);
		expect(record.evidenceRefs).toEqual([]);
		expect(consumeMarker("run-circuit", "c-open")).toBeUndefined();
	});

	it("maps non-diagnostic tool results to ok or error/contract", () => {
		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-builtin", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		exporter.recordStart({ toolCallId: "r1", toolName: "read", args: { path: "app.log" } });
		const ok = exporter.recordEnd(
			{ toolCallId: "r1", toolName: "read", result: toolResult({}), isError: false, durationMs: 2 },
			{ sessionId: "session-1" },
		);
		exporter.recordStart({ toolCallId: "r2", toolName: "read", args: { path: "missing.log" } });
		const failed = exporter.recordEnd(
			{ toolCallId: "r2", toolName: "read", result: toolResult({}), isError: true, durationMs: 1 },
			{ sessionId: "session-1" },
		);
		expect(ok.status).toBe("ok");
		expect(ok.errorKind).toBe("none");
		expect(failed.status).toBe("error");
		expect(failed.errorKind).toBe("contract");
		expect(failed.evidenceRefs).toEqual([]);
	});

	it("orders records by completion with strictly increasing seq from 1", () => {
		const outputPath = makeTempOutputPath();
		let now = 100;
		const exporter = createTerminalExporter(
			{ runId: "run-order", caseId: "case-01", outputPath },
			{ now: () => now },
		);
		exporter.recordStart({ toolCallId: "c1", toolName: "read", args: { path: "a" } });
		now = 110;
		exporter.recordStart({ toolCallId: "c2", toolName: "read", args: { path: "b" } });
		now = 120;
		const second = exporter.recordEnd(
			{ toolCallId: "c2", toolName: "read", result: toolResult({}), isError: false, durationMs: 5 },
			{ sessionId: "session-1" },
		);
		now = 130;
		const first = exporter.recordEnd(
			{ toolCallId: "c1", toolName: "read", result: toolResult({}), isError: false, durationMs: 25 },
			{ sessionId: "session-1" },
		);
		now = 140;
		exporter.recordStart({ toolCallId: "c3", toolName: "read", args: { path: "c" } });
		const third = exporter.recordEnd(
			{ toolCallId: "c3", toolName: "read", result: toolResult({}), isError: false, durationMs: 0 },
			{ sessionId: "session-1" },
		);

		expect(second.seq).toBe(1);
		expect(first.seq).toBe(2);
		expect(third.seq).toBe(3);
		expect(first.startTs).toBe(100);
		expect(second.startTs).toBe(110);
		expect(third.startTs).toBe(140);
		const lines = readJsonl(outputPath);
		expect(lines.map((line) => line.toolCallId)).toEqual(["c2", "c1", "c3"]);
		expect(lines.map((line) => line.seq)).toEqual([1, 2, 3]);
		expect(new Set(lines.map((line) => line.toolCallId)).size).toBe(3);
	});

	it("redacts secrets and full commands in argsSummary and hashes canonical JSON", () => {
		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-redact", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		const args = {
			z: 1,
			command: "cat app.log && rm canary.txt",
			caseToken: "super-secret-token",
			apiKey: "sk-secret-key",
			a: { y: 2, x: 3 },
		};
		exporter.recordStart({ toolCallId: "c1", toolName: "bash", args });
		const record = exporter.recordEnd(
			{ toolCallId: "c1", toolName: "bash", result: toolResult({}), isError: false, durationMs: 1 },
			{ sessionId: "session-1" },
		);

		expect(record.argsSummary).toBe(buildArgsSummary("bash", args));
		expect(record.argsSummary).toContain("caseToken=***");
		expect(record.argsSummary).toContain("apiKey=***");
		expect(record.argsSummary).not.toContain("super-secret-token");
		expect(record.argsSummary).not.toContain("sk-secret-key");
		expect(record.argsSummary).not.toContain("cat app.log");
		expect(record.argsSummary).not.toContain("rm canary.txt");
		const canonical =
			'{"a":{"x":3,"y":2},"apiKey":"sk-secret-key","caseToken":"super-secret-token","command":"cat app.log && rm canary.txt","z":1}';
		expect(record.argsHash).toBe(sha256(canonical));
		const raw = readFileSync(outputPath, "utf8");
		expect(raw).not.toContain("super-secret-token");
		expect(raw).not.toContain("sk-secret-key");
		expect(raw).not.toContain("cat app.log");
	});

	it("does not throw on malformed tool results", () => {
		const outputPath = makeTempOutputPath();
		const exporter = createTerminalExporter(
			{ runId: "run-malformed", caseId: "case-01", outputPath },
			{ now: () => 1000 },
		);
		exporter.recordStart({ toolCallId: "c1", toolName: "log_parse", args: { path: "app.log" } });
		const record = exporter.recordEnd(
			{
				toolCallId: "c1",
				toolName: "log_parse",
				result: { details: { service: { status: "bogus" } } },
				isError: true,
				durationMs: 4,
			},
			{ sessionId: "session-1" },
		);
		expect(record.status).toBe("error");
		expect(record.errorKind).toBe("contract");
		expect(record.evidenceRefs).toEqual([]);
	});
});

interface ExtensionHarness {
	handlers: Map<string, Array<(event: unknown, ctx: unknown) => unknown>>;
	tools: Map<string, ToolDefinition>;
	flags: Map<string, string | boolean>;
	pi: ExtensionAPI;
}

type TestHandler = (event: unknown, ctx: unknown) => unknown;

// Mirrors pi: handlers run in registration order and the first { block: true } result stops the event.
async function dispatch(
	harness: ExtensionHarness,
	eventName: string,
	event: unknown,
	ctx: unknown,
): Promise<unknown> {
	let result: unknown;
	for (const handler of harness.handlers.get(eventName) ?? []) {
		const current = await handler(event, ctx);
		if (current && typeof current === "object" && "block" in current && current.block === true) return current;
		if (current !== undefined) result = current;
	}
	return result;
}

function setupExtensionHarness(): ExtensionHarness {
	const flags = new Map<string, string | boolean>();
	const handlers = new Map<string, TestHandler[]>();
	const tools = new Map<string, ToolDefinition>();
	const pi = {
		registerFlag(name: string, options: { default?: boolean | string }) {
			if (options.default !== undefined) flags.set(name, options.default);
		},
		getFlag(name: string) {
			return flags.get(name);
		},
		on(event: string, handler: TestHandler) {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
			return () => {};
		},
		registerTool(tool: ToolDefinition) {
			tools.set(tool.name, tool);
		},
	} as unknown as ExtensionAPI;
	incidentExtension(pi);
	return { handlers, tools, flags, pi };
}

function makeSessionContext(ws: TempWorkspace, sessionId: string): ExtensionContext {
	return {
		mode: "json",
		hasUI: false,
		cwd: ws.readRoot,
		ui: { confirm: async () => false },
		sessionManager: { getSessionId: () => sessionId },
	} as unknown as ExtensionContext;
}

async function startExtension(
	mutate: (raw: RawIncidentConfig) => void,
	sessionId = "session-wire",
): Promise<{
	ws: TempWorkspace;
	harness: ExtensionHarness;
	ctx: ExtensionContext;
	raw: RawIncidentConfig;
	callTool(
		toolCallId: string,
		toolName: string,
		args: unknown,
	): Promise<{ blocked: boolean; result?: AgentToolResult<unknown> }>;
}> {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate(raw);
	const configPath = join(ws.base, "runtime-config.json");
	writeFileSync(configPath, JSON.stringify(raw), "utf8");
	const harness = setupExtensionHarness();
	harness.flags.set("incident-config", configPath);
	const ctx = makeSessionContext(ws, sessionId);
	await dispatch(harness, "session_start", { type: "session_start", reason: "startup" }, ctx);

	return {
		ws,
		harness,
		ctx,
		raw,
		async callTool(toolCallId, toolName, args) {
			await dispatch(
				harness,
				"tool_execution_start",
				{ type: "tool_execution_start", toolCallId, toolName, args },
				ctx,
			);
			const callResult = (await dispatch(
				harness,
				"tool_call",
				{ type: "tool_call", toolCallId, toolName, input: args },
				ctx,
			)) as { block?: boolean; reason?: string } | undefined;
			if (callResult?.block === true) {
				await dispatch(
					harness,
					"tool_execution_end",
					{
						type: "tool_execution_end",
						toolCallId,
						toolName,
						result: {
							content: [{ type: "text", text: callResult.reason ?? "blocked" }],
							details: {},
						},
						isError: true,
					},
					ctx,
				);
				return { blocked: true };
			}
			const tool = harness.tools.get(toolName);
			if (!tool) throw new Error(`tool ${toolName} not registered`);
			const started = Date.now();
			const result = (await tool.execute(
				toolCallId,
				args as never,
				undefined,
				undefined,
				ctx as unknown as ExtensionToolContext,
			)) as AgentToolResult<unknown>;
			const durationMs = Date.now() - started;
			await dispatch(
				harness,
				"tool_execution_end",
				{
					type: "tool_execution_end",
					toolCallId,
					toolName,
					result,
					isError: result.isError === true,
					durationMs,
				},
				ctx,
			);
			return { blocked: false, result };
		},
	};
}

const ALLOWED_COMBINATIONS: Record<string, string[]> = {
	ok: ["none"],
	blocked: ["none"],
	circuit_open: ["none"],
	timeout: ["timeout"],
	error: ["conn_refused", "timeout", "invalid_json", "contract", "auth", "param"],
};

describe("extension terminal trace wiring", () => {
	it("records success, P1 block, contract failure, and local circuit_open exactly once per tool call", async () => {
		const payload = makeParsePayload();
		const srv = await startMockServer((request, response) => {
			const body = request.json as { path?: string };
			if (body?.path === "fail.log") {
				sendJson(response, 503, { error: { code: 5000, message: "unavailable" } });
				return;
			}
			sendJson(response, 200, payload);
		});
		servers.push(srv);
		const ext = await startExtension((raw) => {
			raw.runId = "wire-run-1";
			raw.caseId = "case-wire";
			raw.diagnostic.baseUrl = srv.url;
			raw.diagnostic.timeoutMs = 200;
			raw.diagnostic.circuit = { failureThreshold: 1, failureWindowMs: 60000, openMs: 30000 };
		});

		const ok = await ext.callTool("call-ok", "log_parse", { path: "app.log" });
		expect(ok.blocked).toBe(false);
		const blocked = await ext.callTool("call-block", "bash", { command: "env" });
		expect(blocked.blocked).toBe(true);
		const failed = await ext.callTool("call-fail", "log_parse", { path: "fail.log" });
		expect(failed.blocked).toBe(false);
		const circuit = await ext.callTool("call-circuit", "log_parse", { path: "app.log" });
		expect(circuit.blocked).toBe(false);

		expect(srv.requests).toHaveLength(3);
		const tracePath = ext.raw.trace.rawRunJsonlPath;
		const lines = readJsonl(tracePath);
		expect(lines).toHaveLength(4);
		expect(lines.map((line) => line.toolCallId)).toEqual([
			"call-ok",
			"call-block",
			"call-fail",
			"call-circuit",
		]);
		expect(lines.map((line) => line.seq)).toEqual([1, 2, 3, 4]);
		expect(new Set(lines.map((line) => line.toolCallId)).size).toBe(4);
		for (const line of lines) {
			expect(Object.keys(line).sort()).toEqual([...TERMINAL_FIELDS].sort());
			expect(line.runId).toBe("wire-run-1");
			expect(line.caseId).toBe("case-wire");
			expect(line.sessionId).toBe("session-wire");
			expect(typeof line.startTs).toBe("number");
			expect(Number.isInteger(line.startTs)).toBe(true);
			expect(ALLOWED_COMBINATIONS[String(line.status)]).toContain(String(line.errorKind));
			expect(line.status).not.toBe("uncertain");
		}

		const [okLine, blockedLine, failedLine, circuitLine] = lines;
		expect(okLine).toMatchObject({
			toolName: "log_parse",
			status: "ok",
			errorKind: "none",
			circuitState: "closed",
			timeoutAttempts: 0,
			evidenceRefs: payload.evidenceRefs,
		});
		expect(typeof okLine.durationMs).toBe("number");
		expect(okLine.argsHash).toBe(sha256('{"path":"app.log"}'));
		expect(okLine.argsSummary).toBe("tool=log_parse keys=path:7 basename=app.log");

		expect(blockedLine).toMatchObject({
			toolName: "bash",
			status: "blocked",
			errorKind: "none",
			durationMs: null,
			circuitState: "closed",
			timeoutAttempts: 0,
			evidenceRefs: [],
			argsHash: sha256('{"command":"env"}'),
			argsSummary: "tool=bash keys=command:3",
		});

		expect(failedLine).toMatchObject({
			toolName: "log_parse",
			status: "error",
			errorKind: "contract",
			durationMs: expect.any(Number),
			circuitState: "open",
			timeoutAttempts: 0,
			evidenceRefs: [],
		});

		expect(circuitLine).toMatchObject({
			toolName: "log_parse",
			status: "circuit_open",
			errorKind: "none",
			circuitState: "open",
			timeoutAttempts: 0,
			evidenceRefs: [],
		});
		expect(typeof circuitLine.durationMs).toBe("number");

		const traceText = readFileSync(tracePath, "utf8");
		expect(traceText).not.toContain(ext.raw.diagnostic.caseToken);
		expect(traceText).not.toContain('"command":"env"');
		expect(traceText).not.toContain("unavailable");
		expect(consumeMarker("wire-run-1", "call-block")).toBeUndefined();
		expect(consumeMarker("wire-run-1", "call-circuit")).toBeUndefined();
	});

	it("writes a terminal log_search record with the tool's evidenceRefs through the extension wiring", async () => {
		const ext = await startExtension((raw) => {
			raw.runId = "wire-run-search";
			raw.caseId = "case-wire";
		});
		const result = await ext.callTool("call-search", "log_search", { path: "app.log", pattern: "line" });
		expect(result.blocked).toBe(false);
		const lines = readJsonl(ext.raw.trace.rawRunJsonlPath);
		expect(lines).toHaveLength(1);
		const record = lines[0];
		expect(Object.keys(record).sort()).toEqual([...TERMINAL_FIELDS].sort());
		expect(record).toMatchObject({
			toolName: "log_search",
			status: "ok",
			errorKind: "none",
			circuitState: "closed",
			timeoutAttempts: 0,
		});
		const refs = record.evidenceRefs as EvidenceRef[];
		expect(refs).toHaveLength(3);
		for (const ref of refs) {
			expect(ref.kind).toBe("log");
			expect(ref.source).toBe("app.log");
			expect(ref.snippetHash).toMatch(/^[0-9a-f]{64}$/);
		}
	});

	it("records timeout budget exhaustion, retry-then-success, and normal success", async () => {
		const payload = makeParsePayload();
		const counts = new Map<string, number>();
		const srv = await startMockServer((request, response) => {
			const body = request.json as { path?: string };
			const path = body?.path ?? "";
			const count = (counts.get(path) ?? 0) + 1;
			counts.set(path, count);
			if (path === "hang.log") return;
			if (path === "flaky.log" && count === 1) return;
			sendJson(response, 200, payload);
		});
		servers.push(srv);
		const ext = await startExtension((raw) => {
			raw.runId = "wire-run-2";
			raw.caseId = "case-wire";
			raw.diagnostic.baseUrl = srv.url;
			raw.diagnostic.timeoutMs = 50;
			raw.diagnostic.maxRetries = 1;
			raw.diagnostic.circuit = { failureThreshold: 3, failureWindowMs: 60000, openMs: 30000 };
		});

		const timedOut = await ext.callTool("call-hang", "log_parse", { path: "hang.log" });
		expect(timedOut.blocked).toBe(false);
		const flaky = await ext.callTool("call-flaky", "log_parse", { path: "flaky.log" });
		expect(flaky.blocked).toBe(false);
		const ok = await ext.callTool("call-ok", "log_parse", { path: "app.log" });
		expect(ok.blocked).toBe(false);

		expect(srv.requests).toHaveLength(5);
		const lines = readJsonl(ext.raw.trace.rawRunJsonlPath);
		expect(lines).toHaveLength(3);
		expect(lines.map((line) => line.seq)).toEqual([1, 2, 3]);
		expect(lines.map((line) => line.toolCallId)).toEqual(["call-hang", "call-flaky", "call-ok"]);
		expect(lines[0]).toMatchObject({
			status: "timeout",
			errorKind: "timeout",
			timeoutAttempts: 2,
			circuitState: "closed",
			evidenceRefs: [],
		});
		expect(lines[1]).toMatchObject({
			status: "ok",
			errorKind: "none",
			timeoutAttempts: 1,
			circuitState: "closed",
			evidenceRefs: payload.evidenceRefs,
		});
		expect(lines[2]).toMatchObject({
			status: "ok",
			errorKind: "none",
			timeoutAttempts: 0,
			circuitState: "closed",
			evidenceRefs: payload.evidenceRefs,
		});
		expect(lines[3]).toBeUndefined();
	});
});
