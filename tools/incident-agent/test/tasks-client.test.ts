import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext, MessageEndEvent, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it } from "vitest";
import { parseIncidentConfig } from "../src/config.ts";
import incidentExtension from "../src/index.ts";
import { createToolClassificationContext, classifyToolCall } from "../src/policy/builtin.ts";
import { ensureTaskAndSubmitForReview, type TaskClientRuntime } from "../src/tasks/client.ts";
import { sendJson, startMockServer, type MockServer } from "./diagnostic-support.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

const workspaces: TempWorkspace[] = [];
const servers: MockServer[] = [];

afterEach(async () => {
	for (const server of servers.splice(0)) await server.close();
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

function trackWorkspace(): TempWorkspace {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	return ws;
}

async function trackServer(handler: Parameters<typeof startMockServer>[0]): Promise<MockServer> {
	const server = await startMockServer(handler);
	servers.push(server);
	return server;
}

function makeReport(summary = "connection pool exhausted"): Record<string, unknown> {
	return {
		schemaVersion: 1,
		caseId: "case-01",
		candidates: [
			{
				module: "payment-svc",
				causeCode: "POOL_EXHAUSTED",
				confidence: "confirmed",
				summary,
				evidenceRefs: [
					{
						kind: "log",
						source: "app.log",
						locator: { line: 92 },
						snippetHash: "a".repeat(64),
						excerpt: "model excerpt",
					},
				],
			},
		],
	};
}

function makeTask(taskId: string, state: string): Record<string, unknown> {
	return {
		taskId,
		runId: "run-1",
		caseId: "case-01",
		state,
		sessionId: "session-1",
		sessionFile: null,
		reportJson: null,
		verificationJson: null,
		createdAt: 1,
		updatedAt: 1,
		confirmedAt: null,
		confirmedBy: null,
		confirmationNote: null,
		confirmationSource: null,
	};
}

function makeRuntime(baseUrl: string, overrides: Partial<TaskClientRuntime> = {}): TaskClientRuntime {
	return {
		baseUrl,
		caseToken: "secret-task-token",
		timeoutMs: 500,
		runId: "run-1",
		caseId: "case-01",
		sessionId: "session-1",
		features: { P8_TASK_STATE_ENABLED: true, P8_COMPLETION_GATE_ENABLED: true },
		...overrides,
	};
}

function reportBlock(report: Record<string, unknown>): string {
	return `\`\`\`json\n${JSON.stringify(report, null, 2)}\n\`\`\``;
}

function assistantMessageEvent(text: string): MessageEndEvent {
	return {
		type: "message_end",
		message: {
			role: "assistant",
			content: [{ type: "text", text }],
			api: "test",
			provider: "test",
			model: "test",
			usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			stopReason: "stop",
			timestamp: 1,
		},
	} as unknown as MessageEndEvent;
}

interface ExtensionHarness {
	flags: Map<string, string | boolean>;
	tools: string[];
	dispatch(eventName: string, event: unknown, ctx: unknown): Promise<unknown>;
}

function setupExtensionHarness(): ExtensionHarness {
	const flags = new Map<string, string | boolean>();
	const handlers = new Map<string, Array<(event: unknown, ctx: unknown) => unknown>>();
	const tools: string[] = [];
	const pi = {
		registerFlag(name: string, options: { default?: boolean | string }) {
			if (options.default !== undefined) flags.set(name, options.default);
		},
		getFlag(name: string) {
			return flags.get(name);
		},
		on(event: string, handler: (event: unknown, ctx: unknown) => unknown) {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
			return () => {};
		},
		registerTool(tool: ToolDefinition) {
			tools.push(tool.name);
		},
	} as unknown as ExtensionAPI;
	incidentExtension(pi);
	return {
		flags,
		tools,
		async dispatch(eventName, event, ctx) {
			let currentEvent = event;
			let result: unknown;
			for (const handler of handlers.get(eventName) ?? []) {
				const current = await handler(currentEvent, ctx);
				if (current !== undefined) result = current;
				// Mirror pi's emitMessageEnd: later handlers receive the message replaced by earlier ones.
				if (
					eventName === "message_end" &&
					typeof current === "object" &&
					current !== null &&
					typeof (current as { message?: unknown }).message === "object" &&
					(current as { message?: unknown }).message !== null
				) {
					currentEvent = {
						...(currentEvent as Record<string, unknown>),
						message: (current as { message: unknown }).message,
					};
				}
			}
			return result;
		},
	};
}

function makeExtensionContext(workspace: TempWorkspace): ExtensionContext {
	return {
		mode: "json",
		hasUI: false,
		cwd: workspace.readRoot,
		ui: { confirm: async () => false },
		sessionManager: {
			getSessionId: () => "session-p8",
			getSessionFile: () => "C:/sessions/p8.jsonl",
		},
	} as unknown as ExtensionContext;
}

async function startExtension(
	workspace: TempWorkspace,
	options: { baseUrl: string; mutate?: (raw: RawIncidentConfig) => void },
): Promise<{ harness: ExtensionHarness; ctx: ExtensionContext }> {
	const raw = makeRawConfig(workspace);
	raw.diagnostic.baseUrl = options.baseUrl;
	options.mutate?.(raw);
	const loaded = parseIncidentConfig(raw);
	if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
	const configPath = join(workspace.base, "runtime-config.json");
	writeFileSync(configPath, JSON.stringify(raw), "utf8");
	const harness = setupExtensionHarness();
	harness.flags.set("incident-config", configPath);
	const ctx = makeExtensionContext(workspace);
	await harness.dispatch("session_start", { type: "session_start", reason: "startup" }, ctx);
	return { harness, ctx };
}

describe("P8 task client", () => {
	it("creates the task then submits the report with field-by-field bodies and no token in URLs", async () => {
		const srv = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-run-1", "running") });
				return;
			}
			if (request.path === "/tasks/task-run-1/submit-for-review") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-run-1", "awaiting_confirm") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "unexpected path" } });
		});
		const logs: Record<string, unknown>[] = [];
		const runtime = {
			...makeRuntime(srv.url),
			root: "C:/",
			extra: "must-not-leak",
		} as TaskClientRuntime;
		const report = makeReport();
		const outcome = await ensureTaskAndSubmitForReview(runtime, report, {
			writeLog: (record) => logs.push(record),
		});

		expect(outcome).toEqual({ submitted: true, state: "awaiting_confirm" });
		expect(srv.requests).toHaveLength(2);
		expect(srv.requests[0].method).toBe("POST");
		expect(srv.requests[0].path).toBe("/tasks");
		expect(srv.requests[0].json).toEqual({
			caseToken: "secret-task-token",
			taskId: "task-run-1",
			runId: "run-1",
			caseId: "case-01",
			sessionId: "session-1",
		});
		expect(Object.keys(srv.requests[0].json as Record<string, unknown>).sort()).toEqual([
			"caseId",
			"caseToken",
			"runId",
			"sessionId",
			"taskId",
		]);
		expect(srv.requests[0].path).not.toContain("secret-task-token");
		expect(JSON.stringify(srv.requests[0].headers)).not.toContain("secret-task-token");

		expect(srv.requests[1].method).toBe("POST");
		expect(srv.requests[1].path).toBe("/tasks/task-run-1/submit-for-review");
		expect(srv.requests[1].json).toEqual({ caseToken: "secret-task-token", report });
		expect(Object.keys(srv.requests[1].json as Record<string, unknown>).sort()).toEqual([
			"caseToken",
			"report",
		]);
		expect(typeof (srv.requests[1].json as { report: unknown }).report).toBe("object");
		expect(srv.requests[1].path).not.toContain("secret-task-token");

		expect(logs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_submitted",
			state: "awaiting_confirm",
		});
		const serializedLogs = JSON.stringify(logs);
		expect(serializedLogs).not.toContain("secret-task-token");
		expect(serializedLogs).not.toContain("connection pool exhausted");
	});

	it("sends sessionFile only when a real path is supplied and never logs it", async () => {
		const srv = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-run-1", "running") });
				return;
			}
			sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-run-1", "awaiting_confirm") });
		});
		const logs: Record<string, unknown>[] = [];
		const runtime = makeRuntime(srv.url, { sessionFile: "C:/sessions/local-only.jsonl" });
		const outcome = await ensureTaskAndSubmitForReview(runtime, makeReport(), {
			writeLog: (record) => logs.push(record),
		});
		expect(outcome).toEqual({ submitted: true, state: "awaiting_confirm" });
		expect((srv.requests[0].json as Record<string, unknown>).sessionFile).toBe("C:/sessions/local-only.jsonl");
		expect(JSON.stringify(logs)).not.toContain("local-only.jsonl");
	});

	it.each([
		[
			"completion_gate_disabled",
			{ P8_TASK_STATE_ENABLED: true, P8_COMPLETION_GATE_ENABLED: false },
		],
		[
			"task_state_disabled",
			{ P8_TASK_STATE_ENABLED: false, P8_COMPLETION_GATE_ENABLED: true },
		],
	])("makes zero HTTP calls when %s", async (reason, features) => {
		let calls = 0;
		const fetchFn = (() => {
			calls += 1;
			return Promise.reject(new Error("unexpected fetch"));
		}) as typeof fetch;
		const outcome = await ensureTaskAndSubmitForReview(
			makeRuntime("http://127.0.0.1:1", { features }),
			makeReport(),
			{ fetchFn, writeLog: () => {} },
		);
		expect(outcome).toEqual({ submitted: false, reason });
		expect(calls).toBe(0);
	});

	it("returns submitted:false without throwing when the server rejects the gate (409)", async () => {
		const srv = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-run-1", "running") });
				return;
			}
			sendJson(response, 409, {
				error: {
					code: 4010,
					message: "primary root cause evidence verification failed",
					reason: "gate_rejected",
					state: "running",
					failedRefs: [0],
				},
			});
		});
		const logs: Record<string, unknown>[] = [];
		const outcome = await ensureTaskAndSubmitForReview(makeRuntime(srv.url), makeReport(), {
			writeLog: (record) => logs.push(record),
		});
		expect(outcome).toEqual({ submitted: false, reason: "gate_rejected", status: 409 });
		expect(logs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_failed",
			status: 409,
		});
		const serializedLogs = JSON.stringify(logs);
		expect(serializedLogs).not.toContain("secret-task-token");
		expect(serializedLogs).not.toContain("connection pool exhausted");
	});

	it("maps create conflicts and non-409 HTTP failures without throwing", async () => {
		const conflictServer = await trackServer((_request, response) => {
			sendJson(response, 409, {
				error: { code: 4010, message: "task metadata conflicts", reason: "conflict", state: "running" },
			});
		});
		const conflictLogs: Record<string, unknown>[] = [];
		const conflictOutcome = await ensureTaskAndSubmitForReview(
			makeRuntime(conflictServer.url),
			makeReport(),
			{ writeLog: (record) => conflictLogs.push(record) },
		);
		expect(conflictOutcome).toEqual({ submitted: false, reason: "conflict", status: 409 });
		expect(conflictServer.requests).toHaveLength(1);
		expect(conflictLogs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_failed",
			status: 409,
		});

		const serverError = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-run-1", "running") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "internal server error" } });
		});
		const errorLogs: Record<string, unknown>[] = [];
		const errorOutcome = await ensureTaskAndSubmitForReview(makeRuntime(serverError.url), makeReport(), {
			writeLog: (record) => errorLogs.push(record),
		});
		expect(errorOutcome).toEqual({ submitted: false, reason: "submit_failed", status: 500 });
		expect(errorLogs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_failed",
			status: 500,
		});
	});

	it("degrades to submitted:false on timeout, network error, and invalid response", async () => {
		const timeoutLogs: Record<string, unknown>[] = [];
		const timeoutFetch: typeof fetch = (_input, init) =>
			new Promise<Response>((_resolve, reject) => {
				init?.signal?.addEventListener("abort", () => {
					reject(new DOMException("The operation was aborted.", "AbortError"));
				});
			});
		const timeoutOutcome = await ensureTaskAndSubmitForReview(
			makeRuntime("http://127.0.0.1:1", { timeoutMs: 25 }),
			makeReport(),
			{ fetchFn: timeoutFetch, writeLog: (record) => timeoutLogs.push(record) },
		);
		expect(timeoutOutcome).toEqual({ submitted: false, reason: "timeout" });
		expect(timeoutLogs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_failed",
			errorKind: "timeout",
		});

		const networkLogs: Record<string, unknown>[] = [];
		const networkOutcome = await ensureTaskAndSubmitForReview(
			makeRuntime("http://127.0.0.1:1"),
			makeReport(),
			{
				fetchFn: () => Promise.reject(new TypeError("fetch failed")),
				writeLog: (record) => networkLogs.push(record),
			},
		);
		expect(networkOutcome).toEqual({ submitted: false, reason: "network_error" });
		expect(networkLogs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_failed",
			errorKind: "network_error",
		});

		const invalidServer = await trackServer((_request, response) => {
			response.statusCode = 200;
			response.end("not-json");
		});
		const invalidLogs: Record<string, unknown>[] = [];
		const invalidOutcome = await ensureTaskAndSubmitForReview(
			makeRuntime(invalidServer.url),
			makeReport(),
			{ writeLog: (record) => invalidLogs.push(record) },
		);
		expect(invalidOutcome).toEqual({ submitted: false, reason: "invalid_response" });
		expect(invalidLogs).toContainEqual({
			source: "incident-p8",
			event: "submit_for_review_failed",
			errorKind: "invalid_response",
		});
		expect(JSON.stringify([...timeoutLogs, ...networkLogs, ...invalidLogs])).not.toContain(
			"secret-task-token",
		);
	});
});

describe("P8 policy and extension gate wiring", () => {
	it("classifies bash `confirm --task` as L4", () => {
		const ws = trackWorkspace();
		const loaded = parseIncidentConfig(makeRawConfig(ws));
		if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
		const context = createToolClassificationContext(loaded.config);
		const decision = classifyToolCall("bash", { command: "confirm --task task-1" }, context);
		expect(decision.level).toBe("L4");
		expect(decision.reason).toMatch(/^L4:/);
	});

	it("registers no tool named confirm", () => {
		const harness = setupExtensionHarness();
		expect(harness.tools).not.toContain("confirm");
		expect(harness.tools).toContain("log_parse");
		expect(harness.tools).toContain("log_anomaly");
		expect(harness.tools).toContain("log_search");
	});

	it("submits the P2-rewritten report once on agent_settled", async () => {
		const ws = trackWorkspace();
		const original = makeReport("model report");
		const rewritten = makeReport("p2 rewritten report");
		const rewrittenRef = (rewritten.candidates as Array<Record<string, unknown>>)[0].evidenceRefs as Array<
			Record<string, unknown>
		>;
		rewrittenRef[0].verifiedExcerpt = "real source line";
		const verification = {
			caseId: "case-01",
			mainRootCauseVerified: true,
			candidates: [
				{
					index: 0,
					allVerified: true,
					hasVerified: true,
					refs: [
						{
							index: 0,
							verified: true,
							locationExists: true,
							hashMatches: true,
							sourceAllowed: true,
							verifiedExcerpt: "real source line",
						},
					],
				},
			],
		};
		const srv = await trackServer((request, response) => {
			if (request.path === "/report/verify") {
				sendJson(response, 200, { schemaVersion: 1, report: rewritten, verification });
				return;
			}
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "running") });
				return;
			}
			if (request.path === "/tasks/task-test-run-1/submit-for-review") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "awaiting_confirm") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});

		const { harness, ctx } = await startExtension(ws, { baseUrl: srv.url });
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(original)), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		// A second settle must not submit again.
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);

		expect(srv.requests.map((request) => request.path)).toEqual([
			"/report/verify",
			"/tasks",
			"/tasks/task-test-run-1/submit-for-review",
		]);
		const createBody = srv.requests[1].json as Record<string, unknown>;
		expect(createBody).toEqual({
			caseToken: "secret-case-token-xyz",
			taskId: "task-test-run-1",
			runId: "test-run-1",
			caseId: "case-test",
			sessionId: "session-p8",
			sessionFile: "C:/sessions/p8.jsonl",
		});
		expect(srv.requests[1].path).not.toContain("secret-case-token-xyz");
		const submitBody = srv.requests[2].json as Record<string, unknown>;
		expect(Object.keys(submitBody).sort()).toEqual(["caseToken", "report"]);
		const submittedReport = submitBody.report as Record<string, unknown>;
		const submittedCandidate = (submittedReport.candidates as Array<Record<string, unknown>>)[0];
		expect(submittedCandidate.summary).toBe("p2 rewritten report");
		const submittedRef = (submittedCandidate.evidenceRefs as Array<Record<string, unknown>>)[0];
		expect(submittedRef.verifiedExcerpt).toBe("real source line");
	});

	it("makes no P8 HTTP request when the completion gate is disabled", async () => {
		const ws = trackWorkspace();
		const srv = await trackServer((_request, response) => {
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});
		const { harness, ctx } = await startExtension(ws, {
			baseUrl: srv.url,
			mutate(raw) {
				raw.features.P2_ENABLED = false;
				raw.features.P8_COMPLETION_GATE_ENABLED = false;
			},
		});
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport())), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		expect(srv.requests).toHaveLength(0);
	});

	it("retries submission on a later agent_settled after a network failure", async () => {
		const ws = trackWorkspace();
		let taskCalls = 0;
		const srv = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				taskCalls += 1;
				if (taskCalls === 1) {
					response.destroy();
					return;
				}
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "running") });
				return;
			}
			if (request.path === "/tasks/task-test-run-1/submit-for-review") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "awaiting_confirm") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});
		const { harness, ctx } = await startExtension(ws, {
			baseUrl: srv.url,
			mutate(raw) {
				raw.features.P2_ENABLED = false;
			},
		});
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport())), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		expect(srv.requests.map((request) => request.path)).toEqual(["/tasks"]);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		expect(srv.requests.map((request) => request.path)).toEqual([
			"/tasks",
			"/tasks",
			"/tasks/task-test-run-1/submit-for-review",
		]);
	});

	it("resets the pending report when a later assistant message is not a report", async () => {
		const ws = trackWorkspace();
		const srv = await trackServer((_request, response) => {
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});
		const { harness, ctx } = await startExtension(ws, {
			baseUrl: srv.url,
			mutate(raw) {
				raw.features.P2_ENABLED = false;
			},
		});
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport())), ctx);
		await harness.dispatch("message_end", assistantMessageEvent("plain follow-up without a report"), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		expect(srv.requests).toHaveLength(0);
	});

	it("skips submission when agent_settled is aborted and submits on a later normal settle", async () => {
		const ws = trackWorkspace();
		const srv = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "running") });
				return;
			}
			if (request.path === "/tasks/task-test-run-1/submit-for-review") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "awaiting_confirm") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});
		const { harness, ctx } = await startExtension(ws, {
			baseUrl: srv.url,
			mutate(raw) {
				raw.features.P2_ENABLED = false;
			},
		});
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport())), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: true }, ctx);
		expect(srv.requests).toHaveLength(0);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		expect(srv.requests.map((request) => request.path)).toEqual([
			"/tasks",
			"/tasks/task-test-run-1/submit-for-review",
		]);
	});

	it("allows a new report to submit after a gate rejection", async () => {
		const ws = trackWorkspace();
		let submitCalls = 0;
		const srv = await trackServer((request, response) => {
			if (request.path === "/tasks") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "running") });
				return;
			}
			if (request.path === "/tasks/task-test-run-1/submit-for-review") {
				submitCalls += 1;
				if (submitCalls === 1) {
					sendJson(response, 409, {
						error: {
							code: 4010,
							message: "primary root cause evidence verification failed",
							reason: "gate_rejected",
							state: "running",
							failedRefs: [0],
						},
					});
					return;
				}
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "awaiting_confirm") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});
		const { harness, ctx } = await startExtension(ws, {
			baseUrl: srv.url,
			mutate(raw) {
				raw.features.P2_ENABLED = false;
			},
		});
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport("first report"))), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport("second report"))), ctx);
		await harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx);

		const submitRequests = srv.requests.filter((request) => request.path.endsWith("/submit-for-review"));
		expect(submitRequests).toHaveLength(2);
		const summaries = submitRequests.map((request) => {
			const body = request.json as { report: Record<string, unknown> };
			const candidate = (body.report.candidates as Array<Record<string, unknown>>)[0];
			return candidate.summary;
		});
		expect(summaries).toEqual(["first report", "second report"]);
	});

	it("does not start a second submission while one is already in flight", async () => {
		const ws = trackWorkspace();
		const srv = await trackServer((request, response, context) => {
			if (request.path === "/tasks") {
				context.after(100, () => {
					sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "running") });
				});
				return;
			}
			if (request.path === "/tasks/task-test-run-1/submit-for-review") {
				sendJson(response, 200, { schemaVersion: 1, task: makeTask("task-test-run-1", "awaiting_confirm") });
				return;
			}
			sendJson(response, 500, { error: { code: 5000, message: "unexpected" } });
		});
		const { harness, ctx } = await startExtension(ws, {
			baseUrl: srv.url,
			mutate(raw) {
				raw.features.P2_ENABLED = false;
			},
		});
		await harness.dispatch("message_end", assistantMessageEvent(reportBlock(makeReport())), ctx);
		await Promise.all([
			harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx),
			harness.dispatch("agent_settled", { type: "agent_settled", aborted: false }, ctx),
		]);
		expect(srv.requests.map((request) => request.path)).toEqual([
			"/tasks",
			"/tasks/task-test-run-1/submit-for-review",
		]);
	});
});
