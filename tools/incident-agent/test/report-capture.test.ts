import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type {
	ExtensionAPI,
	ExtensionContext,
	MessageEndEvent,
	MessageEndEventResult,
	ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it } from "vitest";
import { parseIncidentConfig } from "../src/config.ts";
import incidentExtension from "../src/index.ts";
import {
	createReportVerifier,
	extractReportFromAssistantText,
	normalizeReportLocally,
} from "../src/report/capture.ts";
import type { IncidentConfig } from "../src/types.ts";
import { sendJson, startMockServer } from "./diagnostic-support.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

const workspaces: TempWorkspace[] = [];

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

function setupConfig(mutate?: (raw: RawIncidentConfig) => void): { ws: TempWorkspace; config: IncidentConfig } {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate?.(raw);
	const loaded = parseIncidentConfig(raw);
	if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
	return { ws, config: loaded.config };
}

function makeReport(options: { confidence?: unknown; refs?: unknown[] } = {}): Record<string, unknown> {
	const refs = options.refs ?? [
		{
			kind: "log",
			source: "app.log",
			locator: { line: 92 },
			snippetHash: "a".repeat(64),
			excerpt: "model excerpt",
			verifiedExcerpt: "假的引文",
		},
	];
	return {
		schemaVersion: 1,
		caseId: "case-01",
		candidates: [
			{
				module: "payment-svc",
				causeCode: "POOL_EXHAUSTED",
				confidence: options.confidence ?? "confirmed",
				summary: "connection pool exhausted",
				evidenceRefs: refs,
			},
		],
	};
}

function makeVerification(overrides: { verified?: boolean; excerpt?: string | null } = {}): Record<string, unknown> {
	const verified = overrides.verified ?? true;
	const excerpt = overrides.excerpt === undefined ? "real source line" : overrides.excerpt;
	return {
		caseId: "case-01",
		mainRootCauseVerified: verified,
		candidates: [
			{
				index: 0,
				allVerified: verified,
				hasVerified: verified,
				refs: [
					{
						index: 0,
						verified,
						locationExists: verified,
						hashMatches: verified,
						sourceAllowed: verified,
						verifiedExcerpt: excerpt,
					},
				],
			},
		],
	};
}

function makeServerResponse(report: Record<string, unknown>, verification?: Record<string, unknown>): Record<string, unknown> {
	return { schemaVersion: 1, report, verification: verification ?? makeVerification() };
}

function makeEvent(content: unknown[]): MessageEndEvent {
	return {
		type: "message_end",
		message: {
			role: "assistant",
			content,
			api: "test",
			provider: "test",
			model: "test",
			usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			stopReason: "stop",
			timestamp: 1,
		},
	} as unknown as MessageEndEvent;
}

function reportText(report: Record<string, unknown>): string {
	return `\`\`\`json\n${JSON.stringify(report, null, 2)}\n\`\`\``;
}

function textOf(result: MessageEndEventResult | undefined): string {
	if (!result?.message || result.message.role !== "assistant") return "";
	return result.message.content
		.filter((block) => block.type === "text")
		.map((block) => (block.type === "text" ? block.text : ""))
		.join("\n");
}

function parseSingleReportBlock(text: string): Record<string, unknown> {
	const extraction = extractReportFromAssistantText(text);
	if (extraction.kind !== "ok") throw new Error(`expected single report block, got ${extraction.kind}`);
	return extraction.report;
}

function makeVerifier(
	config: IncidentConfig,
	options: {
		fetchFn?: typeof fetch;
		logs?: Record<string, unknown>[];
	} = {},
) {
	return createReportVerifier({
		getRuntime: () => ({ config }),
		...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
		writeLog: (record) => options.logs?.push(record),
	});
}

describe("extractReportFromAssistantText", () => {
	it("extracts exactly one json block even with surrounding prose and whitespace", () => {
		const report = makeReport();
		const outcome = extractReportFromAssistantText(`analysis first\n\n${reportText(report)}\n\ndone`);
		expect(outcome.kind).toBe("ok");
		if (outcome.kind === "ok") {
			expect(outcome.report).toEqual(report);
			expect(outcome.rawBlock).toContain("```json");
		}
	});

	it("distinguishes none, multiple, invalid_json, and not_report", () => {
		const report = makeReport();
		expect(extractReportFromAssistantText("plain text").kind).toBe("none");
		expect(extractReportFromAssistantText(`${reportText(report)}\n${reportText(report)}`).kind).toBe("multiple");
		expect(extractReportFromAssistantText("```json\n{not-json}\n```").kind).toBe("invalid_json");
		expect(extractReportFromAssistantText("```json\n[]\n```").kind).toBe("not_report");
		expect(extractReportFromAssistantText("```json\n{\"candidates\":[]}\n```").kind).toBe("not_report");
		expect(extractReportFromAssistantText("```JSON\n{\"candidates\":[{}]}\n```").kind).toBe("none");
		expect(extractReportFromAssistantText("```text\n{\"candidates\":[{}]}\n```").kind).toBe("none");
	});
});

describe("normalizeReportLocally", () => {
	it("strips verifiedExcerpt and normalizes labels when disabled", () => {
		const report = makeReport({ confidence: "speculative" });
		const normalized = normalizeReportLocally(report, false);
		const candidates = normalized.candidates as Array<Record<string, unknown>>;
		const refs = candidates[0].evidenceRefs as Array<Record<string, unknown>>;
		expect(candidates[0].confidence).toBe("speculative");
		expect("verifiedExcerpt" in refs[0]).toBe(false);
		expect("verifiedExcerpt" in ((report.candidates as Array<Record<string, unknown>>)[0].evidenceRefs as Array<Record<string, unknown>>)[0]).toBe(true);

		const invalid = normalizeReportLocally(
			{ ...report, candidates: [{ ...candidates[0], confidence: "foo" }] },
			false,
		);
		expect((invalid.candidates as Array<Record<string, unknown>>)[0].confidence).toBe("unchecked");
		const missing = normalizeReportLocally(
			{ ...report, candidates: [{ module: "m", causeCode: "C", evidenceRefs: [] }] },
			false,
		);
		expect((missing.candidates as Array<Record<string, unknown>>)[0].confidence).toBe("unchecked");
	});

	it("marks every candidate unchecked and strips verifiedExcerpt when verification is unavailable", () => {
		const report = makeReport({ confidence: "confirmed" });
		const normalized = normalizeReportLocally(report, true);
		const candidate = (normalized.candidates as Array<Record<string, unknown>>)[0];
		const ref = (candidate.evidenceRefs as Array<Record<string, unknown>>)[0];
		expect(candidate.confidence).toBe("unchecked");
		expect("verifiedExcerpt" in ref).toBe(false);
	});
});

describe("report verifier callback", () => {
	it("calls /report/verify with only caseToken/runId/report and replaces the final message cleanly", async () => {
		const { config } = setupConfig();
		const report = makeReport();
		const serverReport = makeReport();
		const serverCandidate = (serverReport.candidates as Array<Record<string, unknown>>)[0];
		const serverRef = (serverCandidate.evidenceRefs as Array<Record<string, unknown>>)[0];
		serverRef.verifiedExcerpt = "real source line";
		const srv = await startMockServer((_request, response) => {
			sendJson(response, 200, makeServerResponse(serverReport));
		});
		try {
			config.diagnostic.baseUrl = srv.url;
			const logs: Record<string, unknown>[] = [];
			const verifier = makeVerifier(config, { logs });
			const thinking = { type: "thinking", thinking: "reasoning block" };
			const event = makeEvent([
				thinking,
				{ type: "text", text: "根因如下：" },
				{ type: "text", text: reportText(report) },
			]);
			const result = await verifier.handleMessageEnd(event);
			expect(result?.message?.role).toBe("assistant");
			const text = textOf(result);
			expect(text.startsWith("```json\n")).toBe(true);
			expect(text.endsWith("\n```")).toBe(true);
			expect((text.match(/```json/g) ?? []).length).toBe(1);
			expect(text).not.toContain("根因如下");
			const parsed = parseSingleReportBlock(text);
			expect(parsed).toEqual(serverReport);
			expect(JSON.stringify(parsed)).toContain("real source line");
			expect(JSON.stringify(parsed)).not.toContain("假的引文");
			const message = result?.message;
			if (!message || message.role !== "assistant") throw new Error("expected assistant message");
			expect(message.content).toHaveLength(2);
			expect(message.content[0]).toEqual(thinking);

			expect(srv.requests).toHaveLength(1);
			expect(srv.requests[0].path).toBe("/report/verify");
			expect(srv.requests[0].json).toEqual({
				caseToken: config.diagnostic.caseToken,
				runId: config.runId,
				report,
			});
			expect(Object.keys(srv.requests[0].json as Record<string, unknown>).sort()).toEqual([
				"caseToken",
				"report",
				"runId",
			]);
			expect(logs.some((log) => log.event === "report_verified" && log.mainRootCauseVerified === true)).toBe(true);
			expect(JSON.stringify(logs)).not.toContain(config.diagnostic.caseToken);
			expect(text).not.toContain(config.diagnostic.caseToken);
		} finally {
			await srv.close();
		}
	});

	it("leaves non-report messages and tool-call intermediate messages unchanged without fetch", async () => {
		const { config } = setupConfig();
		let calls = 0;
		const fetchFn: typeof fetch = () => {
			calls += 1;
			return Promise.reject(new Error("unexpected fetch"));
		};
		const verifier = makeVerifier(config, { fetchFn });
		expect(await verifier.handleMessageEnd(makeEvent([{ type: "text", text: "ordinary answer" }]))).toBeUndefined();
		const report = makeReport();
		expect(
			await verifier.handleMessageEnd(
				makeEvent([{ type: "toolCall", id: "call-1", name: "read", arguments: {} }, { type: "text", text: reportText(report) }]),
			),
		).toBeUndefined();
		expect(await verifier.handleMessageEnd(makeEvent([{ type: "text", text: `${reportText(report)}\n${reportText(report)}` }]))).toBeUndefined();
		expect(await verifier.handleMessageEnd(makeEvent([{ type: "text", text: "```json\n{bad}\n```" }]))).toBeUndefined();
		expect(await verifier.handleMessageEnd(makeEvent([{ type: "text", text: "```json\n{\"foo\":1}\n```" }]))).toBeUndefined();
		expect(calls).toBe(0);
	});

	it("does not call fetch when P2_ENABLED=false and normalizes locally", async () => {
		const { config } = setupConfig((raw) => {
			raw.features.P2_ENABLED = false;
		});
		let calls = 0;
		const fetchFn: typeof fetch = () => {
			calls += 1;
			return Promise.reject(new Error("unexpected fetch"));
		};
		const logs: Record<string, unknown>[] = [];
		const verifier = makeVerifier(config, { fetchFn, logs });
		const report = makeReport({ confidence: "confirmed" });
		const result = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: `intro\n${reportText(report)}` }]));
		expect(calls).toBe(0);
		const output = parseSingleReportBlock(textOf(result));
		const candidate = (output.candidates as Array<Record<string, unknown>>)[0];
		const ref = (candidate.evidenceRefs as Array<Record<string, unknown>>)[0];
		expect(candidate.confidence).toBe("confirmed");
		expect("verifiedExcerpt" in ref).toBe(false);
		expect(logs).toContainEqual({ source: "incident-p2", event: "report_local_normalized", p2Enabled: false });

		const invalid = makeReport({ confidence: "weird" });
		const invalidResult = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: reportText(invalid) }]));
		const invalidCandidate = (parseSingleReportBlock(textOf(invalidResult)).candidates as Array<Record<string, unknown>>)[0];
		expect(invalidCandidate.confidence).toBe("unchecked");
		expect(calls).toBe(0);
	});

	it("returns undefined when P2 is off and the report needs no normalization", async () => {
		const { config } = setupConfig((raw) => {
			raw.features.P2_ENABLED = false;
		});
		const verifier = makeVerifier(config, {
			fetchFn: () => {
				throw new Error("unexpected fetch");
			},
		});
		const clean = {
			schemaVersion: 1,
			caseId: "case-01",
			candidates: [
				{
					module: "payment-svc",
					causeCode: "POOL_EXHAUSTED",
					confidence: "speculative",
					evidenceRefs: [
						{
							kind: "log",
							source: "app.log",
							locator: { line: 92 },
							snippetHash: "a".repeat(64),
							excerpt: "excerpt",
						},
					],
				},
			],
		};
		const result = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: `prose ${reportText(clean)}` }]));
		expect(result).toBeUndefined();
	});

	it("falls back to all unchecked and strips verifiedExcerpt on HTTP 500 without retry", async () => {
		const { config } = setupConfig();
		const srv = await startMockServer((_request, response) => {
			sendJson(response, 500, { error: { code: 5000, message: "internal server error" } });
		});
		try {
			config.diagnostic.baseUrl = srv.url;
			const logs: Record<string, unknown>[] = [];
			const verifier = makeVerifier(config, { logs });
			const report = makeReport({ confidence: "confirmed" });
			const result = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: reportText(report) }]));
			const output = parseSingleReportBlock(textOf(result));
			const candidate = (output.candidates as Array<Record<string, unknown>>)[0];
			const ref = (candidate.evidenceRefs as Array<Record<string, unknown>>)[0];
			expect(candidate.confidence).toBe("unchecked");
			expect("verifiedExcerpt" in ref).toBe(false);
			expect(result?.message?.role).toBe("assistant");
			expect(srv.requests).toHaveLength(1);
			expect(logs).toContainEqual({ source: "incident-p2", event: "report_verify_fallback", status: 500 });
			expect(JSON.stringify(logs)).not.toContain(config.diagnostic.caseToken);
		} finally {
			await srv.close();
		}
	});

	it("falls back on network error and timeout", async () => {
		const { config } = setupConfig((raw) => {
			raw.diagnostic.timeoutMs = 25;
		});
		const logs: Record<string, unknown>[] = [];
		const networkVerifier = makeVerifier(config, {
			fetchFn: () => Promise.reject(new Error("connect ECONNREFUSED")),
			logs,
		});
		const report = makeReport();
		const networkResult = await networkVerifier.handleMessageEnd(makeEvent([{ type: "text", text: reportText(report) }]));
		const networkOutput = parseSingleReportBlock(textOf(networkResult));
		const networkCandidate = (networkOutput.candidates as Array<Record<string, unknown>>)[0];
		expect(networkCandidate.confidence).toBe("unchecked");
		expect(logs.some((log) => log.event === "report_verify_fallback" && log.errorKind === "Error")).toBe(true);

		const timeoutLogs: Record<string, unknown>[] = [];
		const timeoutFetch: typeof fetch = (_input, init) =>
			new Promise<Response>((_resolve, reject) => {
				init?.signal?.addEventListener("abort", () => {
					reject(new DOMException("The operation was aborted.", "AbortError"));
				});
			});
		const timeoutVerifier = makeVerifier(config, { fetchFn: timeoutFetch, logs: timeoutLogs });
		const timeoutResult = await timeoutVerifier.handleMessageEnd(
			makeEvent([{ type: "text", text: reportText(report) }]),
		);
		expect((parseSingleReportBlock(textOf(timeoutResult)).candidates as Array<Record<string, unknown>>)[0].confidence).toBe(
			"unchecked",
		);
		expect(timeoutLogs).toContainEqual({ source: "incident-p2", event: "report_verify_fallback", errorKind: "timeout" });
	});

	it("falls back on invalid JSON or contract-invalid 2xx responses", async () => {
		const { config } = setupConfig();
		const srv = await startMockServer((request, response) => {
			if (srv.requests.length === 1) {
				response.statusCode = 200;
				response.end("not-json");
				return;
			}
			sendJson(response, 200, { schemaVersion: 1, report: makeReport(), verification: "not-an-object" });
		});
		try {
			config.diagnostic.baseUrl = srv.url;
			const logs: Record<string, unknown>[] = [];
			const verifier = makeVerifier(config, { logs });
			const report = makeReport();
			const first = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: reportText(report) }]));
			expect((parseSingleReportBlock(textOf(first)).candidates as Array<Record<string, unknown>>)[0].confidence).toBe(
				"unchecked",
			);
			expect(logs).toContainEqual({ source: "incident-p2", event: "report_verify_fallback", errorKind: "invalid_json" });

			const secondReport = makeReport({ confidence: "speculative" });
			const second = await verifier.handleMessageEnd(
				makeEvent([{ type: "text", text: reportText(secondReport) }]),
			);
			expect((parseSingleReportBlock(textOf(second)).candidates as Array<Record<string, unknown>>)[0].confidence).toBe(
				"unchecked",
			);
			expect(logs).toContainEqual({ source: "incident-p2", event: "report_verify_fallback", errorKind: "contract" });
		} finally {
			await srv.close();
		}
	});

	it("sanitizes verifiedExcerpt from server response when verification says the ref failed", async () => {
		const { config } = setupConfig();
		const serverReport = makeReport();
		const candidate = (serverReport.candidates as Array<Record<string, unknown>>)[0];
		const ref = (candidate.evidenceRefs as Array<Record<string, unknown>>)[0];
		ref.verifiedExcerpt = "stale excerpt";
		const verification = makeVerification({ verified: false, excerpt: null });
		const srv = await startMockServer((_request, response) => {
			sendJson(response, 200, makeServerResponse(serverReport, verification));
		});
		try {
			config.diagnostic.baseUrl = srv.url;
			const verifier = makeVerifier(config);
			const result = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: reportText(makeReport()) }]));
			const output = parseSingleReportBlock(textOf(result));
			const outputRef = (
				((output.candidates as Array<Record<string, unknown>>)[0].evidenceRefs as Array<Record<string, unknown>>)[0]
			);
			expect("verifiedExcerpt" in outputRef).toBe(false);
		} finally {
			await srv.close();
		}
	});

	it("rewrites every delivery of identical forged report text and guards only synchronous re-entry", async () => {
		const { config } = setupConfig();
		const srv = await startMockServer((_request, response) => {
			sendJson(response, 200, makeServerResponse(makeReport()));
		});
		try {
			config.diagnostic.baseUrl = srv.url;
			const verifier = makeVerifier(config);
			const event = makeEvent([{ type: "text", text: reportText(makeReport()) }]);
			const [first, concurrent] = await Promise.all([
				verifier.handleMessageEnd(event),
				verifier.handleMessageEnd(event),
			]);
			expect(first).toBeDefined();
			expect(concurrent).toBeUndefined();
			const second = await verifier.handleMessageEnd(event);
			expect(second).toBeDefined();
			expect(srv.requests).toHaveLength(2);
			for (const result of [first, second]) {
				const parsed = parseSingleReportBlock(textOf(result));
				const candidate = (parsed.candidates as Array<Record<string, unknown>>)[0];
				const ref = (candidate.evidenceRefs as Array<Record<string, unknown>>)[0];
				expect(candidate.confidence).toBe("confirmed");
				expect(ref.verifiedExcerpt).toBe("real source line");
				expect(JSON.stringify(parsed)).not.toContain("假的引文");
			}
		} finally {
			await srv.close();
		}
	});

	it("is idempotent when the already-cleaned report text is processed again", async () => {
		const { config } = setupConfig();
		const srv = await startMockServer((request, response) => {
			const input = request.json as { report: Record<string, unknown> };
			const report = JSON.parse(JSON.stringify(input.report)) as Record<string, unknown>;
			const candidate = (report.candidates as Array<Record<string, unknown>>)[0];
			candidate.confidence = "confirmed";
			for (const ref of candidate.evidenceRefs as Array<Record<string, unknown>>) {
				ref.verifiedExcerpt = "real source line";
			}
			sendJson(response, 200, makeServerResponse(report, makeVerification()));
		});
		try {
			config.diagnostic.baseUrl = srv.url;
			const verifier = makeVerifier(config);
			const first = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: reportText(makeReport()) }]));
			const firstText = textOf(first);
			expect(firstText).toContain("real source line");
			expect(firstText).not.toContain("假的引文");

			const second = await verifier.handleMessageEnd(makeEvent([{ type: "text", text: firstText }]));
			expect(parseSingleReportBlock(textOf(second))).toEqual(parseSingleReportBlock(firstText));
			expect(srv.requests).toHaveLength(2);
			const secondRequest = srv.requests[1].json as { report: Record<string, unknown> };
			const secondInputRef = (
				(secondRequest.report.candidates as Array<Record<string, unknown>>)[0].evidenceRefs as Array<
					Record<string, unknown>
				>
			)[0];
			expect(secondInputRef.verifiedExcerpt).toBe("real source line");
		} finally {
			await srv.close();
		}
	});
});

interface ExtensionHarness {
	flags: Map<string, string | boolean>;
	handlers: Map<string, Array<(event: unknown, ctx: unknown) => unknown>>;
	dispatch(eventName: string, event: unknown, ctx: unknown): Promise<unknown>;
}

function setupHarness(): ExtensionHarness {
	const flags = new Map<string, string | boolean>();
	const handlers = new Map<string, Array<(event: unknown, ctx: unknown) => unknown>>();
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
		registerTool(_tool: ToolDefinition) {},
	} as unknown as ExtensionAPI;
	incidentExtension(pi);
	return {
		flags,
		handlers,
		async dispatch(eventName, event, ctx) {
			let result: unknown;
			for (const handler of handlers.get(eventName) ?? []) {
				const current = await handler(event, ctx);
				if (current !== undefined) result = current;
			}
			return result;
		},
	};
}

describe("message_end extension wiring", () => {
	it("rewrites a report message through the configured service on message_end", async () => {
		const { ws } = setupConfig();
		const serverReport = makeReport();
		serverReport.candidates = [
			{
				module: "payment-svc",
				causeCode: "POOL_EXHAUSTED",
				confidence: "confirmed",
				summary: "connection pool exhausted",
				evidenceRefs: [
					{
						kind: "log",
						source: "app.log",
						locator: { line: 92 },
						snippetHash: "a".repeat(64),
						excerpt: "excerpt",
						verifiedExcerpt: "real line from server",
					},
				],
			},
		];
		const srv = await startMockServer((_request, response) => {
			sendJson(response, 200, makeServerResponse(serverReport));
		});
		try {
			const raw = makeRawConfig(ws);
			raw.diagnostic.baseUrl = srv.url;
			const configPath = join(ws.base, "runtime-config.json");
			writeFileSync(configPath, JSON.stringify(raw), "utf8");
			const harness = setupHarness();
			harness.flags.set("incident-config", configPath);
			const ctx = {
				mode: "json",
				hasUI: false,
				cwd: ws.readRoot,
				ui: { confirm: async () => false },
				sessionManager: { getSessionId: () => "session-p2" },
			} as unknown as ExtensionContext;
			await harness.dispatch("session_start", { type: "session_start", reason: "startup" }, ctx);
			const event = makeEvent([{ type: "text", text: reportText(makeReport()) }]);
			const result = (await harness.dispatch("message_end", event, ctx)) as MessageEndEventResult | undefined;
			const parsed = parseSingleReportBlock(textOf(result));
			expect(JSON.stringify(parsed)).toContain("real source line");
			expect(srv.requests).toHaveLength(1);
		} finally {
			await srv.close();
		}
	});
});
