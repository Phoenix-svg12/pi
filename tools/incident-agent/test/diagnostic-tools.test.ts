import type { ExtensionAPI, ExtensionToolContext, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it } from "vitest";
import { createDiagnosticClient, type DiagnosticClientConfig } from "../src/service/client.ts";
import { registerDiagnosticTools, type DiagnosticToolRuntime } from "../src/tools/diagnostic.ts";
import { clearMarkers, consumeMarker } from "../src/trace/markers.ts";
import type { DiagnosticToolDetails } from "../src/types.ts";
import {
	makeAnomalyPayload,
	makeParsePayload,
	sendJson,
	startMockServer,
	type MockHandler,
	type MockServer,
} from "./diagnostic-support.ts";

const servers: MockServer[] = [];

async function server(handler: MockHandler): Promise<MockServer> {
	const started = await startMockServer(handler);
	servers.push(started);
	return started;
}

afterEach(async () => {
	clearMarkers();
	for (const started of servers.splice(0)) await started.close();
});

function makeClientConfig(baseUrl: string, overrides: Partial<DiagnosticClientConfig> = {}): DiagnosticClientConfig {
	return {
		baseUrl,
		timeoutMs: 200,
		maxRetries: 1,
		circuit: { failureThreshold: 3, failureWindowMs: 60000, openMs: 30000 },
		retryEnabled: true,
		circuitBreakerEnabled: true,
		...overrides,
	};
}

interface ToolHarness {
	tools: Map<string, ToolDefinition>;
	runtime: DiagnosticToolRuntime | undefined;
}

function setupTools(
	baseUrl: string,
	overrides: Partial<DiagnosticClientConfig> = {},
	options: { invalidRuntime?: boolean } = {},
): ToolHarness {
	const tools = new Map<string, ToolDefinition>();
	const pi = {
		registerTool(tool: ToolDefinition) {
			tools.set(tool.name, tool);
		},
	} as unknown as ExtensionAPI;
	const runtime: DiagnosticToolRuntime | undefined = options.invalidRuntime
		? undefined
		: {
				client: createDiagnosticClient(makeClientConfig(baseUrl, overrides)),
				caseToken: "secret-case-token",
				runId: "run-1",
			};
	registerDiagnosticTools(pi, { getRuntime: () => runtime });
	return { tools, runtime };
}

async function runTool(
	harness: ToolHarness,
	toolName: string,
	toolCallId: string,
	params: unknown,
	signal?: AbortSignal,
): Promise<{ isError: boolean | undefined; details: DiagnosticToolDetails; text: string }> {
	const tool = harness.tools.get(toolName);
	if (!tool) throw new Error(`tool ${toolName} is not registered`);
	const result = await tool.execute(
		toolCallId,
		params as never,
		signal,
		undefined,
		{} as ExtensionToolContext,
	);
	const text = result.content
		.filter((item) => item.type === "text")
		.map((item) => (item.type === "text" ? item.text : ""))
		.join("\n");
	return {
		isError: result.isError,
		details: result.details as DiagnosticToolDetails,
		text,
	};
}

describe("diagnostic tools registration", () => {
	it("registers log_parse and log_anomaly with a strict path-only schema", () => {
		const harness = setupTools("http://127.0.0.1:1");
		expect([...harness.tools.keys()].sort()).toEqual(["log_anomaly", "log_parse"]);

		for (const name of ["log_parse", "log_anomaly"]) {
			const tool = harness.tools.get(name);
			expect(tool, name).toBeDefined();
			if (!tool) continue;
			expect(tool.name).toBe(name);
			expect(tool.description.length).toBeGreaterThan(20);
			const schema = tool.parameters as unknown as {
				type: string;
				properties: Record<string, unknown>;
				required: string[];
				additionalProperties: boolean;
			};
			expect(schema.type).toBe("object");
			expect(Object.keys(schema.properties)).toEqual(["path"]);
			expect(schema.required).toContain("path");
			expect(schema.additionalProperties).toBe(false);
			const serialized = JSON.stringify(schema);
			expect(serialized).not.toContain('"caseToken"');
			expect(serialized).not.toContain('"runId"');
			expect(serialized).not.toContain('"idempotencyKey"');
			expect(serialized).not.toContain('"root"');
		}
	});
});

describe("diagnostic tool execution", () => {
	it("log_parse injects hidden fields, calls /parse, and returns structured details and content", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		const harness = setupTools(srv.url);
		const result = await runTool(harness, "log_parse", "call-1", { path: "app.log" });

		expect(result.isError).toBe(false);
		expect(result.details).toEqual({
			schemaVersion: 1,
			tool: "log_parse",
			source: "app.log",
			found: true,
			evidenceRefs: makeParsePayload().evidenceRefs,
			service: {
				status: "ok",
				errorKind: "none",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			},
		});
		expect(srv.requests).toHaveLength(1);
		expect(srv.requests[0].path).toBe("/parse");
		expect(srv.requests[0].json).toEqual({
			caseToken: "secret-case-token",
			path: "app.log",
			runId: "run-1",
			idempotencyKey: "run-1:call-1",
		});
		expect(result.text).toContain("log_parse");
		expect(result.text).toContain('"source":"app.log"');
		expect(result.text).toContain("log_error_cluster");
		expect(result.text).not.toContain("secret-case-token");
		expect(consumeMarker("run-1", "call-1")).toBeUndefined();
	});

	it("log_anomaly calls /anomaly and preserves evidence refs", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeAnomalyPayload()));
		const harness = setupTools(srv.url);
		const result = await runTool(harness, "log_anomaly", "call-2", { path: "app.log" });

		expect(result.isError).toBe(false);
		expect(result.details.tool).toBe("log_anomaly");
		expect(result.details.found).toBe(true);
		expect(result.details.evidenceRefs).toEqual(makeAnomalyPayload().evidenceRefs);
		expect(result.details.service.status).toBe("ok");
		expect(srv.requests).toHaveLength(1);
		expect(srv.requests[0].path).toBe("/anomaly");
		expect(result.text).toContain("log_error_cluster");
	});

	it("ignores model-supplied caseToken/runId/idempotencyKey/root and builds the body field by field", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		const harness = setupTools(srv.url);
		const result = await runTool(harness, "log_parse", "call-extra", {
			path: "app.log",
			caseToken: "evil-token",
			runId: "evil-run",
			idempotencyKey: "evil-key",
			root: "/etc",
		});

		expect(result.isError).toBe(false);
		expect(srv.requests).toHaveLength(1);
		expect(srv.requests[0].json).toEqual({
			caseToken: "secret-case-token",
			path: "app.log",
			runId: "run-1",
			idempotencyKey: "run-1:call-extra",
		});
		expect(Object.keys(srv.requests[0].json as Record<string, unknown>).sort()).toEqual([
			"caseToken",
			"idempotencyKey",
			"path",
			"runId",
		]);
		expect(result.text).not.toContain("evil");
		expect(JSON.stringify(result.details)).not.toContain("secret-case-token");
	});

	it("maps 401 auth errors to structured failure without retry", async () => {
		const srv = await server((_request, response) =>
			sendJson(response, 401, { error: { code: 4003, message: "invalid caseToken" } }),
		);
		const harness = setupTools(srv.url);
		const result = await runTool(harness, "log_parse", "call-auth", { path: "app.log" });

		expect(result.isError).toBe(true);
		expect(result.details).toMatchObject({
			schemaVersion: 1,
			tool: "log_parse",
			source: "app.log",
			found: false,
			evidenceRefs: [],
			service: {
				status: "error",
				errorKind: "auth",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			},
		});
		expect(result.text).toContain("status=error");
		expect(result.text).toContain("errorKind=auth");
		expect(result.text).toContain("401");
		expect(result.text).not.toContain("secret-case-token");
		expect(srv.requests).toHaveLength(1);
	});

	it("reports uncertain text when the timeout budget is exhausted", async () => {
		const srv = await server(() => {});
		const harness = setupTools(srv.url, { timeoutMs: 50 });
		const result = await runTool(harness, "log_parse", "call-timeout", { path: "app.log" });

		expect(result.isError).toBe(true);
		expect(result.details.service).toEqual({
			status: "timeout",
			errorKind: "timeout",
			uncertain: true,
			timeoutAttempts: 2,
			circuitState: "closed",
		});
		expect(result.details.evidenceRefs).toEqual([]);
		expect(result.text).toContain("uncertain");
		expect(result.text).toContain("timeoutAttempts=2");
		expect(srv.requests).toHaveLength(2);
	});

	it("rejects locally with circuit_open, sets the marker, and sends no HTTP request", async () => {
		const srv = await server((_request, response) =>
			sendJson(response, 503, { error: { code: 5000, message: "unavailable" } }),
		);
		const harness = setupTools(srv.url, {
			circuit: { failureThreshold: 1, failureWindowMs: 60000, openMs: 30000 },
		});
		const first = await runTool(harness, "log_parse", "call-open-1", { path: "app.log" });
		expect(first.isError).toBe(true);
		expect(first.details.service.status).toBe("error");
		expect(first.details.service.errorKind).toBe("contract");
		expect(first.details.service.circuitState).toBe("open");
		expect(srv.requests).toHaveLength(2);

		const second = await runTool(harness, "log_anomaly", "call-open-2", { path: "changes.jsonl" });
		expect(second.isError).toBe(true);
		expect(second.details).toMatchObject({
			tool: "log_anomaly",
			source: "changes.jsonl",
			found: false,
			evidenceRefs: [],
			service: {
				status: "circuit_open",
				errorKind: "none",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "open",
			},
		});
		expect(second.text.toLowerCase()).toContain("circuit");
		expect(srv.requests).toHaveLength(2);
		expect(consumeMarker("run-1", "call-open-2")).toBe("circuit_open");
		expect(consumeMarker("run-1", "call-open-2")).toBeUndefined();
	});

	it("maps invalid JSON responses to error/invalid_json", async () => {
		const srv = await server((_request, response) => {
			response.statusCode = 200;
			response.setHeader("content-type", "application/json");
			response.end("{broken");
		});
		const harness = setupTools(srv.url);
		const result = await runTool(harness, "log_parse", "call-bad-json", { path: "app.log" });

		expect(result.isError).toBe(true);
		expect(result.details.service).toEqual({
			status: "error",
			errorKind: "invalid_json",
			uncertain: false,
			timeoutAttempts: 0,
			circuitState: "closed",
		});
		expect(srv.requests).toHaveLength(1);
	});

	it("fails closed with a structured result when runtime config is unavailable", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		const harness = setupTools(srv.url, {}, { invalidRuntime: true });
		const result = await runTool(harness, "log_parse", "call-invalid", { path: "app.log" });

		expect(result.isError).toBe(true);
		expect(result.details).toMatchObject({
			schemaVersion: 1,
			tool: "log_parse",
			source: "app.log",
			found: false,
			evidenceRefs: [],
			service: {
				status: "error",
				errorKind: "contract",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			},
		});
		expect(result.text.toLowerCase()).toContain("runtime config");
		expect(srv.requests).toHaveLength(0);
	});

	it("forwards an external abort signal without retrying", async () => {
		let markArrived: () => void = () => {};
		const arrived = new Promise<void>((resolve) => {
			markArrived = resolve;
		});
		const srv = await server(() => {
			markArrived();
		});
		const harness = setupTools(srv.url, { timeoutMs: 5000 });
		const controller = new AbortController();
		const pending = runTool(harness, "log_parse", "call-abort", { path: "app.log" }, controller.signal);
		await arrived;
		controller.abort();
		const result = await pending;

		expect(result.isError).toBe(true);
		expect(result.details.service).toEqual({
			status: "error",
			errorKind: "contract",
			uncertain: false,
			timeoutAttempts: 0,
			circuitState: "closed",
		});
		expect(result.text.toLowerCase()).toContain("abort");
		expect(srv.requests).toHaveLength(1);
	});
});
