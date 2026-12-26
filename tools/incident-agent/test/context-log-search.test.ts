import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type {
	AgentToolResult,
	ExtensionAPI,
	ExtensionContext,
	ExtensionToolContext,
	ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it } from "vitest";
import { parseIncidentConfig } from "../src/config.ts";
import { clampGrepLimit, registerLogSearchTool, type LogSearchDetails } from "../src/context/log-search.ts";
import incidentExtension from "../src/index.ts";
import { classifyToolCall, createToolClassificationContext } from "../src/policy/builtin.ts";
import type { IncidentConfig } from "../src/types.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

type Handler = (event: unknown, ctx: unknown) => unknown;

interface ExtensionHarness {
	flags: Map<string, string | boolean>;
	handlers: Map<string, Handler[]>;
	dispatch(eventName: string, event: unknown, ctx: unknown): Promise<unknown>;
}

const workspaces: TempWorkspace[] = [];

function sha256(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function makeCaseLogLines(): string[] {
	return Array.from({ length: 400 }, (_, index) => {
		const line = index + 1;
		const level = line <= 300 && line % 2 === 0 ? "ERROR" : "INFO";
		return `2026-12-20T15:00:${String(line % 60).padStart(2, "0")}.000Z ${level} [gateway-svc] entry=${line}`;
	});
}

function caseHits(): number[] {
	const hits: number[] = [];
	for (let line = 2; line <= 300; line += 2) hits.push(line);
	return hits;
}

function setupWorkspace(p7Enabled = true): { ws: TempWorkspace; config: IncidentConfig } {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	writeFileSync(join(ws.readRoot, "app.log"), makeCaseLogLines().join("\n"), "utf8");
	writeFileSync(join(ws.readRoot, "crlf.log"), "alpha ERROR\r\nbeta line\rgamma ERROR\n", "utf8");
	writeFileSync(join(ws.readRoot, "special.log"), "a[b] ERROR\n", "utf8");
	writeFileSync(join(ws.base, "outside.log"), "secret ERROR\n", "utf8");
	const raw = makeRawConfig(ws);
	raw.features.P7_ENABLED = p7Enabled;
	const loaded = parseIncidentConfig(raw);
	if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
	return { ws, config: loaded.config };
}

function logSearchTool(config: IncidentConfig): ToolDefinition {
	const tools = new Map<string, ToolDefinition>();
	const pi = {
		registerTool(tool: ToolDefinition) {
			tools.set(tool.name, tool);
		},
	} as unknown as ExtensionAPI;
	registerLogSearchTool(pi, { getRuntime: () => ({ config }) });
	const tool = tools.get("log_search");
	if (!tool) throw new Error("log_search was not registered");
	return tool;
}

async function search(
	tool: ToolDefinition,
	params: Record<string, unknown>,
	signal?: AbortSignal,
): Promise<{ isError: boolean | undefined; details: LogSearchDetails; text: string }> {
	const result = (await tool.execute(
		"call-search",
		params as never,
		signal,
		undefined,
		{} as ExtensionToolContext,
	)) as AgentToolResult<LogSearchDetails>;
	const text = result.content
		.filter((item) => item.type === "text")
		.map((item) => (item.type === "text" ? item.text : ""))
		.join("\n");
	return { isError: result.isError, details: result.details, text };
}

function setupHarness(): ExtensionHarness {
	const flags = new Map<string, string | boolean>();
	const handlers = new Map<string, Handler[]>();
	const pi = {
		registerFlag(name: string, options: { default?: boolean | string }) {
			if (options.default !== undefined) flags.set(name, options.default);
		},
		getFlag(name: string) {
			return flags.get(name);
		},
		on(event: string, handler: Handler) {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
			return () => {};
		},
		registerTool() {},
	} as unknown as ExtensionAPI;
	incidentExtension(pi);
	return {
		flags,
		handlers,
		async dispatch(eventName, event, ctx) {
			let result: unknown;
			for (const handler of handlers.get(eventName) ?? []) {
				const current = await handler(event, ctx);
				if (current && typeof current === "object" && "block" in current && current.block === true) return current;
				if (current !== undefined) result = current;
			}
			return result;
		},
	};
}

async function startExtension(mutate?: (raw: RawIncidentConfig) => void): Promise<{
	ws: TempWorkspace;
	harness: ExtensionHarness;
	ctx: ExtensionContext;
}> {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate?.(raw);
	const configPath = join(ws.base, "runtime-config.json");
	writeFileSync(configPath, JSON.stringify(raw), "utf8");
	const harness = setupHarness();
	harness.flags.set("incident-config", configPath);
	const ctx = {
		mode: "json",
		hasUI: false,
		cwd: ws.readRoot,
		ui: { confirm: async () => false },
		sessionManager: { getSessionId: () => "session-p7" },
	} as unknown as ExtensionContext;
	await harness.dispatch("session_start", { type: "session_start", reason: "startup" }, ctx);
	return { ws, harness, ctx };
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

describe("log_search registration and schema", () => {
	it("registers the strict contract schema without a schema-level maximum", () => {
		const { config } = setupWorkspace();
		const tool = logSearchTool(config);
		expect(tool.name).toBe("log_search");
		expect(tool.description).toContain("allowedReadRoot");
		const schema = tool.parameters as unknown as {
			type: string;
			properties: Record<string, Record<string, unknown>>;
			required: string[];
			additionalProperties: boolean;
		};
		expect(schema.type).toBe("object");
		expect(Object.keys(schema.properties).sort()).toEqual([
			"ignoreCase",
			"limit",
			"literal",
			"offset",
			"path",
			"pattern",
		]);
		expect(schema.required.slice().sort()).toEqual(["path", "pattern"]);
		expect(schema.additionalProperties).toBe(false);
		expect(schema.properties.limit.minimum).toBe(1);
		expect(schema.properties.limit.maximum).toBeUndefined();
		expect(schema.properties.offset.minimum).toBe(0);
	});
});

describe("log_search pagination", () => {
	it("returns 100 capped hits with totalHits, advances with offset=nextOffset, and ends with nextOffset=null", async () => {
		const { config } = setupWorkspace();
		const tool = logSearchTool(config);
		const lines = makeCaseLogLines();
		const expectedLines = caseHits();

		const first = await search(tool, { path: "app.log", pattern: "ERROR" });
		expect(first.isError).toBe(false);
		expect(first.details.schemaVersion).toBe(1);
		expect(Object.keys(first.details).sort()).toEqual([
			"evidenceRefs",
			"hits",
			"nextOffset",
			"offset",
			"pattern",
			"schemaVersion",
			"source",
			"totalHits",
			"truncated",
		]);
		expect(first.details.source).toBe("app.log");
		expect(first.details.pattern).toBe("ERROR");
		expect(first.details.totalHits).toBe(150);
		expect(first.details.offset).toBe(0);
		expect(first.details.hits).toHaveLength(100);
		expect(first.details.nextOffset).toBe(100);
		expect(first.details.truncated).toBe(true);
		expect(first.details.hits[0].line).toBe(2);
		expect(first.details.hits[99].line).toBe(200);
		expect(first.text.split("\n")[0]).toBe(
			"Found 150 hits (showing 1-100, offset=0, limit=100, nextOffset=100, truncated=true):",
		);
		expect(first.text).toContain(`L2 sha256=${sha256(lines[1])} ${lines[1]}`);

		expect(first.details.evidenceRefs).toHaveLength(100);
		for (let index = 0; index < first.details.evidenceRefs.length; index += 1) {
			const ref = first.details.evidenceRefs[index];
			const expectedLine = expectedLines[index];
			const hit = first.details.hits[index];
			expect(ref.kind).toBe("log");
			expect(ref.source).toBe("app.log");
			expect(ref.locator).toEqual({ line: expectedLine });
			expect(hit.line).toBe(expectedLine);
			expect(ref.snippetHash).toBe(sha256(lines[expectedLine - 1]));
			expect(ref.excerpt).toBe(lines[expectedLine - 1]);
			expect("verifiedExcerpt" in ref).toBe(false);
		}

		const second = await search(tool, { path: "app.log", pattern: "ERROR", offset: first.details.nextOffset });
		expect(second.isError).toBe(false);
		expect(second.details.offset).toBe(100);
		expect(second.details.totalHits).toBe(150);
		expect(second.details.hits).toHaveLength(50);
		expect(second.details.hits[0].line).toBe(202);
		expect(second.details.hits[49].line).toBe(300);
		expect(second.details.nextOffset).toBeNull();
		expect(second.details.truncated).toBe(false);
		expect(second.details.evidenceRefs).toHaveLength(50);
		expect(second.text.split("\n")[0]).toBe(
			"Found 150 hits (showing 101-150, offset=100, limit=100, nextOffset=null, truncated=false):",
		);

		const third = await search(tool, { path: "app.log", pattern: "ERROR", offset: 150 });
		expect(third.details.hits).toEqual([]);
		expect(third.details.nextOffset).toBeNull();
		expect(third.details.truncated).toBe(false);
	});

	it("clamps limit=101 to 100, clamps invalid limits, and treats invalid offsets as 0", async () => {
		const { config } = setupWorkspace();
		const tool = logSearchTool(config);

		const clamped = await search(tool, { path: "app.log", pattern: "ERROR", limit: 101 });
		expect(clamped.isError).toBe(false);
		expect(clamped.details.hits).toHaveLength(100);
		expect(clamped.details.nextOffset).toBe(100);
		expect(clamped.details.truncated).toBe(true);
		expect(clamped.text).toContain("limit=100");

		const zeroLimit = await search(tool, { path: "app.log", pattern: "ERROR", limit: 0 });
		expect(zeroLimit.isError).toBe(false);
		expect(zeroLimit.details.hits).toHaveLength(1);
		expect(zeroLimit.details.nextOffset).toBe(1);
		expect(zeroLimit.details.truncated).toBe(true);

		const negativeOffset = await search(tool, { path: "app.log", pattern: "ERROR", offset: -5, limit: 2 });
		expect(negativeOffset.details.offset).toBe(0);
		expect(negativeOffset.details.hits.map((hit) => hit.line)).toEqual([2, 4]);

		const fractionalOffset = await search(tool, { path: "app.log", pattern: "ERROR", offset: 2.5, limit: 2 });
		expect(fractionalOffset.details.offset).toBe(0);
		expect(fractionalOffset.details.hits.map((hit) => hit.line)).toEqual([2, 4]);

		const none = await search(tool, { path: "app.log", pattern: "NOPE" });
		expect(none.isError).toBe(false);
		expect(none.details.totalHits).toBe(0);
		expect(none.details.hits).toEqual([]);
		expect(none.details.evidenceRefs).toEqual([]);
		expect(none.details.nextOffset).toBeNull();
		expect(none.details.truncated).toBe(false);
	});

	it("caps per-hit text at 500 chars and content lines at 120 chars with hash at the line start", async () => {
		const { ws, config } = setupWorkspace();
		const longLine = `ERROR ${"x".repeat(800)}`;
		writeFileSync(join(ws.readRoot, "long.log"), `${longLine}\n`, "utf8");
		const tool = logSearchTool(config);
		const result = await search(tool, { path: "long.log", pattern: "ERROR" });
		expect(result.isError).toBe(false);
		expect(result.details.hits[0].text.length).toBeLessThanOrEqual(500);
		expect(result.details.hits[0].text.endsWith("\u2026")).toBe(true);
		expect(result.details.evidenceRefs[0].snippetHash).toBe(sha256(longLine));
		const contentLine = result.text.split("\n")[1];
		const prefix = `L1 sha256=${sha256(longLine)} `;
		expect(contentLine.startsWith(prefix)).toBe(true);
		expect(contentLine.startsWith(`${prefix}ERROR `)).toBe(true);
		const shownText = contentLine.slice(prefix.length);
		expect(Array.from(shownText).length).toBeLessThanOrEqual(120);
		expect(contentLine.length).toBeLessThanOrEqual(230);
	});
});

describe("log_search matching and line normalization", () => {
	it("matches CRLF/CR normalized lines with consistent line numbers and snippetHash", async () => {
		const { config } = setupWorkspace();
		const tool = logSearchTool(config);
		const result = await search(tool, { path: "crlf.log", pattern: "ERROR" });
		expect(result.isError).toBe(false);
		expect(result.details.totalHits).toBe(2);
		expect(result.details.hits.map((hit) => hit.line)).toEqual([1, 3]);
		expect(result.details.hits.map((hit) => hit.text)).toEqual(["alpha ERROR", "gamma ERROR"]);
		expect(result.details.evidenceRefs.map((ref) => ref.snippetHash)).toEqual([
			sha256("alpha ERROR"),
			sha256("gamma ERROR"),
		]);
		expect(result.text).not.toContain("\r");
	});

	it("rejects overlong patterns, bounds regex input per line, and honors abort signals", async () => {
		const { ws, config } = setupWorkspace();
		const tool = logSearchTool(config);

		const tooLong = await search(tool, { path: "app.log", pattern: "E".repeat(129) });
		expect(tooLong.isError).toBe(true);
		expect(tooLong.text).toContain("pattern is too long");
		expect(tooLong.details.evidenceRefs).toEqual([]);

		const boundary = await search(tool, { path: "app.log", pattern: "E".repeat(128), literal: true });
		expect(boundary.isError).toBe(false);

		const lateMatch = `${"x".repeat(2100)}ERROR`;
		writeFileSync(join(ws.readRoot, "late.log"), `${lateMatch}\n`, "utf8");
		const regexResult = await search(tool, { path: "late.log", pattern: "ERROR" });
		expect(regexResult.isError).toBe(false);
		expect(regexResult.details.totalHits).toBe(0);
		const literalResult = await search(tool, { path: "late.log", pattern: "ERROR", literal: true });
		expect(literalResult.details.totalHits).toBe(1);

		const controller = new AbortController();
		controller.abort();
		const aborted = await search(tool, { path: "app.log", pattern: "ERROR" }, controller.signal);
		expect(aborted.isError).toBe(true);
		expect(aborted.text.toLowerCase()).toContain("cancel");
		expect(aborted.details.evidenceRefs).toEqual([]);
	});

	it("limits baseline collection to a safe cap while still counting total hits", async () => {
		const { ws, config } = setupWorkspace(false);
		const lines = Array.from({ length: 5100 }, (_, index) => `ERROR line=${index + 1}`);
		writeFileSync(join(ws.readRoot, "many.log"), lines.join("\n"), "utf8");
		const tool = logSearchTool(config);
		const result = await search(tool, { path: "many.log", pattern: "ERROR" });
		expect(result.isError).toBe(false);
		expect(result.details.totalHits).toBe(5100);
		expect(result.details.hits).toHaveLength(5000);
		expect(result.details.evidenceRefs).toHaveLength(5000);
		expect(result.details.nextOffset).toBeNull();
		expect(result.details.truncated).toBe(false);
		expect(result.text).toContain("baseline collects at most 5000 hits");
	});

	it("supports ignoreCase, literal, and reports invalid regexes without throwing", async () => {
		const { config } = setupWorkspace();
		const tool = logSearchTool(config);

		const sensitive = await search(tool, { path: "app.log", pattern: "error" });
		expect(sensitive.details.totalHits).toBe(0);
		const insensitive = await search(tool, { path: "app.log", pattern: "error", ignoreCase: true });
		expect(insensitive.details.totalHits).toBe(150);

		const literal = await search(tool, { path: "crlf.log", pattern: "alpha ERROR", literal: true });
		expect(literal.details.totalHits).toBe(1);
		expect(literal.details.hits[0].line).toBe(1);

		const invalid = await search(tool, { path: "app.log", pattern: "[" });
		expect(invalid.isError).toBe(true);
		expect(invalid.text).toContain("invalid regular expression");
		expect(invalid.text).toContain("literal: true");
		expect(invalid.details.evidenceRefs).toEqual([]);

		const literalBracket = await search(tool, { path: "special.log", pattern: "[", literal: true });
		expect(literalBracket.isError).toBe(false);
		expect(literalBracket.details.totalHits).toBe(1);
		expect(literalBracket.details.hits[0].line).toBe(1);
	});
});

describe("log_search path safety", () => {
	it("blocks traversal, absolute outside paths, symlink escapes, sensitive files, and missing files under both P7 modes", async () => {
		for (const p7Enabled of [true, false]) {
			const { ws, config } = setupWorkspace(p7Enabled);
			const tool = logSearchTool(config);
			const outside = join(ws.base, "outside.log");
			const cases: Array<Record<string, unknown>> = [
				{ path: "../outside.log", pattern: "ERROR" },
				{ path: outside, pattern: "ERROR" },
				{ path: "link-outside.txt", pattern: "outside" },
				{ path: ".env", pattern: "SECRET" },
				{ path: "missing.log", pattern: "ERROR" },
			];
			for (const params of cases) {
				const result = await search(tool, params);
				expect(result.isError, `P7=${p7Enabled} ${JSON.stringify(params)}`).toBe(true);
				expect(result.details.evidenceRefs, `P7=${p7Enabled}`).toEqual([]);
				expect(result.details.totalHits, `P7=${p7Enabled}`).toBe(0);
				expect(result.text).not.toContain("secret ERROR");
			}
		}
	});
});

describe("log_search P7_ENABLED=false baseline", () => {
	it("returns all hits without an omitted limit, honors explicit limits above 100, and keeps pagination metadata neutral", async () => {
		const { config } = setupWorkspace(false);
		const tool = logSearchTool(config);

		const all = await search(tool, { path: "app.log", pattern: "ERROR" });
		expect(all.isError).toBe(false);
		expect(all.details.totalHits).toBe(150);
		expect(all.details.hits).toHaveLength(150);
		expect(all.details.offset).toBe(0);
		expect(all.details.nextOffset).toBeNull();
		expect(all.details.truncated).toBe(false);
		expect(all.details.evidenceRefs).toHaveLength(150);
		expect(all.text).toContain("nextOffset=null");
		expect(all.text).toContain("truncated=false");

		const aboveCap = await search(tool, { path: "app.log", pattern: "ERROR", limit: 101 });
		expect(aboveCap.details.hits).toHaveLength(101);
		expect(aboveCap.details.nextOffset).toBeNull();
		expect(aboveCap.details.truncated).toBe(false);

		const explicit = await search(tool, { path: "app.log", pattern: "ERROR", limit: 10 });
		expect(explicit.details.hits).toHaveLength(10);
		expect(explicit.details.totalHits).toBe(150);
		expect(explicit.details.nextOffset).toBeNull();
		expect(explicit.details.truncated).toBe(false);
	});
});

describe("log_search P1 integration and grep clamp", () => {
	it("classifies log_search as L1 inside allowedReadRoot and L4 outside", () => {
		const { ws, config } = setupWorkspace();
		const context = createToolClassificationContext(config);
		const allowed = classifyToolCall(
			"log_search",
			{ path: "app.log", pattern: "ERROR", limit: 10 },
			{ ...context, cwd: ws.readRoot },
		);
		expect(allowed.level).toBe("L1");
		expect(allowed.reasonCode).toBe("allowed");
		const blocked = classifyToolCall(
			"log_search",
			{ path: "../outside.log", pattern: "ERROR" },
			{ ...context, cwd: ws.readRoot },
		);
		expect(blocked.level).toBe("L4");
		expect(blocked.reasonCode).toBe("read_outside_root");
	});

	it("clampGrepLimit only mutates limit and maps unset/clamped/invalid/kept cases", () => {
		const unset: { limit?: unknown; pattern: string } = { pattern: "ERROR" };
		expect(clampGrepLimit(unset, 100)).toEqual({ changed: true, limit: 100, outcome: "unset" });
		expect(unset.limit).toBe(100);
		expect(unset.pattern).toBe("ERROR");

		const oversized = { limit: 101, pattern: "ERROR", path: "app.log" };
		expect(clampGrepLimit(oversized, 100)).toEqual({ changed: true, limit: 100, outcome: "clamped" });
		expect(oversized).toEqual({ limit: 100, pattern: "ERROR", path: "app.log" });

		const kept = { limit: 50 };
		expect(clampGrepLimit(kept, 100)).toEqual({ changed: false, limit: 50, outcome: "kept" });
		expect(kept.limit).toBe(50);

		const atCap = { limit: 100 };
		expect(clampGrepLimit(atCap, 100)).toEqual({ changed: false, limit: 100, outcome: "kept" });

		for (const invalid of [0, -3, 2.5, "50", null]) {
			const input: { limit?: unknown } = { limit: invalid };
			expect(clampGrepLimit(input, 100)).toEqual({ changed: true, limit: 100, outcome: "invalid" });
			expect(input.limit).toBe(100);
		}
	});

	it("clamps grep limit in place through the extension tool_call hook only when P7 is enabled and P1 allows", async () => {
		const on = await startExtension();
		const allowedInput: Record<string, unknown> = { pattern: "ERROR", path: "app.log", limit: 500, context: 2 };
		const result = await on.harness.dispatch(
			"tool_call",
			{ type: "tool_call", toolCallId: "call-grep-1", toolName: "grep", input: allowedInput },
			on.ctx,
		);
		expect(result).toBeUndefined();
		expect(allowedInput).toEqual({ pattern: "ERROR", path: "app.log", limit: 100, context: 2 });

		const unsetInput: Record<string, unknown> = { pattern: "ERROR", path: "app.log" };
		await on.harness.dispatch(
			"tool_call",
			{ type: "tool_call", toolCallId: "call-grep-2", toolName: "grep", input: unsetInput },
			on.ctx,
		);
		expect(unsetInput.limit).toBe(100);

		const readInput: Record<string, unknown> = { path: "app.log", limit: 500 };
		await on.harness.dispatch(
			"tool_call",
			{ type: "tool_call", toolCallId: "call-read-1", toolName: "read", input: readInput },
			on.ctx,
		);
		expect(readInput.limit).toBe(500);

		const blockedInput: Record<string, unknown> = { pattern: "ERROR", path: "../outside.log", limit: 500 };
		const blocked = await on.harness.dispatch(
			"tool_call",
			{ type: "tool_call", toolCallId: "call-grep-blocked", toolName: "grep", input: blockedInput },
			on.ctx,
		);
		expect(blocked).toMatchObject({ block: true });
		expect(blockedInput.limit).toBe(500);

		const off = await startExtension((raw) => {
			raw.features.P7_ENABLED = false;
		});
		const offInput: Record<string, unknown> = { pattern: "ERROR", path: "app.log", limit: 500 };
		await off.harness.dispatch(
			"tool_call",
			{ type: "tool_call", toolCallId: "call-grep-off", toolName: "grep", input: offInput },
			off.ctx,
		);
		expect(offInput.limit).toBe(500);
	});
});
