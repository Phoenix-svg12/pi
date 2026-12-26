import { writeFileSync } from "node:fs";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it, vi } from "vitest";
import incidentExtension from "../src/index.ts";
import { truncateText, truncateToolResult, truncateUtf8 } from "../src/context/truncate.ts";
import type { EvidenceRef } from "../src/types.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

type Handler = (event: unknown, ctx: unknown) => unknown;

interface ExtensionHarness {
	flags: Map<string, string | boolean>;
	handlers: Map<string, Handler[]>;
	dispatch(eventName: string, event: unknown, ctx: unknown): Promise<unknown>;
}

const workspaces: TempWorkspace[] = [];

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
	config: RawIncidentConfig;
}> {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate?.(raw);
	const configPath = `${ws.base}/runtime-config.json`;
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
	return { ws, harness, ctx, config: raw };
}

function makeLogLines(count: number, errorLines: readonly number[]): string[] {
	const errorSet = new Set(errorLines);
	return Array.from({ length: count }, (_, index) => {
		const line = index + 1;
		if (errorSet.has(line)) {
			return `2026-12-20T15:00:${String(line % 60).padStart(2, "0")}.000Z ERROR [gateway-svc] java.lang.OutOfMemoryError: Java heap space (OOM_HEAP) line=${line}`;
		}
		return `2026-12-20T15:00:00.000Z INFO  [gateway-svc] request handled line=${line}`;
	});
}

function lineCount(text: string): number {
	const lines = text.split(/\r\n|\n|\r/);
	if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
	return lines.length;
}

function hasLoneSurrogate(text: string): boolean {
	for (const char of text) {
		const codePoint = char.codePointAt(0) ?? 0;
		if (codePoint >= 0xd800 && codePoint <= 0xdfff) return true;
	}
	return false;
}

const SAMPLE_REF: EvidenceRef = {
	kind: "log",
	source: "app.log",
	locator: { line: 250 },
	snippetHash: "a".repeat(64),
	excerpt: "OutOfMemoryError",
};

function makeStructuredSummaryText(): { text: string; evidenceRefs: EvidenceRef[]; anomalies: unknown[] } {
	const evidenceRefs: EvidenceRef[] = Array.from({ length: 80 }, (_, index) => ({
		kind: "log",
		source: "app.log",
		locator: { line: index + 1 },
		snippetHash: (index % 16).toString(16).repeat(64).slice(0, 64),
		excerpt: `2026-12-20T15:00:00.000Z ERROR [gateway-svc] java.lang.OutOfMemoryError line=${index + 1} ${"detail ".repeat(12)}`,
	}));
	const anomalies = Array.from({ length: 14 }, (_, index) => ({
		kind: "log_error_cluster",
		summary: `ERROR log cluster: ${index + 1} lines ${"context ".repeat(20)}`,
		windowStart: "2026-12-20T15:00:00.000Z",
		windowEnd: "2026-12-20T15:05:00.000Z",
		evidenceRefs: evidenceRefs.slice(index, index + 8),
	}));
	const summary = {
		schemaVersion: 1,
		tool: "log_parse",
		source: "app.log",
		found: true,
		format: "log",
		totalLines: 400,
		recordCount: 400,
		anomalies,
		evidenceRefs,
		service: {
			status: "ok",
			errorKind: "none",
			uncertain: false,
			timeoutAttempts: 0,
			circuitState: "closed",
		},
	};
	const text = ["log_parse succeeded (source=app.log, found=true).", JSON.stringify(summary)].join("\n");
	return { text, evidenceRefs, anomalies };
}

function parseP7Stderr(writeSpy: ReturnType<typeof vi.spyOn>): Array<Record<string, unknown>> {
	const records: Array<Record<string, unknown>> = [];
	for (const call of writeSpy.mock.calls) {
		const chunk = call[0];
		if (typeof chunk !== "string") continue;
		for (const line of chunk.split(/\r?\n/)) {
			if (!line.trim().startsWith("{")) continue;
			try {
				const parsed = JSON.parse(line) as Record<string, unknown>;
				if (parsed.source === "incident-p7") records.push(parsed);
			} catch {
				// Other stderr lines are ignored.
			}
		}
	}
	return records;
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
	vi.restoreAllMocks();
});

describe("truncateText", () => {
	it("truncates a 400-line log to at most 60 lines and 8192 bytes with head, hit, tail, and marker", () => {
		const lines = makeLogLines(400, [250, 300]);
		const original = lines.join("\n");
		const result = truncateText(original, { maxLines: 60, maxBytes: 8192 });

		expect(result.truncated).toBe(true);
		expect(result.stats.originalLines).toBe(400);
		expect(result.stats.shownLines).toBeLessThanOrEqual(60);
		expect(result.stats.shownBytes).toBeLessThanOrEqual(8192);
		expect(result.stats.shownLines).toBe(lineCount(result.text));
		expect(lineCount(result.text)).toBeLessThanOrEqual(60);
		expect(Buffer.byteLength(result.text, "utf8")).toBeLessThanOrEqual(8192);

		const resultLines = result.text.split("\n");
		expect(resultLines[0]).toBe(lines[0]);
		const marker = resultLines[resultLines.length - 1];
		expect(marker).toBe(`[truncated: original 400 lines, shown ${result.stats.shownLines} lines]`);
		// Tail lines are kept immediately before the marker.
		expect(resultLines[resultLines.length - 2]).toBe(lines[399]);
		// Mid-file anomaly lines are retained as hit fragments.
		expect(result.text).toContain(lines[249]);
		expect(result.text).toContain(lines[299]);
		// Lines outside head/hit/tail budgets are dropped.
		expect(result.text).not.toContain("handled line=100");
	});

	it("leaves short output byte-identical", () => {
		const original = "alpha\nbeta\ngamma\n";
		const result = truncateText(original, { maxLines: 60, maxBytes: 8192 });
		expect(result.truncated).toBe(false);
		expect(result.text).toBe(original);
		expect(result.stats).toEqual({
			originalLines: 3,
			shownLines: 3,
			originalBytes: Buffer.byteLength(original, "utf8"),
			shownBytes: Buffer.byteLength(original, "utf8"),
		});
	});

	it("enforces the byte cap even for a single oversized line", () => {
		const original = "x".repeat(20000);
		const result = truncateText(original, { maxLines: 60, maxBytes: 8192 });
		expect(result.truncated).toBe(true);
		expect(result.stats.originalLines).toBe(1);
		expect(result.stats.shownLines).toBe(2);
		expect(Buffer.byteLength(result.text, "utf8")).toBeLessThanOrEqual(8192);
		expect(result.text).toContain("[truncated: original 1 lines, shown 2 lines]");
	});

	it("never splits multibyte characters when trimming to the byte budget", () => {
		const lines = Array.from({ length: 400 }, (_, index) => `日志🎉行${index + 1}: ${"数据".repeat(40)}`);
		const original = lines.join("\n");
		const result = truncateText(original, { maxLines: 60, maxBytes: 8192 });
		expect(result.truncated).toBe(true);
		expect(Buffer.byteLength(result.text, "utf8")).toBeLessThanOrEqual(8192);
		expect(result.stats.shownBytes).toBeLessThanOrEqual(8192);
		expect(hasLoneSurrogate(result.text)).toBe(false);
		expect(Buffer.from(result.text, "utf8").toString("utf8")).toBe(result.text);
		expect(result.text).not.toContain("\uFFFD");
		expect(lineCount(result.text)).toBeLessThanOrEqual(60);
		expect(result.text).toContain("[truncated: original 400 lines, shown ");
	});

	it("fills the line budget with ordinary middle lines when anomaly hits do not use the quota", () => {
		const lines = Array.from({ length: 61 }, (_, index) => `2026-12-20T15:00:00.000Z INFO ordinary line=${index + 1}`);
		const result = truncateText(lines.join("\n"), { maxLines: 60, maxBytes: 8192 });
		expect(result.truncated).toBe(true);
		expect(result.stats.shownLines).toBe(60);
		expect(lineCount(result.text)).toBe(60);
		expect(result.text.split("\n")[59]).toBe("[truncated: original 61 lines, shown 60 lines]");
	});

	it("truncates a 30KB structured diagnostic summary at element boundaries into parseable JSON", () => {
		const { text } = makeStructuredSummaryText();
		expect(Buffer.byteLength(text, "utf8")).toBeGreaterThan(30000);
		const outcome = truncateToolResult(
			{ content: [{ type: "text", text }] },
			{ maxLines: 60, maxBytes: 8192 },
		);
		expect(outcome.kind).toBe("truncated");
		if (outcome.kind !== "truncated") return;
		const output = outcome.result.content[0];
		expect(output.type).toBe("text");
		if (output.type !== "text") return;
		expect(Buffer.byteLength(output.text, "utf8")).toBeLessThanOrEqual(8192);
		const outputLines = output.text.split("\n");
		expect(outputLines.length).toBeLessThanOrEqual(60);
		expect(output.text).toMatch(/\[truncated: original 2 lines, shown 3 lines\]/);
		expect(outputLines[0]).toContain("truncated: showing ");
		expect(outputLines[0]).toContain("evidenceRefs");

		const jsonLine = outputLines.find((line) => line.startsWith("{"));
		expect(jsonLine).toBeDefined();
		if (jsonLine === undefined) return;
		const parsed = JSON.parse(jsonLine) as {
			anomalies: Array<{ evidenceRefs: EvidenceRef[] }>;
			evidenceRefs: EvidenceRef[];
		};
		expect(parsed.evidenceRefs.length).toBeGreaterThan(0);
		expect(parsed.evidenceRefs.length).toBeLessThan(80);
		expect(outputLines[0]).toContain(`showing ${parsed.evidenceRefs.length}/80 evidenceRefs`);
		for (const ref of parsed.evidenceRefs) {
			expect(ref.snippetHash).toMatch(/^[0-9a-f]{64}$/);
			expect(ref.locator.line).toBeGreaterThan(0);
			expect(ref.kind).toBe("log");
		}
		for (const anomaly of parsed.anomalies) {
			expect(Array.isArray(anomaly.evidenceRefs)).toBe(true);
			for (const ref of anomaly.evidenceRefs) {
				expect(ref.snippetHash).toMatch(/^[0-9a-f]{64}$/);
				expect(ref.locator.line).toBeGreaterThan(0);
			}
		}
		expect(outcome.stats.shownBytes).toBeLessThanOrEqual(8192);
		expect(outcome.stats.shownLines).toBe(outputLines.length);
	});

	it("keeps a minimal parseable summary with empty evidenceRefs under extreme byte limits", () => {
		const { text } = makeStructuredSummaryText();
		const outcome = truncateToolResult(
			{ content: [{ type: "text", text }] },
			{ maxLines: 60, maxBytes: 400 },
		);
		expect(outcome.kind).toBe("truncated");
		if (outcome.kind !== "truncated") return;
		const output = outcome.result.content[0];
		if (output.type !== "text") return;
		expect(Buffer.byteLength(output.text, "utf8")).toBeLessThanOrEqual(400);
		expect(output.text).toContain("[truncated: original 2 lines, shown ");
		const jsonLine = output.text.split("\n").find((line) => line.startsWith("{"));
		expect(jsonLine).toBeDefined();
		if (jsonLine === undefined) return;
		const parsed = JSON.parse(jsonLine) as { evidenceRefs: unknown[]; anomalies: unknown[] };
		expect(parsed.evidenceRefs).toEqual([]);
		expect(parsed.anomalies).toEqual([]);
	});

	it("truncateUtf8 keeps whole code points and adds an ellipsis", () => {
		expect(truncateUtf8("abc", 10)).toBe("abc");
		expect(truncateUtf8("中文测试", 10)).toBe("中文\u2026");
		expect(hasLoneSurrogate(truncateUtf8("🎉🎉🎉", 8))).toBe(false);
		expect(Buffer.byteLength(truncateUtf8("🎉🎉🎉", 8), "utf8")).toBeLessThanOrEqual(8);
	});
});

describe("truncateToolResult", () => {
	it("preserves non-text blocks and returns structuredContent unchanged", () => {
		const longText = makeLogLines(400, [250]).join("\n");
		const structuredContent = { rows: [1, 2, 3] };
		const image = { type: "image" as const, data: "abc", mimeType: "image/png" };
		const outcome = truncateToolResult(
			{
				content: [{ type: "text", text: longText }, image],
				structuredContent,
			},
			{ maxLines: 60, maxBytes: 8192 },
		);
		expect(outcome.kind).toBe("truncated");
		if (outcome.kind !== "truncated") return;
		expect(outcome.result.content).toHaveLength(2);
		const textBlock = outcome.result.content[0];
		expect(textBlock.type).toBe("text");
		if (textBlock.type !== "text") return;
		expect(textBlock.text).toContain("[truncated: original 400 lines, shown ");
		expect(outcome.result.content[1]).toBe(image);
		expect(outcome.result.structuredContent).toBe(structuredContent);
		expect(outcome.stats.shownLines).toBe(lineCount(textBlock.text));
	});

	it("preserves details.evidenceRefs and structuredContent when truncating structured summary output", async () => {
		const ext = await startExtension();
		const { text, evidenceRefs } = makeStructuredSummaryText();
		const details = { schemaVersion: 1, tool: "log_parse", evidenceRefs };
		const structuredContent = { preserved: "structured" };
		const event = {
			type: "tool_result",
			toolCallId: "call-structured",
			toolName: "log_parse",
			input: {},
			content: [{ type: "text", text }],
			structuredContent,
			details,
			isError: false,
		};
		const hookResult = (await ext.harness.dispatch("tool_result", event, ext.ctx)) as
			| { content?: Array<{ type: string; text?: string }>; structuredContent?: unknown }
			| undefined;
		expect(hookResult?.content?.[0]?.text).toContain("[truncated: original 2 lines, shown ");
		expect(hookResult?.structuredContent).toBe(structuredContent);
		expect((details.evidenceRefs as EvidenceRef[]).length).toBe(80);
		expect(event.content[0].text).not.toContain("[truncated:");
	});

	it("returns unchanged when below thresholds", () => {
		const content = [{ type: "text" as const, text: "short" }];
		expect(truncateToolResult({ content }, { maxLines: 60, maxBytes: 8192 })).toEqual({ kind: "unchanged" });
	});
});

describe("P7 tool_result hook", () => {
	it("truncates read, bash, and custom tool outputs while preserving details, evidenceRefs, structuredContent, and isError", async () => {
		const ext = await startExtension();
		const longText = makeLogLines(400, [250, 300]).join("\n");
		const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);

		for (const toolName of ["read", "bash", "log_parse"]) {
			const details = { schemaVersion: 1, tool: toolName, evidenceRefs: [SAMPLE_REF] };
			const structuredContent = { preserved: toolName };
			const event = {
				type: "tool_result",
				toolCallId: `call-${toolName}`,
				toolName,
				input: {},
				content: [{ type: "text", text: longText }],
				structuredContent,
				details,
				isError: false,
			};
			const hookResult = (await ext.harness.dispatch("tool_result", event, ext.ctx)) as
				| {
						content?: Array<{ type: string; text?: string }>;
						details?: unknown;
						structuredContent?: unknown;
						isError?: unknown;
				  }
				| undefined;
			expect(hookResult, toolName).toBeDefined();
			if (!hookResult) continue;
			expect(hookResult.details, toolName).toBeUndefined();
			expect(hookResult.isError, toolName).toBeUndefined();
			expect(hookResult.structuredContent, toolName).toBe(structuredContent);
			const text = hookResult.content?.[0]?.text ?? "";
			expect(lineCount(text), toolName).toBeLessThanOrEqual(60);
			expect(Buffer.byteLength(text, "utf8"), toolName).toBeLessThanOrEqual(8192);
			expect(text, toolName).toContain("[truncated: original 400 lines, shown ");

			// Mirror pi's ToolResultEventResult merge semantics: omitted fields stay as they were.
			const merged: {
				content: Array<{ type: string; text?: string }>;
				details: unknown;
				structuredContent?: unknown;
				isError: boolean;
			} = {
				content: event.content as Array<{ type: string; text?: string }>,
				details: event.details,
				structuredContent: event.structuredContent as unknown,
				isError: event.isError,
			};
			if (hookResult.content !== undefined) {
				merged.content = hookResult.content;
				if (hookResult.structuredContent === undefined) delete merged.structuredContent;
				else merged.structuredContent = hookResult.structuredContent;
			}
			if (hookResult.details !== undefined) merged.details = hookResult.details;
			expect(merged.details, toolName).toBe(details);
			expect((merged.details as { evidenceRefs: EvidenceRef[] }).evidenceRefs, toolName).toEqual([SAMPLE_REF]);
			expect(merged.structuredContent, toolName).toBe(structuredContent);
			expect(merged.isError, toolName).toBe(false);
		}

		const p7Events = parseP7Stderr(stderrSpy).filter((record) => record.event === "truncated");
		expect(p7Events).toHaveLength(3);
		expect(p7Events.map((record) => record.toolName)).toEqual(["read", "bash", "log_parse"]);
		for (const record of p7Events) {
			expect(record.originalLines).toBe(400);
			expect(Number(record.shownLines)).toBeLessThanOrEqual(60);
			expect(Number(record.originalBytes)).toBeGreaterThan(Number(record.shownBytes));
			expect(Number(record.shownBytes)).toBeLessThanOrEqual(8192);
		}
	});

	it("returns unchanged for short output and never logs a truncation", async () => {
		const ext = await startExtension();
		const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
		const event = {
			type: "tool_result",
			toolCallId: "call-short",
			toolName: "read",
			input: {},
			content: [{ type: "text", text: "short\noutput\n" }],
			details: { evidenceRefs: [SAMPLE_REF] },
			isError: false,
		};
		expect(await ext.harness.dispatch("tool_result", event, ext.ctx)).toBeUndefined();
		const p7Events = parseP7Stderr(stderrSpy).filter((record) => record.event === "truncated");
		expect(p7Events).toHaveLength(0);
	});

	it("leaves tool results untouched when P7_ENABLED=false", async () => {
		const ext = await startExtension((raw) => {
			raw.features.P7_ENABLED = false;
		});
		const longText = makeLogLines(400, [250]).join("\n");
		const event = {
			type: "tool_result",
			toolCallId: "call-off",
			toolName: "read",
			input: {},
			content: [{ type: "text", text: longText }],
			details: { evidenceRefs: [SAMPLE_REF] },
			isError: false,
		};
		expect(await ext.harness.dispatch("tool_result", event, ext.ctx)).toBeUndefined();
		expect(event.content[0].text).toBe(longText);
	});
});
