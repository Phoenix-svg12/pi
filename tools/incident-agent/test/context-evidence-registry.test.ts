import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { AgentMessage } from "@earendil-works/pi-agent-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
	buildTaskSection,
	createEvidenceRegistry,
	EVIDENCE_INDEX_CUSTOM_TYPE,
	extractClaimedPointers,
	MAX_INDEX_REFS,
	reconcilePointers,
	REEXAMINE_MARKER,
	TASK_SECTION_HEADING,
	type EvidencePointer,
} from "../src/context/evidence-registry.ts";
import incidentExtension from "../src/index.ts";
import type { EvidenceRef } from "../src/types.ts";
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

function logRef(
	line: number,
	overrides: Partial<{ source: string; snippetHash: string; excerpt: string }> = {},
): EvidenceRef {
	return {
		kind: "log",
		source: overrides.source ?? "app.log",
		locator: { line },
		snippetHash: overrides.snippetHash ?? sha256(`line-${line}`),
		excerpt: overrides.excerpt ?? `excerpt for line ${line}`,
	};
}

function metricRef(line: number): EvidenceRef {
	return {
		kind: "metric",
		source: "metrics.jsonl",
		locator: { line, metric: "http_errors_total", labels: { pod: "gateway" }, ts: "2026-12-20T15:00:00.000Z" },
		snippetHash: sha256(`metric-${line}`),
		excerpt: `metric sample on line ${line}`,
	};
}

function changeRef(line: number): EvidenceRef {
	return {
		kind: "change",
		source: "changes.jsonl",
		locator: { line, commit: `a1b2c3${line}` },
		snippetHash: sha256(`change-${line}`),
		excerpt: `change record on line ${line}`,
	};
}

function userMessage(text: string): AgentMessage {
	return { role: "user", content: text, timestamp: 1 };
}

function assistantTextMessage(text: string): AgentMessage {
	return {
		role: "assistant",
		content: [{ type: "text", text }],
		api: "openai-completions",
		provider: "deepseek",
		model: "deepseek-flash",
		usage: {
			input: 0,
			output: 0,
			cacheRead: 0,
			cacheWrite: 0,
			totalTokens: 0,
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
		},
		stopReason: "stop",
		timestamp: 1,
	};
}

function compactionSummaryMessage(summary: string): AgentMessage {
	return { role: "compactionSummary", summary, tokensBefore: 100, timestamp: 1 };
}

function reportText(evidenceRefs: EvidenceRef[]): string {
	const report = {
		schemaVersion: 1,
		caseId: "case-test",
		candidates: [
			{
				module: "gateway-svc",
				causeCode: "OOM_HEAP",
				confidence: "speculative",
				evidenceRefs,
			},
		],
	};
	return ["draft report", "```json", JSON.stringify(report, null, 2), "```"].join("\n");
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

async function recordToolEvidence(
	harness: ExtensionHarness,
	ctx: ExtensionContext,
	toolName: string,
	evidenceRefs: EvidenceRef[],
	toolCallId = `call-${toolName}`,
): Promise<unknown> {
	return harness.dispatch(
		"tool_result",
		{
			type: "tool_result",
			toolCallId,
			toolName,
			input: {},
			content: [{ type: "text", text: "short result" }],
			details: { schemaVersion: 1, tool: toolName, evidenceRefs },
			isError: false,
		},
		ctx,
	);
}

interface ContextResult {
	messages: AgentMessage[];
}

function injectedMessages(messages: readonly AgentMessage[]): Array<{
	role: string;
	customType?: string;
	content: string;
	display?: boolean;
	details?: Record<string, unknown>;
	timestamp?: number;
}> {
	return messages
		.filter((message) => message.role === "custom" && message.customType === EVIDENCE_INDEX_CUSTOM_TYPE)
		.map((message) => {
			const custom = message as unknown as {
				role: string;
				customType: string;
				content: string;
				display: boolean;
				details: Record<string, unknown>;
				timestamp: number;
			};
			return {
				role: custom.role,
				customType: custom.customType,
				content: typeof custom.content === "string" ? custom.content : "",
				display: custom.display,
				details: custom.details,
				timestamp: custom.timestamp,
			};
		});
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
				// Ignore non-JSON stderr lines.
			}
		}
	}
	return records;
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
	vi.restoreAllMocks();
});

describe("evidence registry and context injection", () => {
	it("collects evidenceRefs from tool results, dedupes in first-seen order, and injects a compact index", async () => {
		const ext = await startExtension();
		const ref1 = logRef(92, { excerpt: "2026-12-20T14:00:00.000Z ERROR pool exhausted" });
		const ref2 = logRef(95);
		const metric = metricRef(5);
		const change = changeRef(1);

		expect(await recordToolEvidence(ext.harness, ext.ctx, "log_parse", [ref1, ref2, ref2], "call-1")).toBeUndefined();
		expect(await recordToolEvidence(ext.harness, ext.ctx, "log_anomaly", [ref2, metric, change], "call-2")).toBeUndefined();

		const user = userMessage("investigate");
		const result = (await ext.harness.dispatch("context", { type: "context", messages: [user] }, ext.ctx)) as
			| ContextResult
			| undefined;
		expect(result).toBeDefined();
		if (!result) return;
		expect(result.messages).toHaveLength(2);
		expect(result.messages[0]).toBe(user);
		const injected = injectedMessages(result.messages);
		expect(injected).toHaveLength(1);
		const index = injected[0];
		expect(index.role).toBe("custom");
		expect(index.customType).toBe(EVIDENCE_INDEX_CUSTOM_TYPE);
		expect(index.display).toBe(false);
		expect(typeof index.timestamp).toBe("number");
		expect(index.details).toEqual({
			compactIndexVersion: 1,
			refCount: 4,
			shownRefCount: 4,
			missingPointers: [],
		});
		expect(index.content).toContain("[incident evidence index] refs=4 shown=4");
		expect(index.content).toContain(`[log=app.log:92 hash=${ref1.snippetHash.slice(0, 12)}]`);
		expect(index.content).toContain("2026-12-20T14:00:00.000Z ERROR pool exh\u2026");
		expect(index.content).toContain(`[log=app.log:95 hash=${ref2.snippetHash.slice(0, 12)}]`);
		expect(index.content).toContain(`[metric=metrics.jsonl:5 hash=${metric.snippetHash.slice(0, 12)}]`);
		expect(index.content).toContain(`[change=changes.jsonl:1 hash=${change.snippetHash.slice(0, 12)}]`);
		expect(index.content).not.toContain(REEXAMINE_MARKER);
	});

	it("survives compaction without duplicating the injected index and never cancels session_before_compact", async () => {
		const ext = await startExtension();
		const ref1 = logRef(92);
		const ref2 = logRef(120);
		await recordToolEvidence(ext.harness, ext.ctx, "log_parse", [ref1, ref2], "call-1");

		const user = userMessage("first");
		const first = (await ext.harness.dispatch("context", { type: "context", messages: [user] }, ext.ctx)) as ContextResult;
		expect(first.messages).toHaveLength(2);
		const firstIndex = injectedMessages(first.messages)[0];

		const summary = compactionSummaryMessage("compacted conversation summary");
		const afterCompaction = (
			await ext.harness.dispatch("context", { type: "context", messages: [summary] }, ext.ctx)
		) as ContextResult;
		expect(afterCompaction.messages).toHaveLength(2);
		expect(afterCompaction.messages[0]).toBe(summary);
		const secondIndex = injectedMessages(afterCompaction.messages);
		expect(secondIndex).toHaveLength(1);
		expect(secondIndex[0].content).toBe(firstIndex.content);
		expect(secondIndex[0].details).toEqual(firstIndex.details);
		expect(secondIndex[0].details).toMatchObject({ refCount: 2, shownRefCount: 2 });

		// A transcript that still carries the previous injected message must not accumulate copies.
		const withOldIndex = (
			await ext.harness.dispatch("context", { type: "context", messages: [user, first.messages[1], summary] }, ext.ctx)
		) as ContextResult;
		expect(withOldIndex.messages).toHaveLength(3);
		expect(withOldIndex.messages[0]).toBe(user);
		expect(withOldIndex.messages[1]).toBe(summary);
		expect(injectedMessages(withOldIndex.messages)).toHaveLength(1);

		const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
		const compactResult = await ext.harness.dispatch(
			"session_before_compact",
			{
				type: "session_before_compact",
				preparation: {},
				branchEntries: [],
				reason: "threshold",
				willRetry: false,
				signal: new AbortController().signal,
			},
			ext.ctx,
		);
		expect(compactResult).toBeUndefined();
		const events = parseP7Stderr(stderrSpy).filter((record) => record.event === "session_before_compact");
		expect(events).toHaveLength(1);
		expect(events[0].registryRefCount).toBe(2);
	});

	it("marks claimed pointers missing from the registry with 需重新取证 and leaves original messages unchanged", async () => {
		const ext = await startExtension();
		const knownRef = logRef(92);
		const missingRef = logRef(999);
		await recordToolEvidence(ext.harness, ext.ctx, "log_parse", [knownRef], "call-1");

		const assistant = assistantTextMessage(reportText([knownRef, missingRef]));
		const user = userMessage("investigate");
		const originalMessages = [user, assistant];
		const result = (await ext.harness.dispatch(
			"context",
			{ type: "context", messages: originalMessages },
			ext.ctx,
		)) as ContextResult;
		expect(result).toBeDefined();
		expect(originalMessages).toHaveLength(2);
		const injected = injectedMessages(result.messages);
		expect(injected).toHaveLength(1);
		expect(injected[0].content).toContain(`${REEXAMINE_MARKER}: app.log:999`);
		expect(injected[0].content).not.toContain(`${REEXAMINE_MARKER}: app.log:92`);
		expect(injected[0].details).toEqual({
			compactIndexVersion: 1,
			refCount: 1,
			shownRefCount: 1,
			missingPointers: [{ source: "app.log", line: 999 }],
		});
		// Original messages are preserved in order and content is not silently edited.
		expect(result.messages[0]).toBe(user);
		expect(result.messages[1]).toBe(assistant);
		expect(JSON.stringify(result.messages[1])).toBe(JSON.stringify(assistant));
	});

	it("reconciles pointers by location and optional snippetHash, skipping malformed report drafts", () => {
		const knownRef = logRef(92);
		const registry = createEvidenceRegistry();
		registry.add([knownRef]);
		const claims: EvidencePointer[] = [
			{ source: "app.log", line: 92, snippetHash: knownRef.snippetHash },
			{ source: "app.log", line: 92 },
			{ source: "app.log", line: 92, snippetHash: "f".repeat(64) },
			{ source: "app.log", line: 999, snippetHash: "e".repeat(64) },
			{ source: "app.log", line: 999, snippetHash: "e".repeat(64) },
		];
		const reconciled = reconcilePointers(registry.refs(), claims);
		expect(reconciled.known).toEqual([
			{ source: "app.log", line: 92, snippetHash: knownRef.snippetHash },
			{ source: "app.log", line: 92 },
		]);
		expect(reconciled.missing).toEqual([
			{ source: "app.log", line: 92, snippetHash: "f".repeat(64) },
			{ source: "app.log", line: 999, snippetHash: "e".repeat(64) },
		]);

		expect(extractClaimedPointers([userMessage("no report")])).toEqual([]);
		expect(
			extractClaimedPointers([assistantTextMessage("```json\n{\"schemaVersion\":1,\"candidates\":[broken\n```")]),
		).toEqual([]);
		expect(
			extractClaimedPointers([assistantTextMessage('```json\n{"not":"a report"}\n```')]),
		).toEqual([]);
	});

	it("still injects the index when an assistant report draft is malformed", async () => {
		const ext = await startExtension();
		await recordToolEvidence(ext.harness, ext.ctx, "log_parse", [logRef(92)], "call-1");
		const malformed = assistantTextMessage("```json\n{\"schemaVersion\":1,\"candidates\":[broken\n```");
		const result = (await ext.harness.dispatch(
			"context",
			{ type: "context", messages: [userMessage("go"), malformed] },
			ext.ctx,
		)) as ContextResult;
		const injected = injectedMessages(result.messages);
		expect(injected).toHaveLength(1);
		expect(injected[0].content).not.toContain(REEXAMINE_MARKER);
		expect(injected[0].details).toMatchObject({ refCount: 1, missingPointers: [] });
		expect(result.messages[1]).toBe(malformed);
	});

	it("caps the injected index at 50 refs and truncates excerpts to 40 code points", async () => {
		const ext = await startExtension();
		const longExcerpt = "详情🎉".repeat(100);
		const refs = Array.from({ length: 60 }, (_, index) =>
			logRef(index + 1, { excerpt: `${longExcerpt} line-${index + 1}` }),
		);
		await recordToolEvidence(ext.harness, ext.ctx, "log_parse", refs, "call-1");
		const result = (await ext.harness.dispatch(
			"context",
			{ type: "context", messages: [userMessage("go")] },
			ext.ctx,
		)) as ContextResult;
		const injected = injectedMessages(result.messages);
		expect(injected).toHaveLength(1);
		const content = injected[0].content;
		const refLines = content.split("\n").filter((line) => line.startsWith("[log="));
		expect(refLines).toHaveLength(MAX_INDEX_REFS);
		expect(content).toContain(`+${60 - MAX_INDEX_REFS} more refs held in the run registry`);
		for (const line of refLines) {
			const match = /^\[log=app\.log:\d+ hash=[0-9a-f]{12}\] (.*)$/.exec(line);
			expect(match, line).not.toBeNull();
			if (!match) continue;
			expect(Array.from(match[1]).length).toBeLessThanOrEqual(40);
		}
		expect(content).not.toContain("详情🎉".repeat(50));
		expect(injected[0].details).toEqual({
			compactIndexVersion: 1,
			refCount: 60,
			shownRefCount: MAX_INDEX_REFS,
			missingPointers: [],
		});
	});
});

describe("task layer before_agent_start", () => {
	it("appends the fixed task section to the existing system prompt and does not duplicate it", async () => {
		for (const p7Enabled of [true, false]) {
			const ext = await startExtension((raw) => {
				raw.features.P7_ENABLED = p7Enabled;
			});
			const basePrompt = "BASE SYSTEM PROMPT\nkeep existing instructions";
			const event = {
				type: "before_agent_start",
				messageType: "user",
				systemPrompt: basePrompt,
				prompt: "investigate",
				systemPromptOptions: {},
			};
			const result = (await ext.harness.dispatch("before_agent_start", event, ext.ctx)) as
				| { systemPrompt?: string }
				| undefined;
			expect(result?.systemPrompt, `P7=${p7Enabled}`).toBeDefined();
			const prompt = result?.systemPrompt ?? "";
			expect(prompt.startsWith(basePrompt)).toBe(true);
			expect(prompt).toContain(TASK_SECTION_HEADING);
			expect(prompt).toContain('"caseId":"case-test"');
			expect(prompt).toContain("```json");
			for (const needle of [
				"schemaVersion",
				"candidates",
				"confirmed",
				"speculative",
				"evidenceRefs",
				"snippetHash",
				"verifiedExcerpt",
				"1-based",
				"app.log",
				"log_search",
				REEXAMINE_MARKER,
				"L4",
			]) {
				expect(prompt, needle).toContain(needle);
			}
			expect(buildTaskSection("case-test")).toContain(TASK_SECTION_HEADING);

			const second = await ext.harness.dispatch(
				"before_agent_start",
				{ ...event, systemPrompt: prompt },
				ext.ctx,
			);
			expect(second).toBeUndefined();
		}
	});
});

describe("P7_ENABLED=false context behavior", () => {
	it("leaves the context hook inert and does not collect evidence from tool results", async () => {
		const ext = await startExtension((raw) => {
			raw.features.P7_ENABLED = false;
		});
		expect(
			await recordToolEvidence(ext.harness, ext.ctx, "log_parse", [logRef(92)], "call-1"),
		).toBeUndefined();
		expect(
			await ext.harness.dispatch("context", { type: "context", messages: [userMessage("go")] }, ext.ctx),
		).toBeUndefined();

		const assistant = assistantTextMessage(reportText([logRef(999)]));
		expect(
			await ext.harness.dispatch(
				"context",
				{ type: "context", messages: [userMessage("go"), assistant] },
				ext.ctx,
			),
		).toBeUndefined();
	});
});
