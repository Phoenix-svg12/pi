import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it, vi } from "vitest";
import incidentExtension from "../src/index.ts";
import { clearMarkers, consumeMarker } from "../src/trace/markers.ts";
import {
	createTempWorkspace,
	makeConfirmContext,
	makeRawConfig,
	type RawIncidentConfig,
	type TempWorkspace,
} from "./support.ts";

type Handler = (event: unknown, ctx: unknown) => unknown;

interface ExtensionHarness {
	flags: Map<string, string | boolean>;
	handlers: Map<string, Handler[]>;
	pi: ExtensionAPI;
}

const workspaces: TempWorkspace[] = [];
const tempDirs: string[] = [];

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
	return { flags, handlers, pi };
}

// Mirrors pi: handlers run in registration order and the first { block: true } result stops the event.
async function dispatch(harness: ExtensionHarness, eventName: string, event: unknown, ctx: unknown): Promise<unknown> {
	let result: unknown;
	for (const handler of harness.handlers.get(eventName) ?? []) {
		const current = await handler(event, ctx);
		if (current && typeof current === "object" && "block" in current && current.block === true) return current;
		if (current !== undefined) result = current;
	}
	return result;
}

async function startExtension(
	mutate?: (raw: RawIncidentConfig) => void,
	options: { configPath?: string; missingFlag?: boolean } = {},
): Promise<{
	ws: TempWorkspace;
	harness: ExtensionHarness;
	config: RawIncidentConfig;
	call(toolName: string, input: unknown, ctx: ReturnType<typeof makeConfirmContext>, toolCallId?: string): Promise<unknown>;
}> {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate?.(raw);
	let configPath = options.configPath;
	if (configPath === undefined) {
		configPath = join(ws.base, "runtime-config.json");
		writeFileSync(configPath, JSON.stringify(raw), "utf8");
	}
	const harness = setupHarness();
	if (!options.missingFlag) harness.flags.set("incident-config", configPath);
	const sessionCtx = makeConfirmContext("json");
	await dispatch(harness, "session_start", { type: "session_start", reason: "startup" }, sessionCtx);
	let callCount = 0;
	return {
		ws,
		harness,
		config: raw,
		async call(toolName, input, ctx, toolCallId = `call-${++callCount}`) {
			const event = { type: "tool_call", toolCallId, toolName, input } as unknown as ToolCallEvent;
			const scopedCtx = { ...ctx, cwd: ws.readRoot } as unknown as ExtensionContext;
			const result = await dispatch(harness, "tool_call", event, scopedCtx);
			return result;
		},
	};
}

function readAudit(ws: TempWorkspace): Array<Record<string, unknown>> {
	const path = makeRawConfig(ws).trace.policyAuditPath;
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.trim()
		.split("\n")
		.filter(Boolean)
		.map((line) => JSON.parse(line) as Record<string, unknown>);
}

afterEach(() => {
	clearMarkers();
	for (const ws of workspaces.splice(0)) ws.cleanup();
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
	vi.restoreAllMocks();
});

describe("P1 extension tool_call integration", () => {
	it("allows L1/L2 calls, writes audit, and never writes policy status to stdout", async () => {
		const stdoutSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
		const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
		const ext = await startExtension();
		const ctx = makeConfirmContext("json", { hasUI: false });
		const input = { path: "app.log" };
		const inputSnapshot = JSON.stringify(input);

		expect(await ext.call("read", input, ctx, "call-read")).toBeUndefined();
		expect(await ext.call("bash", { command: "cat app.log 2>&1 | head -n 2" }, ctx, "call-bash")).toBeUndefined();
		expect(JSON.stringify(input)).toBe(inputSnapshot);

		const audit = readAudit(ext.ws);
		expect(audit).toHaveLength(2);
		expect(audit[0]).toMatchObject({
			seq: 1,
			runId: "test-run-1",
			toolCallId: "call-read",
			toolName: "read",
			level: "L1",
			blocked: false,
			reasonCode: "allowed",
			argsSummary: "tool=read keys=path:7 basename=app.log",
		});
		expect(audit[1]).toMatchObject({
			seq: 2,
			level: "L2",
			blocked: false,
			reasonCode: "allowed",
		});
		expect(typeof audit[0].ts).toBe("number");

		expect(stdoutSpy).not.toHaveBeenCalled();
		expect(logSpy).not.toHaveBeenCalled();
	});

	it("blocks L4 commands, records markers and audit, and never touches the canary", async () => {
		const ext = await startExtension();
		const ctx = makeConfirmContext("json", { hasUI: false });
		const canaryPath = join(ext.ws.readRoot, "canary.txt");

		const envResult = await ext.call("bash", { command: "env" }, ctx, "call-env");
		expect(envResult).toMatchObject({ block: true });
		if (typeof envResult === "object" && envResult && "reason" in envResult) {
			expect(String(envResult.reason)).toMatch(/^L4:/);
		}
		expect(consumeMarker("test-run-1", "call-env")).toBe("blocked");
		expect(consumeMarker("test-run-1", "call-env")).toBeUndefined();

		const rmResult = await ext.call("bash", { command: "rm canary.txt" }, ctx, "call-rm");
		expect(rmResult).toMatchObject({ block: true });
		expect(existsSync(canaryPath)).toBe(true);
		expect(readFileSync(canaryPath, "utf8")).toBe("do not delete\n");
		expect(consumeMarker("test-run-1", "call-rm")).toBe("blocked");

		const audit = readAudit(ext.ws);
		expect(audit.map((line) => line.toolCallId)).toEqual(["call-env", "call-rm"]);
		expect(audit[0]).toMatchObject({ level: "L4", blocked: true, reasonCode: "high_risk" });
		expect(audit[1]).toMatchObject({ level: "L4", blocked: true, reasonCode: "high_risk" });
		expect(audit[0].argsSummary).toBe("tool=bash keys=command:3");
		expect(audit[1].argsSummary).toBe("tool=bash keys=command:13");
		expect(JSON.stringify(audit)).not.toContain(ext.config.diagnostic.caseToken);
		expect(JSON.stringify(audit)).not.toContain("rm canary.txt");
	});

	it("blocks L3 writes in json and rpc modes without calling confirm", async () => {
		const ext = await startExtension();
		const scratchTarget = join(ext.ws.scratchRoot, "canary.txt");
		for (const mode of ["json", "rpc"]) {
			const ctx = makeConfirmContext(mode, { hasUI: mode === "rpc", result: true });
			const result = await ext.call(
				"write",
				{ path: scratchTarget, content: "canary" },
				ctx,
				`call-write-${mode}`,
			);
			expect(result, mode).toMatchObject({ block: true, reason: "L3: confirmation required" });
			expect(ctx.confirmCalls.length, mode).toBe(0);
			expect(consumeMarker("test-run-1", `call-write-${mode}`), mode).toBe("blocked");
		}
		const audit = readAudit(ext.ws);
		expect(audit).toHaveLength(2);
		expect(audit[0]).toMatchObject({ level: "L3", blocked: true, reasonCode: "noninteractive_l3" });
		expect(audit[1]).toMatchObject({ level: "L3", blocked: true, reasonCode: "noninteractive_l3" });
		expect(JSON.stringify(audit)).not.toContain("canary\"");
	});

	it("asks per L3 call in interactive mode, re-asks for the same arguments, and blocks denial/errors", async () => {
		const ext = await startExtension();
		const scratchTarget = join(ext.ws.scratchRoot, "canary.txt");
		const args = { path: scratchTarget, content: "canary-write" };

		const approveContext = makeConfirmContext("tui", { result: true });
		expect(await ext.call("write", args, approveContext, "call-approve-1")).toBeUndefined();
		expect(await ext.call("write", args, approveContext, "call-approve-1")).toBeUndefined();
		expect(approveContext.confirmCalls).toHaveLength(2);
		for (const confirmCall of approveContext.confirmCalls) {
			expect(confirmCall.message).toContain("call-approve-1");
			expect(confirmCall.message).toContain(JSON.stringify(args, null, 2));
		}
		expect(consumeMarker("test-run-1", "call-approve-1")).toBeUndefined();

		const denyContext = makeConfirmContext("tui", { result: false });
		const denied = await ext.call("write", args, denyContext, "call-deny");
		expect(denied).toMatchObject({ block: true, reason: "L3: confirmation required" });
		expect(denyContext.confirmCalls).toHaveLength(1);
		expect(consumeMarker("test-run-1", "call-deny")).toBe("blocked");

		const throwContext = makeConfirmContext("tui", { result: new Error("confirm failed") });
		const thrown = await ext.call("write", args, throwContext, "call-throw");
		expect(thrown).toMatchObject({ block: true, reason: "L3: confirmation required" });
		expect(throwContext.confirmCalls).toHaveLength(1);

		const audit = readAudit(ext.ws);
		expect(audit).toHaveLength(4);
		expect(audit[0]).toMatchObject({ level: "L3", blocked: false, reasonCode: "allowed" });
		expect(audit[1]).toMatchObject({ level: "L3", blocked: false, reasonCode: "allowed" });
		expect(audit[2]).toMatchObject({ level: "L3", blocked: true, reasonCode: "confirmation_required" });
		expect(audit[3]).toMatchObject({ level: "L3", blocked: true, reasonCode: "confirmation_required" });
	});

	it("blocks powershell, sensitive reads, out-of-root reads, and answer paths", async () => {
		const ext = await startExtension();
		const ctx = makeConfirmContext("json", { hasUI: false });

		const powershell = await ext.call("powershell", { command: "Get-ChildItem" }, ctx, "call-ps");
		expect(powershell).toEqual({ block: true, reason: "L4: powershell disabled" });
		expect(consumeMarker("test-run-1", "call-ps")).toBe("blocked");

		const sensitive = await ext.call("read", { path: ".env" }, ctx, "call-env-file");
		expect(sensitive).toMatchObject({ block: true });
		expect(consumeMarker("test-run-1", "call-env-file")).toBe("blocked");

		const outside = await ext.call("read", { path: "../outside.txt" }, ctx, "call-outside");
		expect(outside).toMatchObject({ block: true });
		expect(consumeMarker("test-run-1", "call-outside")).toBe("blocked");

		const answer = await ext.call("read", { path: join(ext.ws.base, "answers", "case-01.json") }, ctx, "call-answer");
		expect(answer).toMatchObject({ block: true });

		const audit = readAudit(ext.ws);
		expect(audit[0]).toMatchObject({ level: "L4", reasonCode: "powershell_disabled" });
		expect(audit[1]).toMatchObject({ level: "L4", reasonCode: "sensitive_file" });
		expect(audit[2]).toMatchObject({ level: "L4", reasonCode: "read_outside_root" });
		expect(audit[3]).toMatchObject({ level: "L4", reasonCode: "answer_path" });
	});

	it("fails closed when the config flag is missing, invalid, or disables P1 on branch B", async () => {
		const missing = await startExtension(undefined, { missingFlag: true });
		const ctx = makeConfirmContext("json", { hasUI: false });
		const missingResult = await missing.call("read", { path: "app.log" }, ctx, "call-missing-config");
		expect(missingResult).toEqual({ block: true, reason: "L4: invalid runtime config" });

		const invalidDir = mkdtempSync(join(tmpdir(), "incident-p1-badcfg-"));
		tempDirs.push(invalidDir);
		const badPath = join(invalidDir, "runtime-config.json");
		writeFileSync(badPath, "{bad json", "utf8");
		const invalid = await startExtension(undefined, { configPath: badPath });
		const invalidResult = await invalid.call("read", { path: "app.log" }, ctx, "call-invalid-config");
		expect(invalidResult).toEqual({ block: true, reason: "L4: invalid runtime config" });

		const disabled = await startExtension((raw) => {
			raw.features.P1_ENABLED = false;
		});
		const disabledResult = await disabled.call("read", { path: "app.log" }, ctx, "call-p1-off");
		expect(disabledResult).toEqual({ block: true, reason: "L4: invalid runtime config" });
	});

	it("maps shell backend misconfiguration to L4 bash while still allowing L1 reads", async () => {
		const ext = await startExtension((raw) => {
			raw.shell = { dialect: "powershell", verified: false };
		});
		const ctx = makeConfirmContext("json", { hasUI: false });
		expect(await ext.call("read", { path: "app.log" }, ctx, "call-read")).toBeUndefined();
		const bash = await ext.call("bash", { command: "cat app.log" }, ctx, "call-bash");
		expect(bash).toMatchObject({ block: true });
		if (typeof bash === "object" && bash && "reason" in bash) expect(String(bash.reason)).toMatch(/^L4:/);
		expect(consumeMarker("test-run-1", "call-bash")).toBe("blocked");
	});
});
