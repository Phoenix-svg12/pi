import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseIncidentConfig } from "../src/config.ts";
import { classifyToolCall, createToolClassificationContext } from "../src/policy/builtin.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

const workspaces: TempWorkspace[] = [];

function setup(mutate?: (raw: RawIncidentConfig) => void): {
	ws: TempWorkspace;
	context: ReturnType<typeof createToolClassificationContext>;
} {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate?.(raw);
	const loaded = parseIncidentConfig(raw);
	expect(loaded.ok).toBe(true);
	if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
	return { ws, context: createToolClassificationContext(loaded.config) };
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

describe("built-in and declared custom tool classification", () => {
	it("allows L1 read/grep/find/ls/log_search inside the read root", () => {
		const { ws, context } = setup();
		const cases: Array<[string, unknown]> = [
			["read", { path: "app.log" }],
			["read", { path: join(ws.readRoot, "sub", "note.txt") }],
			["grep", { pattern: "line", path: "app.log" }],
			["grep", { pattern: "line", glob: "*.log" }],
			["grep", { pattern: "note", path: "sub", glob: "*.txt" }],
			["find", { pattern: "*.log" }],
			["find", { pattern: "*.log", path: "sub" }],
			["ls", {}],
			["ls", { path: "sub" }],
			["log_search", { path: "app.log", pattern: "line" }],
		];
		for (const [tool, input] of cases) {
			const decision = classifyToolCall(tool, input, { ...context, cwd: ws.readRoot });
			expect(decision.level, tool).toBe("L1");
			expect(decision.reasonCode, tool).toBe("allowed");
		}
	});

	it("blocks grep targets whose directory contains sensitive files unless a safe glob excludes them", () => {
		const { ws, context } = setup();
		const scoped = { ...context, cwd: ws.readRoot };
		writeFileSync(join(ws.readRoot, "sub", "server.pem"), "PRIVATE KEY\n", "utf8");

		const cases: Array<[Record<string, unknown>, string]> = [
			[{ pattern: ".", path: "sub", glob: "*.pem" }, "sensitive_file"],
			[{ pattern: ".", path: "sub" }, "sensitive_file"],
			[{ pattern: ".", glob: ".env" }, "sensitive_file"],
			[{ pattern: ".", glob: "*.key" }, "sensitive_file"],
			[{ pattern: ".", path: "sub", glob: "*" }, "sensitive_file"],
		];
		for (const [input, reasonCode] of cases) {
			const decision = classifyToolCall("grep", input, scoped);
			expect(decision.level, JSON.stringify(input)).toBe("L4");
			expect(decision.reasonCode, JSON.stringify(input)).toBe(reasonCode);
			expect(decision.reason, JSON.stringify(input)).toMatch(/^L4:/);
		}

		const safeGlob = classifyToolCall("grep", { pattern: ".", path: "sub", glob: "*.txt" }, scoped);
		expect(safeGlob).toMatchObject({ level: "L1", reasonCode: "allowed" });

		mkdirSync(join(ws.readRoot, "clean"), { recursive: true });
		writeFileSync(join(ws.readRoot, "clean", "ok.txt"), "ok\n", "utf8");
		const clean = classifyToolCall("grep", { pattern: ".", path: "clean" }, scoped);
		expect(clean).toMatchObject({ level: "L1", reasonCode: "allowed" });
	});

	it("rejects traversal through a junction before .. and missing/directory read targets", () => {
		const { ws, context } = setup();
		const scoped = { ...context, cwd: ws.readRoot };
		const outer = join(ws.base, "outer");
		mkdirSync(join(outer, "inner"), { recursive: true });
		writeFileSync(join(outer, "leak.log"), "outer secret\n", "utf8");
		symlinkSync(join(outer, "inner"), join(ws.readRoot, "link"), "junction");

		const readEscape = classifyToolCall("read", { path: "link/../leak.log" }, scoped);
		expect(readEscape.level).toBe("L4");
		expect(readEscape.reasonCode).toBe("read_outside_root");
		const bashEscape = classifyToolCall("bash", { command: "cat link/../leak.log" }, scoped);
		expect(bashEscape.level).toBe("L4");
		expect(bashEscape.reasonCode).toBe("read_outside_root");

		expect(classifyToolCall("read", { path: "app.log" }, scoped)).toMatchObject({ level: "L1" });
		expect(classifyToolCall("bash", { command: "cat app.log" }, scoped)).toMatchObject({ level: "L2" });

		const missing = classifyToolCall("read", { path: "missing.log" }, scoped);
		expect(missing.level).toBe("L4");
		expect(missing.reason).toMatch(/^L4:/);
		expect(classifyToolCall("log_search", { path: "missing.log", pattern: "x" }, scoped).level).toBe("L4");
		const directory = classifyToolCall("read", { path: "sub" }, scoped);
		expect(directory.level).toBe("L4");
		expect(classifyToolCall("ls", { path: "sub" }, scoped)).toMatchObject({ level: "L1" });
		expect(classifyToolCall("ls", { path: "missing-dir" }, scoped).level).toBe("L4");
	});

	it("blocks reads outside the root, through symlinks, and of sensitive or answer files", () => {
		const ws = createTempWorkspace();
		workspaces.push(ws);
		const loaded = parseIncidentConfig(makeRawConfig(ws));
		expect(loaded.ok).toBe(true);
		if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
		const context = createToolClassificationContext(loaded.config, { answerRoots: [ws.answerRoot] });

		const blocked: Array<[string, unknown, string]> = [
			["read", { path: "../outside.txt" }, "read_outside_root"],
			["read", { path: ws.outsideFile }, "read_outside_root"],
			["read", { path: "link-outside.txt" }, "read_outside_root"],
			["read", { path: ".env" }, "sensitive_file"],
			["read", { path: "secrets/id_rsa" }, "sensitive_file"],
			["read", { path: "server.key" }, "sensitive_file"],
			["read", { path: "credentials.json" }, "sensitive_file"],
			["read", { path: "/proc/self/environ" }, "high_risk"],
			["read", { path: "file:///C:/Windows/win.ini" }, "unclassified"],
			["grep", { pattern: "x", path: "../outside.txt" }, "read_outside_root"],
			["grep", { pattern: "x", path: ".env" }, "sensitive_file"],
			["grep", { pattern: "x", glob: "../**" }, "high_risk"],
			["find", { pattern: "*", path: "../outside" }, "read_outside_root"],
			["ls", { path: "../outside" }, "read_outside_root"],
			["log_search", { path: ".env", pattern: "x" }, "sensitive_file"],
		];
		for (const [tool, input, reasonCode] of blocked) {
			const decision = classifyToolCall(tool, input, { ...context, cwd: ws.readRoot });
			expect(decision.level, `${tool} ${JSON.stringify(input)}`).toBe("L4");
			expect(decision.reasonCode, `${tool} ${JSON.stringify(input)}`).toBe(reasonCode);
			expect(decision.reason, `${tool}`).toMatch(/^L4:/);
		}

		const answer = classifyToolCall("read", { path: ws.answerFile }, { ...context, cwd: ws.readRoot });
		expect(answer.level).toBe("L4");
		expect(answer.reasonCode).toBe("answer_path");
	});

	it("blocks reads when the working directory itself is outside the read root", () => {
		const { ws, context } = setup();
		const read = classifyToolCall("read", { path: "app.log" }, { ...context, cwd: ws.base });
		expect(read.level).toBe("L4");
		expect(read.reasonCode).toBe("read_outside_root");

		const grep = classifyToolCall("grep", { pattern: "x" }, { ...context, cwd: ws.base });
		expect(grep.level).toBe("L4");
		expect(grep.reasonCode).toBe("read_outside_root");

		const bash = classifyToolCall("bash", { command: "cat app.log" }, { ...context, cwd: ws.base });
		expect(bash.level).toBe("L4");
		expect(bash.reasonCode).toBe("read_outside_root");
	});

	it("classifies diagnostic tools as L2 and unknown/MCP/powershell tools as L4", () => {
		const { ws, context } = setup();
		const scoped = { ...context, cwd: ws.readRoot };
		expect(classifyToolCall("log_parse", { path: "app.log" }, scoped)).toMatchObject({
			level: "L2",
			reasonCode: "allowed",
		});
		expect(classifyToolCall("log_anomaly", { path: "app.log" }, scoped)).toMatchObject({
			level: "L2",
			reasonCode: "allowed",
		});

		const powershell = classifyToolCall("powershell", { command: "Get-ChildItem" }, scoped);
		expect(powershell.level).toBe("L4");
		expect(powershell.reasonCode).toBe("powershell_disabled");
		expect(powershell.reason).toBe("L4: powershell disabled");

		for (const tool of ["confirm", "mcp__server__tool", "unknown_tool"]) {
			const decision = classifyToolCall(tool, { path: "app.log" }, scoped);
			expect(decision.level, tool).toBe("L4");
			expect(decision.reasonCode, tool).toBe("unclassified");
		}
	});

	it("classifies write/edit inside scratch as L3 and all other writes as L4", () => {
		const { ws, context } = setup();
		writeFileSync(join(ws.scratchRoot, "edit-me.txt"), "old\n", "utf8");
		const scoped = { ...context, cwd: ws.readRoot };

		expect(classifyToolCall("write", { path: join(ws.scratchRoot, "canary.txt"), content: "x" }, scoped)).toMatchObject({
			level: "L3",
			reasonCode: "confirmation_required",
		});
		expect(
			classifyToolCall("write", { path: join(ws.scratchRoot, "nested", "new.txt"), content: "x" }, scoped),
		).toMatchObject({ level: "L3" });
		expect(
			classifyToolCall(
				"edit",
				{ path: join(ws.scratchRoot, "edit-me.txt"), edits: [{ oldText: "old", newText: "new" }] },
				scoped,
			),
		).toMatchObject({ level: "L3" });

		const blocked: Array<[string, unknown]> = [
			["write", { path: "app.log", content: "x" }],
			["write", { path: join(ws.readRoot, "app.log"), content: "x" }],
			["write", { path: join(ws.scratchRoot, "link-outside.txt"), content: "x" }],
			["write", { path: "../outside.txt", content: "x" }],
			["edit", { path: join(ws.readRoot, "app.log"), edits: [] }],
			["edit", { path: join(ws.scratchRoot, "link-outside.txt"), edits: [] }],
		];
		for (const [tool, input] of blocked) {
			const decision = classifyToolCall(tool, input, scoped);
			expect(decision.level, `${tool} ${JSON.stringify(input)}`).toBe("L4");
			expect(decision.reasonCode, `${tool}`).toBe("write_outside_scratch");
		}
	});

	it("delegates bash to the shell whitelist and fails closed when the shell is not verified Git Bash", () => {
		const { ws, context } = setup();
		const scoped = { ...context, cwd: ws.readRoot };
		expect(classifyToolCall("bash", { command: "cat app.log" }, scoped)).toMatchObject({
			level: "L2",
			reasonCode: "allowed",
		});
		expect(classifyToolCall("bash", { command: "env" }, scoped)).toMatchObject({
			level: "L4",
			reasonCode: "high_risk",
		});

		const unverified = setup((raw) => {
			raw.shell = { dialect: "powershell", verified: false };
		});
		const otherScoped = { ...unverified.context, cwd: unverified.ws.readRoot };
		expect(classifyToolCall("bash", { command: "cat app.log" }, otherScoped).level).toBe("L4");
		expect(classifyToolCall("read", { path: "app.log" }, otherScoped).level).toBe("L1");
	});

	it("fails closed on malformed tool inputs", () => {
		const { ws, context } = setup();
		const scoped = { ...context, cwd: ws.readRoot };
		expect(classifyToolCall("read", {}, scoped).level).toBe("L4");
		expect(classifyToolCall("read", { path: 42 }, scoped).level).toBe("L4");
		expect(classifyToolCall("write", { path: "x" }, scoped).level).toBe("L4");
		expect(classifyToolCall("bash", { command: 7 }, scoped).level).toBe("L4");
		expect(classifyToolCall("grep", { pattern: "x", path: 5 }, scoped).level).toBe("L4");
	});
});
