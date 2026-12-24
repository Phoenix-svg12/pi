import { writeFileSync } from "node:fs";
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
			["grep", { pattern: "line" }],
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
