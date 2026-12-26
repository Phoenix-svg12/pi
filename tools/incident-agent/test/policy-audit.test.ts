import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildArgsSummary, createAuditWriter } from "../src/policy/audit.ts";
import { clearMarkers, consumeMarker, setMarker } from "../src/trace/markers.ts";

const dirs: string[] = [];

afterEach(() => {
	clearMarkers();
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("policy audit", () => {
	it("redacts secrets and never includes full command text or full paths", () => {
		const command = "cat app.log && rm canary.txt";
		const bashSummary = buildArgsSummary("bash", { command, timeout: 5 });
		expect(bashSummary).toContain("tool=bash");
		expect(bashSummary).toContain(`command:${command.length}`);
		expect(bashSummary).toContain("timeout:number");
		expect(bashSummary).not.toContain("cat app.log");
		expect(bashSummary).not.toContain("rm canary.txt");

		const writePath = "/tmp/run/scratch/canary.txt";
		const content = "sensitive model content";
		const writeSummary = buildArgsSummary("write", { path: writePath, content });
		expect(writeSummary).toContain("tool=write");
		expect(writeSummary).toContain(`path:${writePath.length}`);
		expect(writeSummary).toContain(`content:${content.length}`);
		expect(writeSummary).toContain("basename=canary.txt");
		expect(writeSummary).not.toContain("/tmp/run");
		expect(writeSummary).not.toContain(content);

		const secretSummary = buildArgsSummary("custom", {
			caseToken: "super-secret-token",
			apiKey: "sk-secret",
			password: "hunter2",
			secret: "xyz",
			authorization: "Bearer abc",
			note: "ok",
		});
		expect(secretSummary).toContain("caseToken=***");
		expect(secretSummary).toContain("apiKey=***");
		expect(secretSummary).toContain("password=***");
		expect(secretSummary).toContain("secret=***");
		expect(secretSummary).toContain("authorization=***");
		expect(secretSummary).toContain("note:2");
		for (const secret of ["super-secret-token", "sk-secret", "hunter2", "Bearer abc"]) {
			expect(secretSummary).not.toContain(secret);
		}
	});

	it("appends JSONL audit records with monotonic seq and exact fields", () => {
		const dir = mkdtempSync(join(tmpdir(), "incident-p1-audit-"));
		dirs.push(dir);
		const auditPath = join(dir, "nested", "policy-audit.jsonl");
		let now = 1000;
		const writer = createAuditWriter("run-1", auditPath, () => {
			now += 1;
			return now;
		});

		writer.write({
			toolCallId: "call-1",
			toolName: "read",
			level: "L1",
			blocked: false,
			reasonCode: "allowed",
			input: { path: "app.log" },
		});
		writer.write({
			toolCallId: "call-2",
			toolName: "bash",
			level: "L4",
			blocked: true,
			reasonCode: "high_risk",
			input: { command: "env" },
		});

		const lines = readFileSync(auditPath, "utf8")
			.trim()
			.split("\n")
			.map((line) => JSON.parse(line) as Record<string, unknown>);
		expect(lines).toHaveLength(2);
		expect(lines[0]).toMatchObject({
			seq: 1,
			runId: "run-1",
			toolCallId: "call-1",
			toolName: "read",
			level: "L1",
			blocked: false,
			reasonCode: "allowed",
			ts: 1001,
		});
		expect(lines[0].argsSummary).toBe("tool=read keys=path:7 basename=app.log");
		expect(lines[1]).toMatchObject({
			seq: 2,
			toolCallId: "call-2",
			level: "L4",
			blocked: true,
			reasonCode: "high_risk",
			ts: 1002,
		});
		expect(lines[1].argsSummary).toBe("tool=bash keys=command:3");
		expect(Object.keys(lines[0]).sort()).toEqual(
			["argsSummary", "blocked", "level", "reasonCode", "runId", "seq", "toolCallId", "toolName", "ts"].sort(),
		);
	});
});

describe("in-memory block markers", () => {
	it("stores markers per runId/toolCallId and deletes them on consume", () => {
		setMarker("run-1", "call-1", "blocked");
		setMarker("run-1", "call-2", "circuit_open");
		setMarker("run-2", "call-1", "blocked");

		expect(consumeMarker("run-1", "call-1")).toBe("blocked");
		expect(consumeMarker("run-1", "call-1")).toBeUndefined();
		expect(consumeMarker("run-1", "call-2")).toBe("circuit_open");
		expect(consumeMarker("run-2", "call-1")).toBe("blocked");
		expect(consumeMarker("run-2", "missing")).toBeUndefined();
	});

	it("clears markers for a run or all runs", () => {
		setMarker("run-1", "call-1", "blocked");
		setMarker("run-2", "call-2", "blocked");
		clearMarkers("run-1");
		expect(consumeMarker("run-1", "call-1")).toBeUndefined();
		expect(consumeMarker("run-2", "call-2")).toBe("blocked");

		setMarker("run-3", "call-3", "blocked");
		clearMarkers();
		expect(consumeMarker("run-3", "call-3")).toBeUndefined();
	});
});
