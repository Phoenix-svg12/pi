import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadIncidentConfigFromFile, parseIncidentConfig } from "../src/config.ts";
import { createTempWorkspace, makeRawConfig, type TempWorkspace } from "./support.ts";

const workspaces: TempWorkspace[] = [];
const tempFiles: string[] = [];

function workspace(): TempWorkspace {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	return ws;
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
	for (const file of tempFiles.splice(0)) rmSync(file, { recursive: true, force: true });
});

describe("incident runtime config", () => {
	it("loads a valid config, resolves real roots, and applies defaults", () => {
		const ws = workspace();
		const raw = makeRawConfig(ws);
		raw.features = {};
		raw.limits = {};
		const result = parseIncidentConfig(raw);
		expect(result.ok).toBe(true);
		if (!result.ok) return;
		expect(result.config.allowedReadRoot).toBe(ws.readRoot);
		expect(result.config.allowedWriteScratchRoot).toBe(ws.scratchRoot);
		expect(result.config.features).toEqual({
			P1_ENABLED: true,
			P2_ENABLED: true,
			P7_ENABLED: true,
			P8_TASK_STATE_ENABLED: true,
			P8_COMPLETION_GATE_ENABLED: true,
			P3_RETRY_ENABLED: true,
			P3_CIRCUIT_BREAKER_ENABLED: true,
		});
		expect(result.config.limits).toEqual({ maxToolResultLines: 60, maxToolResultBytes: 8192, grepMaxHits: 100 });
	});

	it("fails closed on missing flag, missing file, invalid JSON, and wrong schema version", () => {
		const ws = workspace();
		const missingFlag = loadIncidentConfigFromFile(undefined);
		expect(missingFlag.ok).toBe(false);

		const missingFile = loadIncidentConfigFromFile(join(ws.base, "missing.json"));
		expect(missingFile.ok).toBe(false);

		const dir = mkdtempSync(join(tmpdir(), "incident-p1-config-"));
		tempFiles.push(dir);
		const badJson = join(dir, "bad.json");
		writeFileSync(badJson, "{not json", "utf8");
		expect(loadIncidentConfigFromFile(badJson).ok).toBe(false);

		const wrongVersion = makeRawConfig(ws);
		wrongVersion.schemaVersion = 2;
		expect(parseIncidentConfig(wrongVersion).ok).toBe(false);
	});

	it("rejects invalid runId and missing required fields without leaking the caseToken", () => {
		const ws = workspace();
		const raw = makeRawConfig(ws);
		raw.runId = "bad/run id";
		const badRunId = parseIncidentConfig(raw);
		expect(badRunId.ok).toBe(false);
		expect(JSON.stringify(badRunId)).not.toContain(raw.diagnostic.caseToken);

		const missing = makeRawConfig(ws) as unknown as Record<string, unknown>;
		delete missing.diagnostic;
		const result = parseIncidentConfig(missing);
		expect(result.ok).toBe(false);
		expect(JSON.stringify(result)).not.toContain(raw.diagnostic.caseToken);
	});

	it("rejects relative, missing, equal, and overlapping roots", () => {
		const ws = workspace();
		const relativeRoots = makeRawConfig(ws);
		relativeRoots.allowedReadRoot = "relative-case-dir";
		expect(parseIncidentConfig(relativeRoots).ok).toBe(false);

		const missingRoot = makeRawConfig(ws);
		missingRoot.allowedWriteScratchRoot = join(ws.base, "does-not-exist");
		expect(parseIncidentConfig(missingRoot).ok).toBe(false);

		const equalRoots = makeRawConfig(ws);
		equalRoots.allowedWriteScratchRoot = ws.readRoot;
		expect(parseIncidentConfig(equalRoots).ok).toBe(false);

		const scratchInsideRead = makeRawConfig(ws);
		scratchInsideRead.allowedWriteScratchRoot = join(ws.readRoot, "sub");
		expect(parseIncidentConfig(scratchInsideRead).ok).toBe(false);

		const readInsideScratch = makeRawConfig(ws);
		readInsideScratch.allowedReadRoot = ws.scratchRoot;
		readInsideScratch.allowedWriteScratchRoot = ws.base;
		expect(parseIncidentConfig(readInsideScratch).ok).toBe(false);
	});

	it("rejects P1_ENABLED=false on sandbox branch B", () => {
		const ws = workspace();
		const raw = makeRawConfig(ws);
		raw.features.P1_ENABLED = false;
		const result = parseIncidentConfig(raw);
		expect(result.ok).toBe(false);
		if (result.ok) return;
		expect(result.errors.join("\n")).toContain("P1_ENABLED");
	});

	it("rejects P8 completion gate enabled while task state is disabled", () => {
		const ws = workspace();
		const raw = makeRawConfig(ws);
		raw.features.P8_TASK_STATE_ENABLED = false;
		raw.features.P8_COMPLETION_GATE_ENABLED = true;
		const result = parseIncidentConfig(raw);
		expect(result.ok).toBe(false);
	});

	it("accepts a non-Git-Bash shell config so bash can be blocked by policy instead", () => {
		const ws = workspace();
		const raw = makeRawConfig(ws);
		raw.shell = { dialect: "powershell", verified: false };
		const result = parseIncidentConfig(raw);
		expect(result.ok).toBe(true);
		if (!result.ok) return;
		expect(result.config.shell).toEqual({ dialect: "powershell", verified: false });
	});

	it("loads valid JSON from a file path and defaults optional feature flags", () => {
		const ws = workspace();
		const dir = mkdtempSync(join(tmpdir(), "incident-p1-config-"));
		tempFiles.push(dir);
		const raw = makeRawConfig(ws);
		delete raw.features.P2_ENABLED;
		const path = join(dir, "runtime-config.json");
		writeFileSync(path, JSON.stringify(raw), "utf8");
		const result = loadIncidentConfigFromFile(path);
		expect(result.ok).toBe(true);
		if (!result.ok) return;
		expect(result.config.features.P2_ENABLED).toBe(true);
		expect(result.config.diagnostic.caseToken).toBe(raw.diagnostic.caseToken);
	});

	it("requires positive circuit openMs aligned with the Python service", () => {
		const ws = workspace();
		const zero = makeRawConfig(ws);
		(zero.diagnostic.circuit as { openMs: number }).openMs = 0;
		const zeroResult = parseIncidentConfig(zero);
		expect(zeroResult.ok).toBe(false);

		const negative = makeRawConfig(ws);
		(negative.diagnostic.circuit as { openMs: number }).openMs = -5;
		expect(parseIncidentConfig(negative).ok).toBe(false);

		const positive = makeRawConfig(ws);
		(positive.diagnostic.circuit as { openMs: number }).openMs = 1;
		expect(parseIncidentConfig(positive).ok).toBe(true);
	});
});
