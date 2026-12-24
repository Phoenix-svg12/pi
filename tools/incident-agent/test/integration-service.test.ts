import { spawn, type ChildProcess } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI, ExtensionToolContext, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { afterEach, describe, expect, it } from "vitest";
import { createDiagnosticClient, type DiagnosticClientConfig } from "../src/service/client.ts";
import { registerDiagnosticTools, type DiagnosticToolRuntime } from "../src/tools/diagnostic.ts";
import { createTerminalExporter, type TerminalEventRecord } from "../src/trace/terminal.ts";
import type { DiagnosticToolDetails } from "../src/types.ts";
import { clearMarkers } from "../src/trace/markers.ts";
import { createTempWorkspace, makeRawConfig, type TempWorkspace } from "./support.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, "..", "..", "..");
const DIAG_DIR = join(REPO_ROOT, "tools", "diag_service");
const PYTHON = process.platform === "win32" ? join(REPO_ROOT, ".venv", "Scripts", "python.exe") : join(REPO_ROOT, ".venv", "bin", "python");
const CASE_SOURCE = join(REPO_ROOT, "fixtures", "incidents", "case-01");

const workspaces: TempWorkspace[] = [];
const tempDirs: string[] = [];
const children: ChildProcess[] = [];

afterEach(async () => {
	clearMarkers();
	for (const child of children.splice(0)) await stopChild(child);
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

async function freePort(): Promise<number> {
	const server = createServer();
	await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
	const address = server.address() as AddressInfo;
	await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
	return address.port;
}

async function stopChild(child: ChildProcess): Promise<void> {
	if (child.exitCode !== null || child.signalCode !== null) return;
	await new Promise<void>((resolveExit) => {
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			resolveExit();
		}, 5000);
		child.once("exit", () => {
			clearTimeout(timer);
			resolveExit();
		});
		child.kill();
	});
}

async function waitForHealth(baseUrl: string, child: ChildProcess, log: () => string): Promise<void> {
	const deadline = Date.now() + 20000;
	while (Date.now() < deadline) {
		if (child.exitCode !== null) {
			throw new Error(`diagnostic service exited early rc=${child.exitCode}:\n${log()}`);
		}
		try {
			const response = await fetch(`${baseUrl}/health`);
			if (response.status === 200) {
				const payload = (await response.json()) as unknown;
				if (
					typeof payload === "object" &&
					payload !== null &&
					(payload as { status?: unknown }).status === "ok" &&
					(payload as { schemaVersion?: unknown }).schemaVersion === 1
				) {
					return;
				}
			}
		} catch {
			// Not listening yet.
		}
		await new Promise((resolveDelay) => setTimeout(resolveDelay, 100));
	}
	throw new Error(`diagnostic service did not become healthy:\n${log()}`);
}

function readJsonl(path: string): Array<TerminalEventRecord> {
	return readFileSync(path, "utf8")
		.split(/\r?\n/)
		.filter((line) => line.trim().length > 0)
		.map((line) => JSON.parse(line) as TerminalEventRecord);
}

describe("P3b tools against the real diagnostic service", () => {
	it("parses and scans case-01 through log_parse/log_anomaly, writes trace records, and reports conn_refused when stopped", async () => {
		expect(existsSync(PYTHON), `missing Python at ${PYTHON}`).toBe(true);
		const ws = createTempWorkspace();
		workspaces.push(ws);
		for (const name of ["app.log", "metrics.jsonl", "changes.jsonl"]) {
			copyFileSync(join(CASE_SOURCE, name), join(ws.readRoot, name));
		}
		const port = await freePort();
		const raw = makeRawConfig(ws);
		raw.runId = "integration-run-1";
		raw.caseId = "case-01";
		raw.diagnostic.baseUrl = `http://127.0.0.1:${port}`;
		raw.diagnostic.caseToken = "integration-case-token";
		raw.diagnostic.timeoutMs = 3000;
		const configPath = join(ws.base, "runtime-config.json");
		writeFileSync(configPath, JSON.stringify(raw), "utf8");

		const serviceLogDir = mkdtempSync(join(tmpdir(), "incident-p3b-service-"));
		tempDirs.push(serviceLogDir);
		const serviceLogPath = join(serviceLogDir, "service.log");
		const child = spawn(PYTHON, ["-m", "app.main", "--config", configPath, "--port", String(port)], {
			cwd: DIAG_DIR,
			stdio: ["ignore", "pipe", "pipe"],
			windowsHide: true,
		});
		children.push(child);
		let serviceLog = "";
		const appendLog = (chunk: Buffer) => {
			serviceLog += chunk.toString("utf8");
		};
		child.stdout?.on("data", appendLog);
		child.stderr?.on("data", appendLog);
		const baseUrl = `http://127.0.0.1:${port}`;
		await waitForHealth(baseUrl, child, () => serviceLog);
		writeFileSync(serviceLogPath, `pid=${child.pid} port=${port}\n${serviceLog}`, "utf8");

		const clientConfig: DiagnosticClientConfig = {
			baseUrl,
			timeoutMs: raw.diagnostic.timeoutMs,
			maxRetries: raw.diagnostic.maxRetries,
			circuit: raw.diagnostic.circuit,
			retryEnabled: true,
			circuitBreakerEnabled: true,
		};
		const runtime: DiagnosticToolRuntime = {
			client: createDiagnosticClient(clientConfig),
			caseToken: raw.diagnostic.caseToken,
			runId: raw.runId,
		};
		const tools = new Map<string, ToolDefinition>();
		const pi = {
			registerTool(tool: ToolDefinition) {
				tools.set(tool.name, tool);
			},
		} as unknown as ExtensionAPI;
		registerDiagnosticTools(pi, { getRuntime: () => runtime });
		const exporter = createTerminalExporter({
			runId: raw.runId,
			caseId: raw.caseId,
			outputPath: raw.trace.rawRunJsonlPath,
		});
		const toolCtx = {} as ExtensionToolContext;

		const parseTool = tools.get("log_parse");
		const anomalyTool = tools.get("log_anomaly");
		expect(parseTool).toBeDefined();
		expect(anomalyTool).toBeDefined();
		if (!parseTool || !anomalyTool) return;

		exporter.recordStart({ toolCallId: "call-parse", toolName: "log_parse", args: { path: "app.log" } });
		const parseResult = await parseTool.execute("call-parse", { path: "app.log" }, undefined, undefined, toolCtx);
		exporter.recordEnd(
			{
				toolCallId: "call-parse",
				toolName: "log_parse",
				result: parseResult,
				isError: parseResult.isError === true,
				durationMs: 10,
			},
			{ sessionId: "session-integration" },
		);
		const parseDetails = parseResult.details as DiagnosticToolDetails;
		expect(parseResult.isError).toBe(false);
		expect(parseDetails.service).toEqual({
			status: "ok",
			errorKind: "none",
			uncertain: false,
			timeoutAttempts: 0,
			circuitState: "closed",
		});
		expect(parseDetails.found).toBe(true);
		expect(parseDetails.source).toBe("app.log");
		expect(parseDetails.evidenceRefs.length).toBeGreaterThan(0);
		expect(parseDetails.evidenceRefs[0]).toMatchObject({ kind: "log", source: "app.log" });
		expect(parseDetails.evidenceRefs[0].snippetHash).toMatch(/^[0-9a-f]{64}$/);
		const parseText = parseResult.content.map((item) => (item.type === "text" ? item.text : "")).join("\n");
		expect(parseText).toContain("log_error_cluster");
		expect(parseText).not.toContain(raw.diagnostic.caseToken);

		exporter.recordStart({ toolCallId: "call-anomaly", toolName: "log_anomaly", args: { path: "changes.jsonl" } });
		const anomalyResult = await anomalyTool.execute(
			"call-anomaly",
			{ path: "changes.jsonl" },
			undefined,
			undefined,
			toolCtx,
		);
		exporter.recordEnd(
			{
				toolCallId: "call-anomaly",
				toolName: "log_anomaly",
				result: anomalyResult,
				isError: anomalyResult.isError === true,
				durationMs: 8,
			},
			{ sessionId: "session-integration" },
		);
		const anomalyDetails = anomalyResult.details as DiagnosticToolDetails;
		expect(anomalyResult.isError).toBe(false);
		expect(anomalyDetails.tool).toBe("log_anomaly");
		expect(anomalyDetails.found).toBe(true);
		expect(anomalyDetails.evidenceRefs.length).toBeGreaterThan(0);
		expect(anomalyDetails.evidenceRefs[0]).toMatchObject({ kind: "change", source: "changes.jsonl" });

		const tracePath = raw.trace.rawRunJsonlPath;
		const traceText = readFileSync(tracePath, "utf8");
		expect(traceText).not.toContain(raw.diagnostic.caseToken);
		const records = readJsonl(tracePath);
		expect(records).toHaveLength(2);
		expect(records.map((record) => record.seq)).toEqual([1, 2]);
		expect(records.map((record) => record.toolCallId)).toEqual(["call-parse", "call-anomaly"]);
		expect(records[0]).toMatchObject({
			status: "ok",
			errorKind: "none",
			timeoutAttempts: 0,
			circuitState: "closed",
			runId: "integration-run-1",
			caseId: "case-01",
			sessionId: "session-integration",
		});
		expect(records[0].evidenceRefs).toEqual(parseDetails.evidenceRefs);
		expect(records[1].evidenceRefs).toEqual(anomalyDetails.evidenceRefs);

		await stopChild(child);
		expect(child.exitCode !== null || child.signalCode !== null).toBe(true);
		const stoppedClient = createDiagnosticClient({
			...clientConfig,
			maxRetries: 1,
			timeoutMs: 1000,
		});
		const startedAt = Date.now();
		const outcome = await stoppedClient.send("/parse", {
			caseToken: raw.diagnostic.caseToken,
			path: "app.log",
			runId: "integration-run-1",
			idempotencyKey: "integration-run-1:call-after-stop",
		});
		const elapsedMs = Date.now() - startedAt;
		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "error",
				errorKind: "conn_refused",
				uncertain: true,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(elapsedMs).toBeLessThan(3000);
		expect(serviceLog).not.toContain(raw.diagnostic.caseToken);
	});
});