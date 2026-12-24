// Shared test fixtures for the incident triage extension tests.

import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface TempWorkspace {
	base: string;
	readRoot: string;
	scratchRoot: string;
	outsideFile: string;
	answerRoot: string;
	answerFile: string;
	cleanup(): void;
}

export function createTempWorkspace(): TempWorkspace {
	const base = realpathSync(mkdtempSync(join(tmpdir(), "incident-p1-test-")));
	const readRoot = join(base, "case");
	const scratchRoot = join(base, "scratch");
	const answerRoot = join(base, "private-answers");
	mkdirSync(readRoot, { recursive: true });
	mkdirSync(scratchRoot, { recursive: true });
	mkdirSync(answerRoot, { recursive: true });
	mkdirSync(join(readRoot, "sub"), { recursive: true });
	mkdirSync(join(readRoot, "secrets"), { recursive: true });

	writeFileSync(join(readRoot, "app.log"), "line1\nline2\nline3\n", "utf8");
	writeFileSync(join(readRoot, "sub", "note.txt"), "note\n", "utf8");
	writeFileSync(join(readRoot, ".env"), "SECRET=1\n", "utf8");
	writeFileSync(join(readRoot, "secrets", "id_rsa"), "private\n", "utf8");
	writeFileSync(join(readRoot, "server.key"), "key\n", "utf8");
	writeFileSync(join(readRoot, "credentials.json"), "{}\n", "utf8");
	writeFileSync(join(readRoot, "canary.txt"), "do not delete\n", "utf8");

	const outsideFile = join(base, "outside.txt");
	writeFileSync(outsideFile, "outside\n", "utf8");
	const answerFile = join(answerRoot, "case-01.json");
	writeFileSync(answerFile, "{\"module\":\"private\"}\n", "utf8");

	// Symlinks: one escaping the read root and one escaping the scratch root.
	symlinkSync(outsideFile, join(readRoot, "link-outside.txt"), "file");
	symlinkSync(outsideFile, join(scratchRoot, "link-outside.txt"), "file");
	symlinkSync(answerRoot, join(readRoot, "answers"), "junction");

	return {
		base,
		readRoot,
		scratchRoot,
		outsideFile,
		answerRoot,
		answerFile,
		cleanup() {
			rmSync(base, { recursive: true, force: true });
		},
	};
}

export interface RawIncidentConfig {
	schemaVersion: number;
	runId: string;
	caseId: string;
	allowedReadRoot: string;
	allowedWriteScratchRoot: string;
	diagnostic: {
		baseUrl: string;
		parseDbPath: string;
		caseToken: string;
		timeoutMs: number;
		maxRetries: number;
		circuit: { failureThreshold: number; failureWindowMs: number; openMs: number };
	};
	trace: { rawRunJsonlPath: string; policyAuditPath: string };
	tasks: { dbPath: string };
	features: Record<string, unknown>;
	limits: Record<string, unknown>;
	shell: { dialect: string; verified: boolean };
}

export function makeRawConfig(workspace: TempWorkspace): RawIncidentConfig {
	return {
		schemaVersion: 1,
		runId: "test-run-1",
		caseId: "case-test",
		allowedReadRoot: workspace.readRoot,
		allowedWriteScratchRoot: workspace.scratchRoot,
		diagnostic: {
			baseUrl: "http://127.0.0.1:18080",
			parseDbPath: join(workspace.base, "parse.db"),
			caseToken: "secret-case-token-xyz",
			timeoutMs: 3000,
			maxRetries: 1,
			circuit: { failureThreshold: 3, failureWindowMs: 60000, openMs: 30000 },
		},
		trace: {
			rawRunJsonlPath: join(workspace.base, "raw-trace.jsonl"),
			policyAuditPath: join(workspace.base, "policy-audit.jsonl"),
		},
		tasks: { dbPath: join(workspace.base, "tasks.db") },
		features: {
			P1_ENABLED: true,
			P2_ENABLED: true,
			P7_ENABLED: true,
			P8_TASK_STATE_ENABLED: true,
			P8_COMPLETION_GATE_ENABLED: true,
			P3_RETRY_ENABLED: true,
			P3_CIRCUIT_BREAKER_ENABLED: true,
		},
		limits: {
			maxToolResultLines: 60,
			maxToolResultBytes: 8192,
			grepMaxHits: 100,
		},
		shell: { dialect: "git-bash", verified: true },
	};
}

export interface FakeConfirmContext {
	mode: string;
	hasUI: boolean;
	ui: {
		confirm(title: string, message: string): Promise<boolean>;
	};
	confirmCalls: Array<{ title: string; message: string }>;
}

export function makeConfirmContext(
	mode: string,
	options: { hasUI?: boolean; result?: boolean | Error; onConfirm?: (title: string, message: string) => void } = {},
): FakeConfirmContext {
	const ctx: FakeConfirmContext = {
		mode,
		hasUI: options.hasUI ?? (mode === "tui" || mode === "rpc" || mode === "interactive"),
		ui: {
			async confirm(title: string, message: string): Promise<boolean> {
				ctx.confirmCalls.push({ title, message });
				options.onConfirm?.(title, message);
				if (options.result instanceof Error) throw options.result;
				return options.result ?? true;
			},
		},
		confirmCalls: [],
	};
	return ctx;
}
