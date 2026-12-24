/** Runtime config loading and validation for the incident triage extension. */

import { readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import { pathsOverlap } from "./policy/paths.ts";
import type {
	ConfigLoadResult,
	FeatureFlags,
	IncidentCircuitConfig,
	IncidentConfig,
	IncidentDiagnosticConfig,
	IncidentLimits,
	IncidentShellConfig,
	IncidentTraceConfig,
} from "./types.ts";

export const CONFIG_FLAG = "incident-config";
export const SANDBOX_BRANCH = "B";

const DEFAULT_FEATURES: FeatureFlags = {
	P1_ENABLED: true,
	P2_ENABLED: true,
	P7_ENABLED: true,
	P8_TASK_STATE_ENABLED: true,
	P8_COMPLETION_GATE_ENABLED: true,
	P3_RETRY_ENABLED: true,
	P3_CIRCUIT_BREAKER_ENABLED: true,
};

const DEFAULT_LIMITS: IncidentLimits = {
	maxToolResultLines: 60,
	maxToolResultBytes: 8192,
	grepMaxHits: 100,
};

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
	return typeof value === "string" && value.length > 0;
}

function isAbsolutePathString(value: unknown): value is string {
	return isNonEmptyString(value) && isAbsolute(value);
}

function isInteger(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value);
}

function validateExistingDirectory(errors: string[], field: string, value: unknown): string {
	if (!isAbsolutePathString(value)) {
		errors.push(`${field} must be an absolute existing directory`);
		return "";
	}
	try {
		const real = realpathSync(value);
		if (!statSync(real).isDirectory()) {
			errors.push(`${field} must be an existing directory`);
			return "";
		}
		return real;
	} catch {
		errors.push(`${field} must be an absolute existing directory`);
		return "";
	}
}

function validateDiagnostic(errors: string[], raw: unknown): IncidentDiagnosticConfig | undefined {
	if (!isRecord(raw)) {
		errors.push("diagnostic must be an object");
		return undefined;
	}
	const baseUrl = raw.baseUrl;
	if (!isNonEmptyString(baseUrl)) {
		errors.push("diagnostic.baseUrl must be a string");
	} else {
		const match = /^http:\/\/127\.0\.0\.1:(\d{1,5})$/.exec(baseUrl);
		const port = match ? Number(match[1]) : 0;
		if (!match || port < 1 || port > 65535) {
			errors.push("diagnostic.baseUrl must match http://127.0.0.1:<port>");
		}
	}
	if (!isAbsolutePathString(raw.parseDbPath)) {
		errors.push("diagnostic.parseDbPath must be an absolute path");
	}
	if (!isNonEmptyString(raw.caseToken)) {
		errors.push("diagnostic.caseToken must be a non-empty string");
	}
	if (!isInteger(raw.timeoutMs) || raw.timeoutMs <= 0) {
		errors.push("diagnostic.timeoutMs must be a positive integer");
	}
	if (!isInteger(raw.maxRetries) || raw.maxRetries < 0) {
		errors.push("diagnostic.maxRetries must be a non-negative integer");
	}

	let circuit: IncidentCircuitConfig = { failureThreshold: 0, failureWindowMs: 0, openMs: 0 };
	if (!isRecord(raw.circuit)) {
		errors.push("diagnostic.circuit must be an object");
	} else {
		const source = raw.circuit;
		if (!isInteger(source.failureThreshold) || source.failureThreshold < 1) {
			errors.push("diagnostic.circuit.failureThreshold must be a positive integer");
		}
		if (!isInteger(source.failureWindowMs) || source.failureWindowMs < 1) {
			errors.push("diagnostic.circuit.failureWindowMs must be a positive integer");
		}
		if (!isInteger(source.openMs) || source.openMs < 0) {
			errors.push("diagnostic.circuit.openMs must be a non-negative integer");
		}
		circuit = {
			failureThreshold: typeof source.failureThreshold === "number" ? source.failureThreshold : 0,
			failureWindowMs: typeof source.failureWindowMs === "number" ? source.failureWindowMs : 0,
			openMs: typeof source.openMs === "number" ? source.openMs : 0,
		};
	}

	return {
		baseUrl: typeof baseUrl === "string" ? baseUrl : "",
		parseDbPath: typeof raw.parseDbPath === "string" ? raw.parseDbPath : "",
		caseToken: typeof raw.caseToken === "string" ? raw.caseToken : "",
		timeoutMs: typeof raw.timeoutMs === "number" ? raw.timeoutMs : 0,
		maxRetries: typeof raw.maxRetries === "number" ? raw.maxRetries : 0,
		circuit,
	};
}

function validateTrace(errors: string[], raw: unknown): IncidentTraceConfig {
	if (!isRecord(raw)) {
		errors.push("trace must be an object");
		return { rawRunJsonlPath: "", policyAuditPath: "" };
	}
	if (!isAbsolutePathString(raw.rawRunJsonlPath)) {
		errors.push("trace.rawRunJsonlPath must be an absolute path");
	}
	if (!isAbsolutePathString(raw.policyAuditPath)) {
		errors.push("trace.policyAuditPath must be an absolute path");
	}
	return {
		rawRunJsonlPath: typeof raw.rawRunJsonlPath === "string" ? raw.rawRunJsonlPath : "",
		policyAuditPath: typeof raw.policyAuditPath === "string" ? raw.policyAuditPath : "",
	};
}

function validateFeatures(errors: string[], raw: unknown): FeatureFlags {
	const features: FeatureFlags = { ...DEFAULT_FEATURES };
	if (raw === undefined) return features;
	if (!isRecord(raw)) {
		errors.push("features must be an object");
		return features;
	}
	const pick = (key: keyof FeatureFlags): boolean => {
		const value = raw[key];
		if (value === undefined) return DEFAULT_FEATURES[key];
		if (typeof value !== "boolean") {
			errors.push(`features.${key} must be a boolean`);
			return DEFAULT_FEATURES[key];
		}
		return value;
	};
	features.P1_ENABLED = pick("P1_ENABLED");
	features.P2_ENABLED = pick("P2_ENABLED");
	features.P7_ENABLED = pick("P7_ENABLED");
	features.P8_TASK_STATE_ENABLED = pick("P8_TASK_STATE_ENABLED");
	features.P8_COMPLETION_GATE_ENABLED = pick("P8_COMPLETION_GATE_ENABLED");
	features.P3_RETRY_ENABLED = pick("P3_RETRY_ENABLED");
	features.P3_CIRCUIT_BREAKER_ENABLED = pick("P3_CIRCUIT_BREAKER_ENABLED");
	return features;
}

function validateLimits(errors: string[], raw: unknown): IncidentLimits {
	const limits: IncidentLimits = { ...DEFAULT_LIMITS };
	if (raw === undefined) return limits;
	if (!isRecord(raw)) {
		errors.push("limits must be an object");
		return limits;
	}
	const pick = (key: keyof IncidentLimits): number => {
		const value = raw[key];
		if (value === undefined) return DEFAULT_LIMITS[key];
		if (!isInteger(value) || value < 1) {
			errors.push(`limits.${key} must be a positive integer`);
			return DEFAULT_LIMITS[key];
		}
		return value;
	};
	limits.maxToolResultLines = pick("maxToolResultLines");
	limits.maxToolResultBytes = pick("maxToolResultBytes");
	limits.grepMaxHits = pick("grepMaxHits");
	return limits;
}

function validateShell(errors: string[], raw: unknown): IncidentShellConfig {
	if (!isRecord(raw)) {
		errors.push("shell must be an object");
		return { dialect: "", verified: false };
	}
	if (!isNonEmptyString(raw.dialect)) {
		errors.push("shell.dialect must be a non-empty string");
	}
	if (typeof raw.verified !== "boolean") {
		errors.push("shell.verified must be a boolean");
	}
	return {
		dialect: typeof raw.dialect === "string" ? raw.dialect : "",
		verified: typeof raw.verified === "boolean" ? raw.verified : false,
	};
}

/** Validate a parsed runtime config object; errors never include the caseToken value. */
export function parseIncidentConfig(raw: unknown): ConfigLoadResult {
	if (!isRecord(raw)) return { ok: false, errors: ["config must be a JSON object"] };
	const errors: string[] = [];

	if (raw.schemaVersion !== 1) errors.push("schemaVersion must be 1");
	const runId = isNonEmptyString(raw.runId) && /^[A-Za-z0-9._-]+$/.test(raw.runId) ? raw.runId : "";
	if (runId.length === 0) errors.push("runId must be a non-empty string matching [A-Za-z0-9._-]+");
	const caseId = isNonEmptyString(raw.caseId) ? raw.caseId : "";
	if (caseId.length === 0) errors.push("caseId must be a non-empty string");

	const allowedReadRoot = validateExistingDirectory(errors, "allowedReadRoot", raw.allowedReadRoot);
	const allowedWriteScratchRoot = validateExistingDirectory(
		errors,
		"allowedWriteScratchRoot",
		raw.allowedWriteScratchRoot,
	);
	if (allowedReadRoot && allowedWriteScratchRoot && pathsOverlap(allowedReadRoot, allowedWriteScratchRoot)) {
		errors.push("allowedWriteScratchRoot must be disjoint from allowedReadRoot");
	}

	const diagnostic = validateDiagnostic(errors, raw.diagnostic);
	const trace = validateTrace(errors, raw.trace);

	let dbPath = "";
	if (!isRecord(raw.tasks) || !isAbsolutePathString(raw.tasks.dbPath)) {
		errors.push("tasks.dbPath must be an absolute path");
	} else {
		dbPath = raw.tasks.dbPath;
	}

	const features = validateFeatures(errors, raw.features);
	if (features.P1_ENABLED !== true) {
		errors.push(`features.P1_ENABLED=false is rejected on sandbox branch ${SANDBOX_BRANCH}`);
	}
	if (features.P8_COMPLETION_GATE_ENABLED && !features.P8_TASK_STATE_ENABLED) {
		errors.push("features.P8_COMPLETION_GATE_ENABLED=true requires features.P8_TASK_STATE_ENABLED=true");
	}
	const limits = validateLimits(errors, raw.limits);
	const shell = validateShell(errors, raw.shell);

	if (errors.length > 0 || diagnostic === undefined) return { ok: false, errors };

	return {
		ok: true,
		config: {
			schemaVersion: 1,
			runId,
			caseId,
			allowedReadRoot,
			allowedWriteScratchRoot,
			diagnostic,
			trace,
			tasks: { dbPath },
			features,
			limits,
			shell,
		},
	};
}

/** Load and validate the runtime config file named by the extension flag. */
export function loadIncidentConfigFromFile(configPath: string | undefined): ConfigLoadResult {
	if (!isNonEmptyString(configPath)) {
		return { ok: false, errors: [`missing --${CONFIG_FLAG} flag`] };
	}
	let text: string;
	try {
		text = readFileSync(configPath, "utf8");
	} catch {
		return { ok: false, errors: ["cannot read incident config file"] };
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return { ok: false, errors: ["incident config is not valid JSON"] };
	}
	return parseIncidentConfig(parsed);
}
