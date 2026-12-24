/** Shared config and policy types for the incident triage extension. */

export type PolicyLevel = "L1" | "L2" | "L3" | "L4";

export type PolicyReasonCode =
	| "allowed"
	| "read_outside_root"
	| "sensitive_file"
	| "answer_path"
	| "write_outside_scratch"
	| "confirmation_required"
	| "noninteractive_l3"
	| "powershell_disabled"
	| "high_risk"
	| "unclassified";

export interface PolicyClassification {
	level: PolicyLevel;
	reasonCode: PolicyReasonCode;
	/** Model-facing block reason; present whenever the decision blocks the call. */
	reason?: string;
}

export interface FeatureFlags {
	P1_ENABLED: boolean;
	P2_ENABLED: boolean;
	P7_ENABLED: boolean;
	P8_TASK_STATE_ENABLED: boolean;
	P8_COMPLETION_GATE_ENABLED: boolean;
	P3_RETRY_ENABLED: boolean;
	P3_CIRCUIT_BREAKER_ENABLED: boolean;
}

export interface IncidentLimits {
	maxToolResultLines: number;
	maxToolResultBytes: number;
	grepMaxHits: number;
}

export interface IncidentCircuitConfig {
	failureThreshold: number;
	failureWindowMs: number;
	openMs: number;
}

export interface IncidentDiagnosticConfig {
	baseUrl: string;
	parseDbPath: string;
	caseToken: string;
	timeoutMs: number;
	maxRetries: number;
	circuit: IncidentCircuitConfig;
}

export interface IncidentTraceConfig {
	rawRunJsonlPath: string;
	policyAuditPath: string;
}

export interface IncidentShellConfig {
	dialect: string;
	verified: boolean;
}

export interface IncidentConfig {
	schemaVersion: 1;
	runId: string;
	caseId: string;
	/** Resolved real path of the read-only case input directory. */
	allowedReadRoot: string;
	/** Resolved real path of the writable scratch directory. */
	allowedWriteScratchRoot: string;
	diagnostic: IncidentDiagnosticConfig;
	trace: IncidentTraceConfig;
	tasks: { dbPath: string };
	features: FeatureFlags;
	limits: IncidentLimits;
	shell: IncidentShellConfig;
}

export type ConfigLoadResult = { ok: true; config: IncidentConfig } | { ok: false; errors: string[] };
