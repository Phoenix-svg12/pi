/** Single-writer terminal event JSONL exporter on tool_execution_end with markers, hashes, and redacted summaries. */

import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { buildArgsSummary } from "../policy/audit.ts";
import type {
	CircuitState,
	DiagnosticErrorKind,
	DiagnosticServiceInfo,
	DiagnosticToolDetails,
	DiagnosticToolName,
	EvidenceRef,
	TerminalStatus,
} from "../types.ts";
import { consumeMarker, type MarkerKind } from "./markers.ts";

export interface TerminalEventRecord {
	seq: number;
	runId: string;
	caseId: string;
	sessionId: string;
	toolCallId: string;
	toolName: string;
	argsHash: string;
	argsSummary: string;
	startTs: number;
	durationMs: number | null;
	status: TerminalStatus;
	errorKind: DiagnosticErrorKind;
	circuitState: CircuitState;
	evidenceRefs: EvidenceRef[];
	timeoutAttempts: number;
}

export interface TerminalExporterConfig {
	runId: string;
	caseId: string;
	outputPath: string;
}

export interface TerminalExporterOptions {
	now?: () => number;
}

export interface ToolExecutionStartInfo {
	toolCallId: string;
	toolName: string;
	args: unknown;
}

export interface ToolExecutionEndInfo {
	toolCallId: string;
	toolName: string;
	result: unknown;
	isError: boolean;
	durationMs?: number;
}

export interface TerminalExporterContext {
	sessionId: string;
}

export interface TerminalExporter {
	recordStart(info: ToolExecutionStartInfo): void;
	recordEnd(info: ToolExecutionEndInfo, context: TerminalExporterContext): TerminalEventRecord;
}

interface PendingCall {
	startTs: number;
	toolName: string;
	args: unknown;
}

interface TerminalClassification {
	status: TerminalStatus;
	errorKind: DiagnosticErrorKind;
	circuitState: CircuitState;
	evidenceRefs: EvidenceRef[];
	timeoutAttempts: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function canonicalJson(value: unknown): string {
	if (value === null) return "null";
	if (typeof value === "number") return Number.isFinite(value) ? JSON.stringify(value) : "null";
	if (typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
	if (Array.isArray(value)) {
		const items = value.map((item) => (item === undefined ? "null" : canonicalJson(item)));
		return `[${items.join(",")}]`;
	}
	if (typeof value === "object") {
		const record = value as Record<string, unknown>;
		const parts: string[] = [];
		for (const key of Object.keys(record).sort()) {
			const item = record[key];
			if (item === undefined) continue;
			parts.push(`${JSON.stringify(key)}:${canonicalJson(item)}`);
		}
		return `{${parts.join(",")}}`;
	}
	return "null";
}

function sha256Hex(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function isDiagnosticServiceStatus(value: unknown): value is DiagnosticServiceInfo["status"] {
	return value === "ok" || value === "error" || value === "timeout" || value === "circuit_open";
}

function isDiagnosticErrorKind(value: unknown): value is DiagnosticErrorKind {
	return (
		value === "conn_refused" ||
		value === "timeout" ||
		value === "invalid_json" ||
		value === "contract" ||
		value === "auth" ||
		value === "param" ||
		value === "none"
	);
}

function isCircuitState(value: unknown): value is CircuitState {
	return value === "closed" || value === "half_open" || value === "open";
}

function isDiagnosticToolName(value: unknown): value is DiagnosticToolName {
	return value === "log_parse" || value === "log_anomaly";
}

function isInteger(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value);
}

function toValidEvidenceRef(value: unknown): EvidenceRef | null {
	if (!isRecord(value)) return null;
	const kind = value.kind;
	if (kind !== "log" && kind !== "metric" && kind !== "change") return null;
	if (typeof value.source !== "string" || value.source.length === 0) return null;
	if (typeof value.snippetHash !== "string" || !/^[0-9a-f]{64}$/.test(value.snippetHash)) return null;
	if (typeof value.excerpt !== "string") return null;
	if (value.verifiedExcerpt !== undefined && typeof value.verifiedExcerpt !== "string") return null;
	if (!isRecord(value.locator)) return null;
	const locator = value.locator;
	if (!isInteger(locator.line) || locator.line < 1) return null;
	const base = {
		source: value.source,
		snippetHash: value.snippetHash,
		excerpt: value.excerpt,
		...(value.verifiedExcerpt !== undefined ? { verifiedExcerpt: value.verifiedExcerpt } : {}),
	};
	if (kind === "log") return { ...base, kind, locator: { line: locator.line } };
	if (kind === "metric") {
		if (typeof locator.metric !== "string") return null;
		if (!isRecord(locator.labels)) return null;
		if (typeof locator.ts !== "string") return null;
		return {
			...base,
			kind,
			locator: { line: locator.line, metric: locator.metric, labels: locator.labels, ts: locator.ts },
		};
	}
	if (typeof locator.commit !== "string") return null;
	return { ...base, kind, locator: { line: locator.line, commit: locator.commit } };
}

function readLogSearchEvidenceRefs(result: unknown, toolName: string): EvidenceRef[] | undefined {
	if (toolName !== "log_search") return undefined;
	if (!isRecord(result) || !isRecord(result.details)) return undefined;
	const details = result.details;
	if (details.schemaVersion !== 1) return undefined;
	if (!Array.isArray(details.evidenceRefs)) return undefined;
	const refs: EvidenceRef[] = [];
	for (const item of details.evidenceRefs) {
		const ref = toValidEvidenceRef(item);
		if (ref === null) return undefined;
		refs.push(ref);
	}
	return refs;
}

function readDiagnosticDetails(result: unknown, toolName: string): DiagnosticToolDetails | undefined {
	if (!isRecord(result) || !isRecord(result.details)) return undefined;
	const details = result.details;
	if (details.schemaVersion !== 1) return undefined;
	if (!isDiagnosticToolName(details.tool) || details.tool !== toolName) return undefined;
	if (typeof details.source !== "string" || typeof details.found !== "boolean") return undefined;
	if (!Array.isArray(details.evidenceRefs)) return undefined;
	if (!isRecord(details.service)) return undefined;
	const service = details.service;
	if (!isDiagnosticServiceStatus(service.status) || !isDiagnosticErrorKind(service.errorKind)) return undefined;
	if (typeof service.uncertain !== "boolean") return undefined;
	if (
		typeof service.timeoutAttempts !== "number" ||
		!Number.isInteger(service.timeoutAttempts) ||
		service.timeoutAttempts < 0
	) {
		return undefined;
	}
	if (!isCircuitState(service.circuitState)) return undefined;
	return {
		schemaVersion: 1,
		tool: details.tool,
		source: details.source,
		found: details.found,
		evidenceRefs: details.evidenceRefs as EvidenceRef[],
		service: {
			status: service.status,
			errorKind: service.errorKind,
			uncertain: service.uncertain,
			timeoutAttempts: service.timeoutAttempts,
			circuitState: service.circuitState,
		},
	};
}

function terminalErrorKind(errorKind: DiagnosticErrorKind): DiagnosticErrorKind {
	if (
		errorKind === "conn_refused" ||
		errorKind === "invalid_json" ||
		errorKind === "contract" ||
		errorKind === "auth" ||
		errorKind === "param"
	) {
		return errorKind;
	}
	return "contract";
}

function classifyCall(
	marker: MarkerKind | undefined,
	toolName: string,
	result: unknown,
	isError: boolean,
): TerminalClassification {
	if (marker === "blocked") {
		return { status: "blocked", errorKind: "none", circuitState: "closed", evidenceRefs: [], timeoutAttempts: 0 };
	}
	const details = readDiagnosticDetails(result, toolName);
	if (marker === "circuit_open" || details?.service.status === "circuit_open") {
		return {
			status: "circuit_open",
			errorKind: "none",
			circuitState: details?.service.circuitState ?? "open",
			evidenceRefs: details?.evidenceRefs ?? [],
			timeoutAttempts: details?.service.timeoutAttempts ?? 0,
		};
	}
	if (details !== undefined) {
		const service = details.service;
		if (service.status === "ok") {
			return {
				status: "ok",
				errorKind: "none",
				circuitState: service.circuitState,
				evidenceRefs: details.evidenceRefs,
				timeoutAttempts: service.timeoutAttempts,
			};
		}
		if (service.status === "timeout") {
			return {
				status: "timeout",
				errorKind: "timeout",
				circuitState: service.circuitState,
				evidenceRefs: details.evidenceRefs,
				timeoutAttempts: service.timeoutAttempts,
			};
		}
		return {
			status: "error",
			errorKind: terminalErrorKind(service.errorKind),
			circuitState: service.circuitState,
			evidenceRefs: details.evidenceRefs,
			timeoutAttempts: service.timeoutAttempts,
		};
	}
	if (toolName === "log_search" && !isError) {
		const logSearchRefs = readLogSearchEvidenceRefs(result, toolName);
		if (logSearchRefs !== undefined) {
			return {
				status: "ok",
				errorKind: "none",
				circuitState: "closed",
				evidenceRefs: logSearchRefs,
				timeoutAttempts: 0,
			};
		}
	}
	if (isError) {
		return { status: "error", errorKind: "contract", circuitState: "closed", evidenceRefs: [], timeoutAttempts: 0 };
	}
	return { status: "ok", errorKind: "none", circuitState: "closed", evidenceRefs: [], timeoutAttempts: 0 };
}

/** Create the per-run terminal exporter; it is the sole writer of trace.rawRunJsonlPath. */
export function createTerminalExporter(
	config: TerminalExporterConfig,
	options: TerminalExporterOptions = {},
): TerminalExporter {
	const now = options.now ?? Date.now;
	const pending = new Map<string, PendingCall>();
	let seq = 0;
	let ensuredDirectory = false;

	return {
		recordStart(info) {
			pending.set(info.toolCallId, { startTs: now(), toolName: info.toolName, args: info.args });
		},
		recordEnd(info, context) {
			const started = pending.get(info.toolCallId);
			pending.delete(info.toolCallId);
			const args = started?.args ?? {};
			const startTs = started?.startTs ?? now();
			const marker = consumeMarker(config.runId, info.toolCallId);
			const classification = classifyCall(marker, info.toolName, info.result, info.isError);
			const durationMs =
				typeof info.durationMs === "number" && Number.isFinite(info.durationMs) && info.durationMs >= 0
					? info.durationMs
					: null;
			const nextSeq = seq + 1;
			const record: TerminalEventRecord = {
				seq: nextSeq,
				runId: config.runId,
				caseId: config.caseId,
				sessionId: context.sessionId,
				toolCallId: info.toolCallId,
				toolName: info.toolName,
				argsHash: sha256Hex(canonicalJson(args)),
				argsSummary: buildArgsSummary(info.toolName, args),
				startTs,
				durationMs,
				status: classification.status,
				errorKind: classification.errorKind,
				circuitState: classification.circuitState,
				evidenceRefs: classification.evidenceRefs,
				timeoutAttempts: classification.timeoutAttempts,
			};
			if (!ensuredDirectory) {
				mkdirSync(dirname(config.outputPath), { recursive: true });
				ensuredDirectory = true;
			}
			appendFileSync(config.outputPath, `${JSON.stringify(record)}\n`, "utf8");
			seq = nextSeq;
			return record;
		},
	};
}