/** Redacted policy audit JSONL writer for P1. */

import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { PolicyLevel, PolicyReasonCode } from "../types.ts";

const SECRET_KEY_PATTERN = /(token|key|password|passwd|secret|credential|authorization)/i;
const PATH_KEYS = new Set(["path", "file", "filePath", "source"]);

export interface AuditEntryInput {
	toolCallId: string;
	toolName: string;
	level: PolicyLevel;
	blocked: boolean;
	reasonCode: PolicyReasonCode;
	input: unknown;
}

export interface AuditRecord {
	seq: number;
	runId: string;
	toolCallId: string;
	toolName: string;
	level: PolicyLevel;
	blocked: boolean;
	reasonCode: PolicyReasonCode;
	argsSummary: string;
	ts: number;
}

export interface AuditWriter {
	write(entry: AuditEntryInput): AuditRecord;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function basenameOf(value: string): string {
	const normalized = value.replace(/\\/g, "/").replace(/\/+$/, "");
	const segments = normalized.split("/").filter(Boolean);
	return segments.length > 0 ? segments[segments.length - 1] : "";
}

/** Build an audit summary with tool name, argument keys/lengths, and path basenames only. */
export function buildArgsSummary(toolName: string, input: unknown): string {
	if (!isRecord(input)) return `tool=${toolName} keys=`;
	const keys = Object.keys(input).sort();
	const parts: string[] = [];
	const basenames: string[] = [];
	for (const key of keys) {
		if (SECRET_KEY_PATTERN.test(key)) {
			parts.push(`${key}=***`);
			continue;
		}
		const value = input[key];
		if (typeof value === "string") {
			parts.push(`${key}:${value.length}`);
			if (PATH_KEYS.has(key)) {
				const name = basenameOf(value);
				if (name.length > 0) basenames.push(name);
			}
		} else if (Array.isArray(value)) {
			parts.push(`${key}[${value.length}]`);
		} else if (value !== null && typeof value === "object") {
			parts.push(`${key}:object`);
		} else {
			parts.push(`${key}:${typeof value}`);
		}
	}
	const summary = `tool=${toolName} keys=${parts.join(",")}`;
	return basenames.length > 0 ? `${summary} basename=${basenames.join(",")}` : summary;
}

/** Create a per-run audit writer that appends one JSONL record per tool call. */
export function createAuditWriter(runId: string, auditPath: string, now: () => number = Date.now): AuditWriter {
	let seq = 0;
	let ensuredDirectory = false;
	return {
		write(entry: AuditEntryInput): AuditRecord {
			const record: AuditRecord = {
				seq: seq + 1,
				runId,
				toolCallId: entry.toolCallId,
				toolName: entry.toolName,
				level: entry.level,
				blocked: entry.blocked,
				reasonCode: entry.reasonCode,
				argsSummary: buildArgsSummary(entry.toolName, entry.input),
				ts: now(),
			};
			if (!ensuredDirectory) {
				mkdirSync(dirname(auditPath), { recursive: true });
				ensuredDirectory = true;
			}
			appendFileSync(auditPath, `${JSON.stringify(record)}\n`, "utf8");
			seq = record.seq;
			return record;
		},
	};
}