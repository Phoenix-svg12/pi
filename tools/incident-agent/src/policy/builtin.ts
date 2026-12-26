/** Tool classification for built-in, declared custom, and shell tools under P1. */

import type { PolicyClassification } from "../types.ts";
import type { IncidentConfig } from "../types.ts";
import { createRootPolicy, isSensitiveGrepGlob, scanGrepDirectoryForSensitiveFiles, type RootPolicy } from "./paths.ts";
import { classifyBashCommand } from "./shell.ts";

export interface ToolClassificationContext {
	roots: RootPolicy;
	cwd: string;
	shellDialect: string;
	shellVerified: boolean;
}

export interface ToolClassificationOptions {
	answerRoots?: readonly string[];
}

const UNCLASSIFIED_REASON = "L4: high-risk or unclassified";

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function blocked(reasonCode: PolicyClassification["reasonCode"], reason: string): PolicyClassification {
	return { level: "L4", reasonCode, reason };
}

function stringField(record: Record<string, unknown>, key: string): string | undefined {
	const value = record[key];
	return typeof value === "string" ? value : undefined;
}

function isEscapingGlob(glob: string): boolean {
	if (glob.includes("\0")) return true;
	const normalized = glob.replace(/\\/g, "/");
	if (normalized.startsWith("/") || /^[A-Za-z]:\//.test(normalized)) return true;
	return normalized.split("/").includes("..");
}

/** Build the per-run classification context from validated runtime config. */
export function createToolClassificationContext(
	config: IncidentConfig,
	options: ToolClassificationOptions = {},
): ToolClassificationContext {
	return {
		roots: createRootPolicy({
			allowedReadRoot: config.allowedReadRoot,
			allowedWriteScratchRoot: config.allowedWriteScratchRoot,
			answerRoots: options.answerRoots,
		}),
		cwd: config.allowedReadRoot,
		shellDialect: config.shell.dialect,
		shellVerified: config.shell.verified,
	};
}

function classifyReadPath(
	operand: string,
	context: ToolClassificationContext,
	expect: "file" | "dirOrFile" = "file",
): PolicyClassification {
	const check = context.roots.checkReadPath(operand, context.cwd, { expect });
	if (!check.ok) return blocked(check.reasonCode, check.reason);
	return { level: "L1", reasonCode: "allowed" };
}

function classifyOptionalReadDirectory(
	record: Record<string, unknown>,
	context: ToolClassificationContext,
): PolicyClassification {
	const rawPath = record.path;
	if (rawPath !== undefined && typeof rawPath !== "string") {
		return blocked("unclassified", UNCLASSIFIED_REASON);
	}
	const operand = typeof rawPath === "string" && rawPath.length > 0 ? rawPath : ".";
	return classifyReadPath(operand, context, "dirOrFile");
}

function classifyGrep(record: Record<string, unknown>, context: ToolClassificationContext): PolicyClassification {
	if (typeof record.pattern !== "string") return blocked("unclassified", UNCLASSIFIED_REASON);
	const glob = record.glob;
	if (glob !== undefined) {
		if (typeof glob !== "string") return blocked("unclassified", UNCLASSIFIED_REASON);
		if (isEscapingGlob(glob)) return blocked("high_risk", UNCLASSIFIED_REASON);
		if (isSensitiveGrepGlob(glob)) return blocked("sensitive_file", "L4: sensitive file blocked");
	}
	const rawPath = record.path;
	if (rawPath !== undefined && typeof rawPath !== "string") {
		return blocked("unclassified", UNCLASSIFIED_REASON);
	}
	const operand = typeof rawPath === "string" && rawPath.length > 0 ? rawPath : ".";
	const check = context.roots.checkReadPath(operand, context.cwd, { expect: "dirOrFile" });
	if (!check.ok) return blocked(check.reasonCode, check.reason);
	if (check.resolution.isDirectory) {
		const scan = scanGrepDirectoryForSensitiveFiles(check.resolution.realPath, glob);
		if (!scan.ok) {
			return blocked(scan.reasonCode ?? "sensitive_file", scan.reason ?? "L4: sensitive file blocked");
		}
	}
	return { level: "L1", reasonCode: "allowed" };
}

function classifyFind(record: Record<string, unknown>, context: ToolClassificationContext): PolicyClassification {
	if (typeof record.pattern !== "string") return blocked("unclassified", UNCLASSIFIED_REASON);
	return classifyOptionalReadDirectory(record, context);
}

function classifyWriteOrEdit(
	toolName: "write" | "edit",
	record: Record<string, unknown>,
	context: ToolClassificationContext,
): PolicyClassification {
	const path = stringField(record, "path");
	if (path === undefined || path.length === 0) return blocked("unclassified", UNCLASSIFIED_REASON);
	if (toolName === "write") {
		if (typeof record.content !== "string") return blocked("unclassified", UNCLASSIFIED_REASON);
	} else if (!Array.isArray(record.edits)) {
		return blocked("unclassified", UNCLASSIFIED_REASON);
	}
	const check = context.roots.checkWritePath(path, context.cwd);
	if (!check.ok) return blocked(check.reasonCode, check.reason);
	return { level: "L3", reasonCode: "confirmation_required", reason: "L3: confirmation required" };
}

function classifyBash(input: unknown, context: ToolClassificationContext): PolicyClassification {
	if (context.shellDialect !== "git-bash" || context.shellVerified !== true) {
		return blocked("unclassified", "L4: shell backend is not verified Git Bash");
	}
	if (!isRecord(input)) return blocked("unclassified", UNCLASSIFIED_REASON);
	const command = stringField(input, "command");
	if (command === undefined) return blocked("unclassified", UNCLASSIFIED_REASON);
	return classifyBashCommand(command, {
		roots: context.roots,
		cwd: context.cwd,
		shellDialect: context.shellDialect,
		shellVerified: context.shellVerified,
	});
}

/** Classify one model tool call as L1/L2/L3/L4 per contracts.md section 6. */
export function classifyToolCall(
	toolName: string,
	input: unknown,
	context: ToolClassificationContext,
): PolicyClassification {
	if (toolName === "bash") return classifyBash(input, context);
	if (toolName === "powershell") {
		return blocked("powershell_disabled", "L4: powershell disabled");
	}
	if (toolName === "log_parse" || toolName === "log_anomaly") {
		return { level: "L2", reasonCode: "allowed" };
	}
	const record = isRecord(input) ? input : undefined;
	if (record === undefined) return blocked("unclassified", UNCLASSIFIED_REASON);

	switch (toolName) {
		case "read": {
			const path = stringField(record, "path");
			if (path === undefined || path.length === 0) return blocked("unclassified", UNCLASSIFIED_REASON);
			return classifyReadPath(path, context);
		}
		case "grep":
			return classifyGrep(record, context);
		case "find":
			return classifyFind(record, context);
		case "ls":
			return classifyOptionalReadDirectory(record, context);
		case "log_search": {
			const path = stringField(record, "path");
			if (path === undefined || path.length === 0) return blocked("unclassified", UNCLASSIFIED_REASON);
			return classifyReadPath(path, context);
		}
		case "write":
			return classifyWriteOrEdit("write", record, context);
		case "edit":
			return classifyWriteOrEdit("edit", record, context);
		default:
			return blocked("unclassified", UNCLASSIFIED_REASON);
	}
}
