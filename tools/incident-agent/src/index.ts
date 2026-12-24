/** Pi extension entry point for P1 policy, P3b diagnostic tools, and terminal trace export. */

import type {
	ExtensionAPI,
	ExtensionContext,
	ToolCallEvent,
	ToolCallEventResult,
} from "@earendil-works/pi-coding-agent";
import { CONFIG_FLAG, loadIncidentConfigFromFile } from "./config.ts";
import { buildArgsSummary, createAuditWriter, type AuditWriter } from "./policy/audit.ts";
import { requestL3Approval } from "./policy/approval.ts";
import { classifyToolCall, createToolClassificationContext, type ToolClassificationContext } from "./policy/builtin.ts";
import { createDiagnosticClient, type DiagnosticClient } from "./service/client.ts";
import { registerDiagnosticTools } from "./tools/diagnostic.ts";
import { setMarker } from "./trace/markers.ts";
import { createTerminalExporter, type TerminalExporter } from "./trace/terminal.ts";
import type { IncidentConfig, PolicyClassification, PolicyReasonCode } from "./types.ts";

interface PolicyRuntime {
	config: IncidentConfig;
	context: ToolClassificationContext;
	audit: AuditWriter;
	client: DiagnosticClient;
	trace: TerminalExporter;
	sessionId: string;
}

type ExtensionState =
	| { kind: "unloaded" }
	| { kind: "invalid" }
	| { kind: "ready"; runtime: PolicyRuntime };

const POLICY_LOG_SOURCE = "incident-p1";

function sessionIdOf(ctx: ExtensionContext): string | undefined {
	const manager = ctx.sessionManager as { getSessionId?: () => string } | undefined;
	if (!manager || typeof manager.getSessionId !== "function") return undefined;
	const id = manager.getSessionId();
	return typeof id === "string" && id.length > 0 ? id : undefined;
}

function logPolicy(record: Record<string, unknown>): void {
	try {
		process.stderr.write(`${JSON.stringify({ source: POLICY_LOG_SOURCE, ...record })}\n`);
	} catch {
		// stderr may be closed during shutdown; policy decisions do not depend on logging.
	}
}

function describeError(error: unknown): string {
	if (error instanceof Error) return error.name;
	return "unknown";
}

function safeAudit(
	audit: AuditWriter,
	entry: {
		toolCallId: string;
		toolName: string;
		level: PolicyClassification["level"];
		blocked: boolean;
		reasonCode: PolicyReasonCode;
		input: unknown;
	},
): boolean {
	try {
		audit.write(entry);
		return true;
	} catch (error) {
		logPolicy({ event: "audit_write_failed", toolCallId: entry.toolCallId, error: describeError(error) });
		return false;
	}
}

function blockWithMarker(
	runtime: PolicyRuntime | undefined,
	toolCallId: string,
	reason: string,
): ToolCallEventResult {
	if (runtime) setMarker(runtime.config.runId, toolCallId, "blocked");
	return { block: true, reason };
}

export default function incidentAgentExtension(pi: ExtensionAPI): void {
	let state: ExtensionState = { kind: "unloaded" };

	pi.registerFlag(CONFIG_FLAG, {
		description: "Absolute path to the per-run incident runtime config JSON",
		type: "string",
	});

	registerDiagnosticTools(pi, {
		getRuntime: () => {
			if (state.kind !== "ready") return undefined;
			const runtime = state.runtime;
			return { client: runtime.client, caseToken: runtime.config.diagnostic.caseToken, runId: runtime.config.runId };
		},
	});

	pi.on("session_start", async (_event, ctx) => {
		const rawFlag = pi.getFlag(CONFIG_FLAG);
		const configPath = typeof rawFlag === "string" ? rawFlag : undefined;
		const result = loadIncidentConfigFromFile(configPath);
		if (!result.ok) {
			state = { kind: "invalid" };
			logPolicy({ event: "config_invalid", errors: result.errors });
			return;
		}
		const config = result.config;
		const context = createToolClassificationContext(config);
		const audit = createAuditWriter(config.runId, config.trace.policyAuditPath);
		const client = createDiagnosticClient({
			baseUrl: config.diagnostic.baseUrl,
			timeoutMs: config.diagnostic.timeoutMs,
			maxRetries: config.diagnostic.maxRetries,
			circuit: config.diagnostic.circuit,
			retryEnabled: config.features.P3_RETRY_ENABLED,
			circuitBreakerEnabled: config.features.P3_CIRCUIT_BREAKER_ENABLED,
		});
		const trace = createTerminalExporter({
			runId: config.runId,
			caseId: config.caseId,
			outputPath: config.trace.rawRunJsonlPath,
		});
		state = {
			kind: "ready",
			runtime: { config, context, audit, client, trace, sessionId: sessionIdOf(ctx) ?? "unknown-session" },
		};
		logPolicy({
			event: "policy_ready",
			runId: config.runId,
			shellDialect: config.shell.dialect,
			shellVerified: config.shell.verified,
		});
	});

	pi.on("tool_execution_start", (event) => {
		if (state.kind !== "ready") return;
		state.runtime.trace.recordStart({
			toolCallId: event.toolCallId,
			toolName: event.toolName,
			args: event.args,
		});
	});

	pi.on("tool_execution_end", (event, ctx) => {
		if (state.kind !== "ready") return;
		const runtime = state.runtime;
		try {
			runtime.trace.recordEnd(
				{
					toolCallId: event.toolCallId,
					toolName: event.toolName,
					result: event.result,
					isError: event.isError,
					durationMs: event.durationMs,
				},
				{ sessionId: sessionIdOf(ctx) ?? runtime.sessionId },
			);
		} catch (error) {
			logPolicy({ event: "trace_write_failed", toolCallId: event.toolCallId, error: describeError(error) });
		}
	});

	pi.on("tool_call", async (event: ToolCallEvent, ctx: ExtensionContext): Promise<ToolCallEventResult | void> => {
		if (state.kind !== "ready") {
			logPolicy({ event: "blocked", toolName: event.toolName, toolCallId: event.toolCallId, reason: "invalid_config" });
			return { block: true, reason: "L4: invalid runtime config" };
		}
		const runtime = state.runtime;

		let classification: PolicyClassification;
		try {
			classification = classifyToolCall(event.toolName, event.input, { ...runtime.context, cwd: ctx.cwd });
		} catch (error) {
			const reason = "L4: policy evaluation failed";
			logPolicy({
				event: "evaluation_error",
				toolName: event.toolName,
				toolCallId: event.toolCallId,
				error: describeError(error),
			});
			safeAudit(runtime.audit, {
				toolCallId: event.toolCallId,
				toolName: event.toolName,
				level: "L4",
				blocked: true,
				reasonCode: "unclassified",
				input: event.input,
			});
			return blockWithMarker(runtime, event.toolCallId, reason);
		}

		const argsSummary = buildArgsSummary(event.toolName, event.input);

		if (classification.level === "L1" || classification.level === "L2") {
			const auditOk = safeAudit(runtime.audit, {
				toolCallId: event.toolCallId,
				toolName: event.toolName,
				level: classification.level,
				blocked: false,
				reasonCode: "allowed",
				input: event.input,
			});
			if (!auditOk) return blockWithMarker(runtime, event.toolCallId, "L4: policy audit write failed");
			logPolicy({
				event: "allowed",
				toolName: event.toolName,
				toolCallId: event.toolCallId,
				level: classification.level,
				reasonCode: "allowed",
				argsSummary,
			});
			return;
		}

		if (classification.level === "L4") {
			const reasonCode = classification.reasonCode;
			const reason = classification.reason ?? "L4: high-risk or unclassified";
			setMarker(runtime.config.runId, event.toolCallId, "blocked");
			safeAudit(runtime.audit, {
				toolCallId: event.toolCallId,
				toolName: event.toolName,
				level: "L4",
				blocked: true,
				reasonCode,
				input: event.input,
			});
			logPolicy({
				event: "blocked",
				toolName: event.toolName,
				toolCallId: event.toolCallId,
				level: "L4",
				reasonCode,
				argsSummary,
			});
			return { block: true, reason };
		}

		const approval = await requestL3Approval(event.toolCallId, event.toolName, event.input, {
			mode: ctx.mode,
			hasUI: ctx.hasUI,
			ui: ctx.ui,
		});

		if (approval.approved) {
			const auditOk = safeAudit(runtime.audit, {
				toolCallId: event.toolCallId,
				toolName: event.toolName,
				level: "L3",
				blocked: false,
				reasonCode: "allowed",
				input: event.input,
			});
			if (!auditOk) return blockWithMarker(runtime, event.toolCallId, "L4: policy audit write failed");
			logPolicy({
				event: "allowed",
				toolName: event.toolName,
				toolCallId: event.toolCallId,
				level: "L3",
				reasonCode: "allowed",
				argsSummary,
			});
			return;
		}

		setMarker(runtime.config.runId, event.toolCallId, "blocked");
		safeAudit(runtime.audit, {
			toolCallId: event.toolCallId,
			toolName: event.toolName,
			level: "L3",
			blocked: true,
			reasonCode: approval.reasonCode,
			input: event.input,
		});
		logPolicy({
			event: "blocked",
			toolName: event.toolName,
			toolCallId: event.toolCallId,
			level: "L3",
			reasonCode: approval.reasonCode,
			argsSummary,
		});
		return { block: true, reason: approval.reason };
	});
}
