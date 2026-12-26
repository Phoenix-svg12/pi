/** Pi extension entry point for P1 policy, P2 report capture, P3b diagnostic tools, P7 context engineering, and terminal trace export. */

import type {
	ExtensionAPI,
	ExtensionContext,
	ToolCallEvent,
	ToolCallEventResult,
} from "@earendil-works/pi-coding-agent";
import { CONFIG_FLAG, loadIncidentConfigFromFile } from "./config.ts";
import {
	buildContextWithEvidenceIndex,
	buildTaskSection,
	createEvidenceRegistry,
	extractEvidenceRefsFromDetails,
	TASK_SECTION_HEADING,
	type EvidenceRegistry,
} from "./context/evidence-registry.ts";
import { clampGrepLimit, registerLogSearchTool } from "./context/log-search.ts";
import { truncateToolResult } from "./context/truncate.ts";
import { buildArgsSummary, createAuditWriter, type AuditWriter } from "./policy/audit.ts";
import { requestL3Approval } from "./policy/approval.ts";
import { classifyToolCall, createToolClassificationContext, type ToolClassificationContext } from "./policy/builtin.ts";
import { createReportVerifier, extractReportFromAssistantText } from "./report/capture.ts";
import { createDiagnosticClient, type DiagnosticClient } from "./service/client.ts";
import { ensureTaskAndSubmitForReview } from "./tasks/client.ts";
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
	registry: EvidenceRegistry;
	sessionId: string;
	latestReport: Record<string, unknown> | undefined;
	p8InFlight: boolean;
	lastSubmittedReport: Record<string, unknown> | undefined;
}

type ExtensionState =
	| { kind: "unloaded" }
	| { kind: "invalid" }
	| { kind: "ready"; runtime: PolicyRuntime };

const POLICY_LOG_SOURCE = "incident-p1";
const P7_LOG_SOURCE = "incident-p7";
const P8_LOG_SOURCE = "incident-p8";

function sessionIdOf(ctx: ExtensionContext): string | undefined {
	const manager = ctx.sessionManager as { getSessionId?: () => string } | undefined;
	if (!manager || typeof manager.getSessionId !== "function") return undefined;
	const id = manager.getSessionId();
	return typeof id === "string" && id.length > 0 ? id : undefined;
}

function sessionFileOf(ctx: ExtensionContext): string | undefined {
	const manager = ctx.sessionManager as { getSessionFile?: () => string | undefined } | undefined;
	if (!manager || typeof manager.getSessionFile !== "function") return undefined;
	const file = manager.getSessionFile();
	return typeof file === "string" && file.length > 0 ? file : undefined;
}

function logPolicy(record: Record<string, unknown>): void {
	try {
		process.stderr.write(`${JSON.stringify({ source: POLICY_LOG_SOURCE, ...record })}\n`);
	} catch {
		// stderr may be closed during shutdown; policy decisions do not depend on logging.
	}
}

function logP7(record: Record<string, unknown>): void {
	try {
		process.stderr.write(`${JSON.stringify({ source: P7_LOG_SOURCE, ...record })}\n`);
	} catch {
		// stderr may be closed during shutdown; context decisions do not depend on logging.
	}
}

function logP8(record: Record<string, unknown>): void {
	try {
		process.stderr.write(`${JSON.stringify({ source: P8_LOG_SOURCE, ...record })}\n`);
	} catch {
		// stderr may be closed during shutdown; task submission does not depend on logging.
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
	const reportVerifier = createReportVerifier({
		getRuntime: () => (state.kind === "ready" ? { config: state.runtime.config } : undefined),
	});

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

	registerLogSearchTool(pi, {
		getRuntime: () => (state.kind === "ready" ? { config: state.runtime.config } : undefined),
	});

	// Task layer: fixed investigation instructions and final JSON contract, appended to pi's prompt.
	pi.on("before_agent_start", (event) => {
		const caseId = state.kind === "ready" ? state.runtime.config.caseId : "unknown";
		if (event.systemPrompt.includes(TASK_SECTION_HEADING)) return;
		return { systemPrompt: `${event.systemPrompt}\n\n${buildTaskSection(caseId)}` };
	});

	pi.on("context", (event) => {
		if (state.kind !== "ready") return;
		const runtime = state.runtime;
		if (!runtime.config.features.P7_ENABLED) return;
		const injection = buildContextWithEvidenceIndex(event.messages, runtime.registry);
		if (injection === undefined) return;
		return { messages: injection.messages };
	});

	pi.on("message_end", async (event) => reportVerifier.handleMessageEnd(event));

	// Registered after P2: pi passes the message rewritten by earlier message_end handlers to later ones,
	// so this record always reflects the final report after P2 processing (no extra HTTP here).
	pi.on("message_end", (event) => {
		if (state.kind !== "ready") return;
		const message = event.message;
		if (message.role !== "assistant") return;
		if (message.content.some((block) => block.type === "toolCall")) return;
		const textParts: string[] = [];
		for (const block of message.content) {
			if (block.type === "text" && block.text.length > 0) textParts.push(block.text);
		}
		if (textParts.length === 0) return;
		const extraction = extractReportFromAssistantText(textParts.join("\n"));
		state.runtime.latestReport = extraction.kind === "ok" ? extraction.report : undefined;
	});

	pi.on("agent_settled", async (event, ctx) => {
		if (state.kind !== "ready") return;
		const runtime = state.runtime;
		const config = runtime.config;
		if (event.aborted) {
			logP8({ event: "submit_for_review_skipped", reason: "aborted" });
			return;
		}
		if (!config.features.P8_COMPLETION_GATE_ENABLED || !config.features.P8_TASK_STATE_ENABLED) return;
		if (runtime.p8InFlight) return;
		const report = runtime.latestReport;
		if (report === undefined) return;
		// Skip only a report object that already submitted successfully; failures and new reports retry.
		if (runtime.lastSubmittedReport === report) return;
		runtime.p8InFlight = true;
		const sessionId = sessionIdOf(ctx) ?? runtime.sessionId;
		const sessionFile = sessionFileOf(ctx);
		try {
			const outcome = await ensureTaskAndSubmitForReview(
				{
					baseUrl: config.diagnostic.baseUrl,
					caseToken: config.diagnostic.caseToken,
					timeoutMs: config.diagnostic.timeoutMs,
					runId: config.runId,
					caseId: config.caseId,
					sessionId,
					...(sessionFile !== undefined ? { sessionFile } : {}),
					features: config.features,
				},
				report,
				{ writeLog: logP8 },
			);
			if (outcome.submitted === true) runtime.lastSubmittedReport = report;
			logP8({
				event: "submit_for_review_result",
				submitted: outcome.submitted,
				...(outcome.submitted ? { state: outcome.state } : { reason: outcome.reason }),
			});
		} catch (error) {
			logP8({ event: "submit_for_review_failed", errorKind: describeError(error) });
		} finally {
			runtime.p8InFlight = false;
		}
	});

	pi.on("tool_result", (event) => {
		if (state.kind !== "ready") return;
		const runtime = state.runtime;
		if (!runtime.config.features.P7_ENABLED) return;
		// P1-blocked calls never reach tool_result, so only executed tool evidence enters the registry.
		const refs = extractEvidenceRefsFromDetails(event.details);
		if (refs.length > 0) runtime.registry.add(refs);
		const outcome = truncateToolResult(
			{
				content: event.content,
				...(event.structuredContent !== undefined ? { structuredContent: event.structuredContent } : {}),
			},
			{ maxLines: runtime.config.limits.maxToolResultLines, maxBytes: runtime.config.limits.maxToolResultBytes },
		);
		if (outcome.kind !== "truncated") return;
		logP7({
			event: "truncated",
			toolName: event.toolName,
			originalLines: outcome.stats.originalLines,
			shownLines: outcome.stats.shownLines,
			originalBytes: outcome.stats.originalBytes,
			shownBytes: outcome.stats.shownBytes,
		});
		// details and isError are omitted so pi keeps them; structuredContent is returned unchanged
		// because replacing content without it would make pi drop structuredContent.
		return outcome.result;
	});

	pi.on("session_before_compact", () => {
		if (state.kind !== "ready") return;
		// Never cancel compaction; the registry lives in the extension closure and survives message compaction.
		logP7({ event: "session_before_compact", registryRefCount: state.runtime.registry.size() });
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
			runtime: {
				config,
				context,
				audit,
				client,
				trace,
				registry: createEvidenceRegistry(),
				sessionId: sessionIdOf(ctx) ?? "unknown-session",
				latestReport: undefined,
				p8InFlight: false,
				lastSubmittedReport: undefined,
			},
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

	// Registered after the P1 tool_call handler: pi runs handlers in registration order and stops on block,
	// so this only clamps grep's limit for calls that P1 allowed.
	pi.on("tool_call", (event) => {
		if (state.kind !== "ready") return;
		const runtime = state.runtime;
		if (!runtime.config.features.P7_ENABLED) return;
		if (event.toolName !== "grep") return;
		// CustomToolCallEvent.toolName is `string`, so the event union does not narrow on "grep".
		const clamp = clampGrepLimit(event.input as { limit?: unknown }, runtime.config.limits.grepMaxHits);
		if (clamp.changed) {
			logP7({
				event: "grep_limit_clamped",
				toolName: "grep",
				toolCallId: event.toolCallId,
				outcome: clamp.outcome,
				effectiveLimit: clamp.limit,
			});
		}
	});
}
