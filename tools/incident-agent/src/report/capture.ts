/** P2 report capture on message_end: extract the single JSON block, verify with the service or normalize locally, and replace the final assistant text. */

import type { MessageEndEvent, MessageEndEventResult } from "@earendil-works/pi-coding-agent";
import type { IncidentConfig } from "../types.ts";

const LOG_SOURCE = "incident-p2";
const JSON_FENCE_RE = /```json[ \t]*\r?\n?([\s\S]*?)```/g;

type JsonRecord = Record<string, unknown>;

export type ReportExtractionResult =
	| { kind: "ok"; report: JsonRecord; rawBlock: string }
	| { kind: "none" | "multiple" | "invalid_json" | "not_report" };

export interface ReportVerifierRuntime {
	config: IncidentConfig;
}

export interface ReportVerifierOptions {
	getRuntime: () => ReportVerifierRuntime | undefined;
	fetchFn?: typeof fetch;
	writeLog?: (record: Record<string, unknown>) => void;
}

export interface ReportVerifier {
	handleMessageEnd(event: MessageEndEvent): Promise<MessageEndEventResult | undefined>;
}

type ServiceVerifyOutcome =
	| { kind: "ok"; report: JsonRecord; verification: JsonRecord }
	| { kind: "http_error"; status: number }
	| { kind: "error"; errorKind: string };

function isRecord(value: unknown): value is JsonRecord {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cloneJsonValue(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(cloneJsonValue);
	if (isRecord(value)) {
		const copy: JsonRecord = {};
		for (const [key, entry] of Object.entries(value)) {
			copy[key] = cloneJsonValue(entry);
		}
		return copy;
	}
	return value;
}

function formatReportBlock(report: JsonRecord): string {
	return `\`\`\`json\n${JSON.stringify(report, null, 2)}\n\`\`\``;
}

function defaultWriteLog(record: Record<string, unknown>): void {
	try {
		process.stderr.write(`${JSON.stringify({ source: LOG_SOURCE, ...record })}\n`);
	} catch {
		// stderr may be closed during shutdown; report capture does not depend on logging.
	}
}

/** Extract exactly one fenced `json` block that parses to a report-shaped object. */
export function extractReportFromAssistantText(text: string): ReportExtractionResult {
	const matches = [...text.matchAll(JSON_FENCE_RE)];
	if (matches.length === 0) return { kind: "none" };
	if (matches.length > 1) return { kind: "multiple" };
	const rawBlock = matches[0][0];
	const jsonText = matches[0][1].trim();
	let parsed: unknown;
	try {
		parsed = JSON.parse(jsonText);
	} catch {
		return { kind: "invalid_json" };
	}
	if (!isRecord(parsed)) return { kind: "not_report" };
	const candidates = parsed.candidates;
	if (!Array.isArray(candidates) || candidates.length < 1) return { kind: "not_report" };
	return { kind: "ok", report: parsed, rawBlock };
}

interface LocalNormalizeResult {
	report: JsonRecord;
	changed: boolean;
}

function normalizeReportLocal(report: unknown, enabled: boolean): LocalNormalizeResult {
	const cloned = isRecord(report) ? (cloneJsonValue(report) as JsonRecord) : {};
	let changed = false;
	const candidates = cloned.candidates;
	if (Array.isArray(candidates)) {
		for (const candidate of candidates) {
			if (!isRecord(candidate)) continue;
			const confidence = candidate.confidence;
			if (enabled) {
				if (confidence !== "unchecked") {
					candidate.confidence = "unchecked";
					changed = true;
				}
			} else if (confidence !== "confirmed" && confidence !== "speculative") {
				if (confidence !== "unchecked") changed = true;
				candidate.confidence = "unchecked";
			}
			const refs = candidate.evidenceRefs;
			if (!Array.isArray(refs)) continue;
			for (const ref of refs) {
				if (!isRecord(ref)) continue;
				if ("verifiedExcerpt" in ref) {
					delete ref.verifiedExcerpt;
					changed = true;
				}
			}
		}
	}
	return { report: cloned, changed };
}

/**
 * Normalize report labels/excerpts locally without source access.
 * `enabled=false` keeps valid model labels and normalizes missing/invalid ones to unchecked;
 * `enabled=true` is the service-failure fallback and marks every candidate unchecked.
 */
export function normalizeReportLocally(report: unknown, enabled: boolean): JsonRecord {
	return normalizeReportLocal(report, enabled).report;
}

function assistantText(message: MessageEndEvent["message"]): string | undefined {
	if (message.role !== "assistant") return undefined;
	if (message.content.some((block) => block.type === "toolCall")) return undefined;
	const texts: string[] = [];
	for (const block of message.content) {
		if (block.type === "text" && block.text.length > 0) texts.push(block.text);
	}
	if (texts.length === 0) return undefined;
	return texts.join("\n");
}

function replaceAssistantText(message: MessageEndEvent["message"], contentText: string): MessageEndEventResult | undefined {
	if (message.role !== "assistant") return undefined;
	const nextContent: typeof message.content = [];
	let inserted = false;
	for (const block of message.content) {
		if (block.type === "text") {
			if (!inserted) {
				nextContent.push({ type: "text", text: contentText });
				inserted = true;
			}
			continue;
		}
		nextContent.push(block);
	}
	if (!inserted) nextContent.push({ type: "text", text: contentText });
	return { message: { ...message, content: nextContent } };
}

function sanitizeServerReport(report: JsonRecord, verification: JsonRecord): JsonRecord {
	const cloned = cloneJsonValue(report) as JsonRecord;
	const candidates = cloned.candidates;
	if (!Array.isArray(candidates)) return cloned;
	const contexts = Array.isArray(verification.candidates) ? verification.candidates : [];
	for (let candidateIndex = 0; candidateIndex < candidates.length; candidateIndex += 1) {
		const candidate = candidates[candidateIndex];
		if (!isRecord(candidate) || !Array.isArray(candidate.evidenceRefs)) continue;
		const context = contexts[candidateIndex];
		if (!isRecord(context) || !Array.isArray(context.refs)) continue;
		for (let refIndex = 0; refIndex < candidate.evidenceRefs.length; refIndex += 1) {
			const ref = candidate.evidenceRefs[refIndex];
			if (!isRecord(ref)) continue;
			const refContext = context.refs[refIndex];
			if (!isRecord(refContext)) continue;
			if (refContext.verified === true && typeof refContext.verifiedExcerpt === "string") {
				ref.verifiedExcerpt = refContext.verifiedExcerpt;
			} else {
				delete ref.verifiedExcerpt;
			}
		}
	}
	return cloned;
}

function countConfirmed(report: JsonRecord): number {
	const candidates = report.candidates;
	if (!Array.isArray(candidates)) return 0;
	let count = 0;
	for (const candidate of candidates) {
		if (isRecord(candidate) && candidate.confidence === "confirmed") count += 1;
	}
	return count;
}

async function callReportVerify(
	config: IncidentConfig,
	report: JsonRecord,
	fetchFn: typeof fetch,
): Promise<ServiceVerifyOutcome> {
	const controller = new AbortController();
	let timedOut = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const url = `${config.diagnostic.baseUrl.replace(/\/$/, "")}/report/verify`;
	try {
		const timeoutPromise = new Promise<never>((_resolve, reject) => {
			timer = setTimeout(() => {
				timedOut = true;
				controller.abort();
				reject(new Error("report verify timeout"));
			}, config.diagnostic.timeoutMs);
		});
		const response = await Promise.race([
			fetchFn(url, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					caseToken: config.diagnostic.caseToken,
					runId: config.runId,
					report,
				}),
				signal: controller.signal,
			}),
			timeoutPromise,
		]);
		if (timedOut || controller.signal.aborted) {
			return { kind: "error", errorKind: "timeout" };
		}
		if (response.status < 200 || response.status >= 300) {
			return { kind: "http_error", status: response.status };
		}
		let parsed: unknown;
		try {
			parsed = await response.json();
		} catch {
			return { kind: "error", errorKind: "invalid_json" };
		}
		if (!isRecord(parsed) || !isRecord(parsed.report) || !isRecord(parsed.verification)) {
			return { kind: "error", errorKind: "contract" };
		}
		if (parsed.schemaVersion !== undefined && parsed.schemaVersion !== 1) {
			return { kind: "error", errorKind: "contract" };
		}
		return { kind: "ok", report: parsed.report, verification: parsed.verification };
	} catch (error) {
		if (timedOut || controller.signal.aborted) {
			return { kind: "error", errorKind: "timeout" };
		}
		return { kind: "error", errorKind: error instanceof Error ? error.name : "unknown" };
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

/** Create the message_end handler that rewrites report messages through P2 or its local fallback. */
export function createReportVerifier(options: ReportVerifierOptions): ReportVerifier {
	const fetchFn: typeof fetch = options.fetchFn ?? ((input, init) => fetch(input, init));
	const writeLog = options.writeLog ?? defaultWriteLog;
	// Only guards synchronous re-entrancy on the exact same message object. Rewritten messages are
	// new objects and are never recorded here; repeated delivery of identical forged text must be
	// rewritten again, with server-side rewrite_report idempotence as the safety net.
	const processingMessages = new WeakSet<object>();
	const log = (record: Record<string, unknown>): void => writeLog({ source: LOG_SOURCE, ...record });

	return {
		async handleMessageEnd(event) {
			if (processingMessages.has(event.message)) return undefined;
			processingMessages.add(event.message);
			try {
				const runtime = options.getRuntime();
				if (runtime === undefined) return undefined;
				const config = runtime.config;
				const text = assistantText(event.message);
				if (text === undefined) return undefined;

				const extraction = extractReportFromAssistantText(text);
				if (extraction.kind !== "ok") {
					log({ event: "report_skipped", reason: extraction.kind });
					return undefined;
				}
				const report = extraction.report;

				if (!config.features.P2_ENABLED) {
					const local = normalizeReportLocal(report, false);
					if (!local.changed) return undefined;
					const blockText = formatReportBlock(local.report);
					log({ event: "report_local_normalized", p2Enabled: false });
					return replaceAssistantText(event.message, blockText);
				}

				const outcome = await callReportVerify(config, report, fetchFn);
				if (outcome.kind === "ok") {
					const rewritten = sanitizeServerReport(outcome.report, outcome.verification);
					const blockText = formatReportBlock(rewritten);
					log({
						event: "report_verified",
						mainRootCauseVerified: outcome.verification.mainRootCauseVerified === true,
						confirmedCount: countConfirmed(rewritten),
					});
					return replaceAssistantText(event.message, blockText);
				}

				const fallback = normalizeReportLocal(report, true).report;
				const blockText = formatReportBlock(fallback);
				if (outcome.kind === "http_error") {
					log({ event: "report_verify_fallback", status: outcome.status });
				} else {
					log({ event: "report_verify_fallback", errorKind: outcome.errorKind });
				}
				return replaceAssistantText(event.message, blockText);
			} finally {
				processingMessages.delete(event.message);
			}
		},
	};
}
