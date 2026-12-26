/** Diagnostic service HTTP client: field-by-field body, retry matrix, fresh per-attempt timeouts, and circuit breaker. */

import type {
	Anomaly,
	CircuitState,
	DiagnosticEndpoint,
	DiagnosticErrorKind,
	DiagnosticPayload,
	DiagnosticRequestBody,
	DiagnosticServiceInfo,
	EvidenceRef,
	IncidentCircuitConfig,
} from "../types.ts";

export interface DiagnosticClientConfig {
	baseUrl: string;
	timeoutMs: number;
	maxRetries: number;
	circuit: IncidentCircuitConfig;
	retryEnabled: boolean;
	circuitBreakerEnabled: boolean;
}

export interface DiagnosticCallOptions {
	signal?: AbortSignal;
}

export type DiagnosticCallOutcome =
	| { kind: "ok"; payload: DiagnosticPayload; service: DiagnosticServiceInfo }
	| { kind: "failed"; service: DiagnosticServiceInfo; message: string };

export interface DiagnosticClient {
	send(
		endpoint: DiagnosticEndpoint,
		body: DiagnosticRequestBody,
		options?: DiagnosticCallOptions,
	): Promise<DiagnosticCallOutcome>;
	circuitState(): CircuitState;
}

export interface DiagnosticClientOptions {
	fetchImpl?: typeof fetch;
	now?: () => number;
}

// Connection failures that happen before the request reaches the service can be retried even
// without an idempotency key. Socket resets happen after a connection was established, so the
// request may already have reached the service and may only be retried with a key.
const PRE_CONNECT_CODES = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN"]);
const SOCKET_RESET_CODES = new Set(["ECONNRESET", "EPIPE"]);
const MAX_RETRIES_CAP = 1;

type AttemptOutcome =
	| { kind: "ok"; payload: DiagnosticPayload }
	| { kind: "http_error"; status: number; errorKind: DiagnosticErrorKind; message: string }
	| { kind: "http_5xx"; status: number; message: string }
	| { kind: "invalid_json_response"; message: string }
	| { kind: "schema_mismatch"; message: string }
	| { kind: "conn_refused"; message: string }
	| { kind: "conn_reset"; message: string }
	| { kind: "timeout"; message: string }
	| { kind: "external_abort"; message: string }
	| { kind: "transport_error"; message: string };

type CircuitVerdict = "success" | "failure" | "neutral";

type CircuitAdmission = { kind: "allow"; probe: boolean } | { kind: "reject"; state: CircuitState };

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isInteger(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value);
}

function validateEvidenceRef(value: unknown): EvidenceRef | null {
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
	if (kind === "log") {
		return { ...base, kind, locator: { line: locator.line } };
	}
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

function validateEvidenceRefList(value: unknown): { ok: true; value: EvidenceRef[] } | { ok: false; reason: string } {
	if (!Array.isArray(value)) return { ok: false, reason: "evidenceRefs is not an array" };
	const refs: EvidenceRef[] = [];
	for (let index = 0; index < value.length; index += 1) {
		const ref = validateEvidenceRef(value[index]);
		if (ref === null) return { ok: false, reason: `evidenceRefs[${index}] is not a valid EvidenceRef` };
		refs.push(ref);
	}
	return { ok: true, value: refs };
}

function validateAnomalyList(value: unknown): { ok: true; value: Anomaly[] } | { ok: false; reason: string } {
	if (!Array.isArray(value)) return { ok: false, reason: "anomalies is not an array" };
	const anomalies: Anomaly[] = [];
	for (let index = 0; index < value.length; index += 1) {
		const raw = value[index];
		if (!isRecord(raw)) return { ok: false, reason: `anomalies[${index}] is not an object` };
		if (typeof raw.kind !== "string" || typeof raw.summary !== "string") {
			return { ok: false, reason: `anomalies[${index}] has invalid kind/summary` };
		}
		const windowStart = raw.windowStart === null ? null : typeof raw.windowStart === "string" ? raw.windowStart : undefined;
		const windowEnd = raw.windowEnd === null ? null : typeof raw.windowEnd === "string" ? raw.windowEnd : undefined;
		if (windowStart === undefined || windowEnd === undefined) {
			return { ok: false, reason: `anomalies[${index}] has invalid window fields` };
		}
		const refs = validateEvidenceRefList(raw.evidenceRefs);
		if (!refs.ok) return { ok: false, reason: `anomalies[${index}].${refs.reason}` };
		anomalies.push({
			kind: raw.kind,
			summary: raw.summary,
			windowStart,
			windowEnd,
			evidenceRefs: refs.value,
		});
	}
	return { ok: true, value: anomalies };
}

function validatePayload(
	endpoint: DiagnosticEndpoint,
	value: unknown,
): { ok: true; payload: DiagnosticPayload } | { ok: false; reason: string } {
	if (!isRecord(value)) return { ok: false, reason: "response body is not an object" };
	if (value.schemaVersion !== 1) return { ok: false, reason: "schemaVersion is not 1" };
	if (typeof value.found !== "boolean") return { ok: false, reason: "found is not a boolean" };
	if (typeof value.source !== "string" || value.source.length === 0) {
		return { ok: false, reason: "source is not a non-empty string" };
	}
	const anomalies = validateAnomalyList(value.anomalies);
	if (!anomalies.ok) return anomalies;
	const evidenceRefs = validateEvidenceRefList(value.evidenceRefs);
	if (!evidenceRefs.ok) return evidenceRefs;
	if (endpoint === "/parse") {
		if (typeof value.format !== "string" || value.format.length === 0) {
			return { ok: false, reason: "format is not a non-empty string" };
		}
		if (!isInteger(value.totalLines) || value.totalLines < 0) {
			return { ok: false, reason: "totalLines is not a non-negative integer" };
		}
		if (!isInteger(value.recordCount) || value.recordCount < 0) {
			return { ok: false, reason: "recordCount is not a non-negative integer" };
		}
		return {
			ok: true,
			payload: {
				schemaVersion: 1,
				found: value.found,
				source: value.source,
				format: value.format,
				totalLines: value.totalLines,
				recordCount: value.recordCount,
				anomalies: anomalies.value,
				evidenceRefs: evidenceRefs.value,
			},
		};
	}
	return {
		ok: true,
		payload: {
			schemaVersion: 1,
			found: value.found,
			source: value.source,
			anomalies: anomalies.value,
			evidenceRefs: evidenceRefs.value,
		},
	};
}

function buildWireBody(body: DiagnosticRequestBody): Record<string, string> {
	const wire: Record<string, string> = {
		caseToken: body.caseToken,
		path: body.path,
		runId: body.runId,
	};
	if (typeof body.idempotencyKey === "string" && body.idempotencyKey.length > 0) {
		wire.idempotencyKey = body.idempotencyKey;
	}
	return wire;
}

function describeErrorBody(rawText: string): string {
	try {
		const parsed: unknown = JSON.parse(rawText);
		if (!isRecord(parsed) || !isRecord(parsed.error)) return "";
		const code = parsed.error.code;
		const message = parsed.error.message;
		const parts: string[] = [];
		if (typeof code === "number") parts.push(`code=${code}`);
		if (typeof message === "string" && message.length > 0) parts.push(message.slice(0, 160));
		return parts.length > 0 ? ` (${parts.join(" ")})` : "";
	} catch {
		return "";
	}
}

function mapHttpErrorKind(status: number): DiagnosticErrorKind {
	if (status === 400 || status === 422) return "param";
	if (status === 401) return "auth";
	return "contract";
}

function collectErrorCodes(error: unknown): string[] {
	const codes: string[] = [];
	const seen = new Set<unknown>();
	const walk = (value: unknown): void => {
		if (typeof value !== "object" || value === null || seen.has(value)) return;
		seen.add(value);
		const record = value as Record<string, unknown>;
		if (typeof record.code === "string") codes.push(record.code);
		const nested = record.errors;
		if (Array.isArray(nested)) {
			for (const item of nested) walk(item);
		}
		if (record.cause !== undefined) walk(record.cause);
	};
	walk(error);
	return codes;
}

function errorName(error: unknown): string {
	return error instanceof Error ? error.name : "unknown";
}

function sanitizeMessage(message: string, secret: string): string {
	const redacted = secret.length > 0 ? message.split(secret).join("***") : message;
	return redacted.length > 300 ? `${redacted.slice(0, 297)}...` : redacted;
}

class CircuitBreaker {
	private status: CircuitState = "closed";
	private failures: number[] = [];
	private openedAt = 0;
	private probeInFlight = false;
	private readonly config: IncidentCircuitConfig;
	private readonly enabled: boolean;
	private readonly now: () => number;

	constructor(config: IncidentCircuitConfig, enabled: boolean, now: () => number) {
		this.config = config;
		this.enabled = enabled;
		this.now = now;
	}

	admit(): CircuitAdmission {
		if (!this.enabled) return { kind: "allow", probe: false };
		if (this.status === "open") {
			if (this.now() - this.openedAt >= this.config.openMs) {
				this.status = "half_open";
				this.probeInFlight = true;
				return { kind: "allow", probe: true };
			}
			return { kind: "reject", state: "open" };
		}
		if (this.status === "half_open") {
			if (this.probeInFlight) return { kind: "reject", state: "half_open" };
			this.probeInFlight = true;
			return { kind: "allow", probe: true };
		}
		return { kind: "allow", probe: false };
	}

	complete(probe: boolean, verdict: CircuitVerdict): void {
		if (!this.enabled) return;
		const now = this.now();
		if (probe) {
			this.probeInFlight = false;
			if (verdict === "success") {
				this.status = "closed";
				this.failures = [];
			} else if (verdict === "failure") {
				this.status = "open";
				this.openedAt = now;
				this.failures = [];
			}
			// A neutral probe result (for example HTTP 401 or a schema mismatch) leaves the breaker
			// half-open and releases the probe slot so a later call can probe again.
			return;
		}
		if (verdict === "failure") {
			// A late completion from a call admitted before the breaker opened must not extend the cooldown.
			if (this.status === "open") return;
			this.failures = this.failures.filter((timestamp) => now - timestamp <= this.config.failureWindowMs);
			this.failures.push(now);
			if (this.failures.length >= this.config.failureThreshold) {
				this.status = "open";
				this.openedAt = now;
				this.failures = [];
			}
			return;
		}
		if (verdict === "success") {
			if (this.status === "open") return;
			this.status = "closed";
			this.failures = [];
		}
		// Neutral verdicts in closed state neither count as failures nor clear earlier failure counts.
	}

	currentState(): CircuitState {
		return this.enabled ? this.status : "closed";
	}
}

function circuitVerdict(outcome: AttemptOutcome): CircuitVerdict {
	if (outcome.kind === "ok") return "success";
	if (
		outcome.kind === "conn_refused" ||
		outcome.kind === "conn_reset" ||
		outcome.kind === "timeout" ||
		outcome.kind === "http_5xx"
	) {
		return "failure";
	}
	return "neutral";
}

function failureService(
	outcome: Exclude<AttemptOutcome, { kind: "ok" }>,
	timeoutAttempts: number,
	circuitState: CircuitState,
): DiagnosticServiceInfo {
	const base = { timeoutAttempts, circuitState };
	switch (outcome.kind) {
		case "timeout":
			return { ...base, status: "timeout", errorKind: "timeout", uncertain: true };
		case "conn_refused":
		case "conn_reset":
			return { ...base, status: "error", errorKind: "conn_refused", uncertain: true };
		case "http_5xx":
			return { ...base, status: "error", errorKind: "contract", uncertain: true };
		case "http_error":
			return { ...base, status: "error", errorKind: outcome.errorKind, uncertain: false };
		case "invalid_json_response":
			return { ...base, status: "error", errorKind: "invalid_json", uncertain: false };
		case "schema_mismatch":
			return { ...base, status: "error", errorKind: "contract", uncertain: false };
		case "external_abort":
			return { ...base, status: "error", errorKind: "contract", uncertain: false };
		case "transport_error":
			return { ...base, status: "error", errorKind: "contract", uncertain: false };
	}
}

/** Create a diagnostic client for one service instance; tools share it so the breaker is per baseUrl. */
export function createDiagnosticClient(
	config: DiagnosticClientConfig,
	options: DiagnosticClientOptions = {},
): DiagnosticClient {
	const now = options.now ?? Date.now;
	const defaultFetch: typeof fetch = (input, init) => fetch(input, init);
	const fetchImpl = options.fetchImpl ?? defaultFetch;
	const breaker = new CircuitBreaker(config.circuit, config.circuitBreakerEnabled, now);
	const maxRetries = config.retryEnabled ? Math.min(Math.max(config.maxRetries, 0), MAX_RETRIES_CAP) : 0;

	async function sendAttempt(
		url: string,
		wireBody: Record<string, string>,
		endpoint: DiagnosticEndpoint,
		externalSignal: AbortSignal | undefined,
	): Promise<AttemptOutcome> {
		const controller = new AbortController();
		let timedOut = false;
		const timer = setTimeout(() => {
			timedOut = true;
			controller.abort();
		}, config.timeoutMs);
		const onExternalAbort = () => controller.abort();
		if (externalSignal) {
			if (externalSignal.aborted) controller.abort();
			else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
		}
		try {
			const response = await fetchImpl(url, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(wireBody),
				signal: controller.signal,
			});
			const rawText = await response.text();
			if (response.status >= 500) {
				return {
					kind: "http_5xx",
					status: response.status,
					message: `diagnostic service returned HTTP ${response.status}${describeErrorBody(rawText)}`,
				};
			}
			if (response.status < 200 || response.status >= 300) {
				return {
					kind: "http_error",
					status: response.status,
					errorKind: mapHttpErrorKind(response.status),
					message: `diagnostic request failed: HTTP ${response.status}${describeErrorBody(rawText)}`,
				};
			}
			let parsed: unknown;
			try {
				parsed = JSON.parse(rawText);
			} catch {
				return { kind: "invalid_json_response", message: "diagnostic service returned invalid JSON" };
			}
			const validated = validatePayload(endpoint, parsed);
			if (!validated.ok) {
				return {
					kind: "schema_mismatch",
					message: `diagnostic service response contract mismatch: ${validated.reason}`,
				};
			}
			return { kind: "ok", payload: validated.payload };
		} catch (error) {
			if (externalSignal?.aborted) {
				return { kind: "external_abort", message: "diagnostic request aborted by caller" };
			}
			if (timedOut) {
				return { kind: "timeout", message: `diagnostic request timed out after ${config.timeoutMs}ms` };
			}
			const codes = collectErrorCodes(error);
			if (codes.some((code) => PRE_CONNECT_CODES.has(code))) {
				return { kind: "conn_refused", message: "diagnostic service connection refused" };
			}
			if (codes.some((code) => SOCKET_RESET_CODES.has(code))) {
				return { kind: "conn_reset", message: "diagnostic service connection reset" };
			}
			return { kind: "transport_error", message: `diagnostic transport error: ${errorName(error)}` };
		} finally {
			clearTimeout(timer);
			if (externalSignal) externalSignal.removeEventListener("abort", onExternalAbort);
		}
	}

	return {
		async send(endpoint, body, options = {}) {
			const wireBody = buildWireBody(body);
			const hasKey = typeof wireBody.idempotencyKey === "string" && wireBody.idempotencyKey.length > 0;
			const externalSignal = options.signal;
			const admission = breaker.admit();
			if (admission.kind === "reject") {
				return {
					kind: "failed",
					service: {
						status: "circuit_open",
						errorKind: "none",
						uncertain: false,
						timeoutAttempts: 0,
						circuitState: admission.state,
					},
					message: "diagnostic service circuit breaker is open; request rejected locally without HTTP",
				};
			}

			const url = `${config.baseUrl}${endpoint}`;
			let timeoutAttempts = 0;
			let attempts = 0;
			let outcome: AttemptOutcome | undefined;
			while (attempts <= maxRetries) {
				if (externalSignal?.aborted) {
					outcome = { kind: "external_abort", message: "diagnostic request aborted by caller" };
					break;
				}
				attempts += 1;
				outcome = await sendAttempt(url, wireBody, endpoint, externalSignal);
				if (outcome.kind === "timeout") timeoutAttempts += 1;
				if (
					outcome.kind === "ok" ||
					outcome.kind === "http_error" ||
					outcome.kind === "invalid_json_response" ||
					outcome.kind === "schema_mismatch"
				) {
					break;
				}
				if (outcome.kind === "external_abort" || outcome.kind === "transport_error") break;
				const retryable =
					outcome.kind === "conn_refused" ||
					(hasKey &&
						(outcome.kind === "timeout" || outcome.kind === "http_5xx" || outcome.kind === "conn_reset"));
				if (!retryable) break;
				if (attempts > maxRetries) break;
			}
			if (outcome === undefined) {
				outcome = { kind: "external_abort", message: "diagnostic request aborted by caller" };
			}
			breaker.complete(admission.probe, circuitVerdict(outcome));
			const circuitState = breaker.currentState();
			if (outcome.kind === "ok") {
				return {
					kind: "ok",
					payload: outcome.payload,
					service: {
						status: "ok",
						errorKind: "none",
						uncertain: false,
						timeoutAttempts,
						circuitState,
					},
				};
			}
			return {
				kind: "failed",
				service: failureService(outcome, timeoutAttempts, circuitState),
				message: sanitizeMessage(outcome.message, wireBody.caseToken),
			};
		},
		circuitState() {
			return breaker.currentState();
		},
	};
}