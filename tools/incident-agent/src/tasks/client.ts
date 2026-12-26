/** P8 task HTTP client: idempotent task creation and submit-for-review; no completion path exists here. */

const LOG_SOURCE = "incident-p8";

type JsonRecord = Record<string, unknown>;

export interface TaskClientFeatures {
	P8_TASK_STATE_ENABLED: boolean;
	P8_COMPLETION_GATE_ENABLED: boolean;
}

export interface TaskClientRuntime {
	baseUrl: string;
	caseToken: string;
	timeoutMs: number;
	runId: string;
	caseId: string;
	sessionId?: string;
	/** Local session JSONL path; sent to the task service only, never logged. */
	sessionFile?: string;
	features: TaskClientFeatures;
}

export interface TaskClientOptions {
	fetchFn?: typeof fetch;
	writeLog?: (record: Record<string, unknown>) => void;
}

export type TaskSubmitFailureReason =
	| "completion_gate_disabled"
	| "task_state_disabled"
	| "create_failed"
	| "submit_failed"
	| "gate_rejected"
	| "invalid_state"
	| "conflict"
	| "timeout"
	| "network_error"
	| "invalid_response";

export type TaskSubmitOutcome =
	| { submitted: true; state: string }
	| { submitted: false; reason: TaskSubmitFailureReason; status?: number };

type PostOutcome =
	| { kind: "ok"; payload: unknown }
	| { kind: "http_error"; status: number; payload: unknown }
	| { kind: "timeout" }
	| { kind: "network_error" };

interface TaskResponse {
	taskId: string;
	state: string;
}

function isRecord(value: unknown): value is JsonRecord {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function defaultWriteLog(record: Record<string, unknown>): void {
	try {
		process.stderr.write(`${JSON.stringify({ source: LOG_SOURCE, ...record })}\n`);
	} catch {
		// stderr may be closed during shutdown; task submission does not depend on logging.
	}
}

async function postJson(
	url: string,
	body: JsonRecord,
	timeoutMs: number,
	fetchFn: typeof fetch,
): Promise<PostOutcome> {
	const controller = new AbortController();
	let timedOut = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const timeoutPromise = new Promise<never>((_resolve, reject) => {
			timer = setTimeout(() => {
				timedOut = true;
				controller.abort();
				reject(new Error("task request timeout"));
			}, timeoutMs);
		});
		const response = await Promise.race([
			fetchFn(url, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(body),
				signal: controller.signal,
			}),
			timeoutPromise,
		]);
		if (timedOut || controller.signal.aborted) return { kind: "timeout" };
		let payload: unknown;
		try {
			payload = await response.json();
		} catch {
			payload = undefined;
		}
		if (response.status < 200 || response.status >= 300) {
			return { kind: "http_error", status: response.status, payload };
		}
		return { kind: "ok", payload };
	} catch {
		if (timedOut || controller.signal.aborted) return { kind: "timeout" };
		return { kind: "network_error" };
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

function parseTaskResponse(payload: unknown): TaskResponse | undefined {
	if (!isRecord(payload) || payload.schemaVersion !== 1) return undefined;
	const task = payload.task;
	if (!isRecord(task)) return undefined;
	const taskId = task.taskId;
	const state = task.state;
	if (typeof taskId !== "string" || taskId.length === 0) return undefined;
	if (typeof state !== "string" || state.length === 0) return undefined;
	return { taskId, state };
}

function failureReasonFor(
	status: number,
	payload: unknown,
	fallback: TaskSubmitFailureReason,
): TaskSubmitFailureReason {
	if (status !== 409 || !isRecord(payload) || !isRecord(payload.error)) return fallback;
	const reason = payload.error.reason;
	if (reason === "gate_rejected" || reason === "invalid_state" || reason === "conflict") return reason;
	return fallback;
}

function buildCreateBody(runtime: TaskClientRuntime): JsonRecord {
	const body: JsonRecord = {
		caseToken: runtime.caseToken,
		taskId: `task-${runtime.runId}`,
		runId: runtime.runId,
		caseId: runtime.caseId,
	};
	if (runtime.sessionId !== undefined && runtime.sessionId.length > 0) body.sessionId = runtime.sessionId;
	if (runtime.sessionFile !== undefined && runtime.sessionFile.length > 0) body.sessionFile = runtime.sessionFile;
	return body;
}

function buildSubmitBody(runtime: TaskClientRuntime, report: JsonRecord): JsonRecord {
	return { caseToken: runtime.caseToken, report };
}

/**
 * Ensure the run's task exists, then submit the final report for review.
 * Never throws for transport/HTTP/contract failures and never marks a task completed.
 * When either P8 flag is off, no HTTP request is made (so P4 leaves no auto-created tasks).
 */
export async function ensureTaskAndSubmitForReview(
	runtime: TaskClientRuntime,
	report: JsonRecord,
	options: TaskClientOptions = {},
): Promise<TaskSubmitOutcome> {
	if (!runtime.features.P8_COMPLETION_GATE_ENABLED) {
		return { submitted: false, reason: "completion_gate_disabled" };
	}
	if (!runtime.features.P8_TASK_STATE_ENABLED) {
		return { submitted: false, reason: "task_state_disabled" };
	}
	const fetchFn: typeof fetch = options.fetchFn ?? ((input, init) => fetch(input, init));
	const writeLog = options.writeLog ?? defaultWriteLog;
	const log = (record: Record<string, unknown>): void => writeLog({ source: LOG_SOURCE, ...record });
	const baseUrl = runtime.baseUrl.replace(/\/$/, "");

	const created = await postJson(
		`${baseUrl}/tasks`,
		buildCreateBody(runtime),
		runtime.timeoutMs,
		fetchFn,
	);
	if (created.kind === "http_error") {
		log({ event: "submit_for_review_failed", status: created.status });
		return {
			submitted: false,
			reason: failureReasonFor(created.status, created.payload, "create_failed"),
			status: created.status,
		};
	}
	if (created.kind !== "ok") {
		log({ event: "submit_for_review_failed", errorKind: created.kind });
		return { submitted: false, reason: created.kind };
	}
	const createdTask = parseTaskResponse(created.payload);
	if (createdTask === undefined) {
		log({ event: "submit_for_review_failed", errorKind: "invalid_response" });
		return { submitted: false, reason: "invalid_response" };
	}

	const submitted = await postJson(
		`${baseUrl}/tasks/${encodeURIComponent(createdTask.taskId)}/submit-for-review`,
		buildSubmitBody(runtime, report),
		runtime.timeoutMs,
		fetchFn,
	);
	if (submitted.kind === "http_error") {
		log({ event: "submit_for_review_failed", status: submitted.status });
		return {
			submitted: false,
			reason: failureReasonFor(submitted.status, submitted.payload, "submit_failed"),
			status: submitted.status,
		};
	}
	if (submitted.kind !== "ok") {
		log({ event: "submit_for_review_failed", errorKind: submitted.kind });
		return { submitted: false, reason: submitted.kind };
	}
	const submittedTask = parseTaskResponse(submitted.payload);
	if (submittedTask === undefined) {
		log({ event: "submit_for_review_failed", errorKind: "invalid_response" });
		return { submitted: false, reason: "invalid_response" };
	}
	log({ event: "submit_for_review_submitted", state: submittedTask.state });
	return { submitted: true, state: submittedTask.state };
}
