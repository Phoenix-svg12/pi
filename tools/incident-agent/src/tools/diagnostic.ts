/** Diagnostic tools log_parse and log_anomaly: model-visible {path} schema with wrapper-injected hidden fields. */

import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { DiagnosticClient } from "../service/client.ts";
import { setMarker } from "../trace/markers.ts";
import type {
	DiagnosticEndpoint,
	DiagnosticPayload,
	DiagnosticRequestBody,
	DiagnosticServiceInfo,
	DiagnosticToolDetails,
	DiagnosticToolName,
} from "../types.ts";

export interface DiagnosticToolRuntime {
	client: DiagnosticClient;
	caseToken: string;
	runId: string;
}

export interface DiagnosticToolsOptions {
	getRuntime: () => DiagnosticToolRuntime | undefined;
}

const PATH_PARAMETERS = Type.Object(
	{
		path: Type.String({
			description: "Relative logical path of a case input file inside the allowed read root, for example app.log",
			minLength: 1,
		}),
	},
	{ additionalProperties: false },
);

const INVALID_RUNTIME_SERVICE: DiagnosticServiceInfo = {
	status: "error",
	errorKind: "contract",
	uncertain: false,
	timeoutAttempts: 0,
	circuitState: "closed",
};

function serviceText(service: DiagnosticServiceInfo): string {
	return [
		`status=${service.status}`,
		`errorKind=${service.errorKind}`,
		`uncertain=${service.uncertain}`,
		`timeoutAttempts=${service.timeoutAttempts}`,
		`circuitState=${service.circuitState}`,
	].join(", ");
}

function successResult(
	tool: DiagnosticToolName,
	payload: DiagnosticPayload,
	service: DiagnosticServiceInfo,
): AgentToolResult<DiagnosticToolDetails> {
	const summary = {
		schemaVersion: payload.schemaVersion,
		tool,
		source: payload.source,
		found: payload.found,
		...(payload.format !== undefined
			? { format: payload.format, totalLines: payload.totalLines, recordCount: payload.recordCount }
			: {}),
		anomalies: payload.anomalies,
		evidenceRefs: payload.evidenceRefs,
		service,
	};
	const text = [
		`${tool} succeeded (source=${payload.source}, found=${payload.found}).`,
		JSON.stringify(summary),
	].join("\n");
	return {
		content: [{ type: "text", text }],
		details: {
			schemaVersion: 1,
			tool,
			source: payload.source,
			found: payload.found,
			evidenceRefs: payload.evidenceRefs,
			service,
		},
		isError: false,
	};
}

function failureResult(
	tool: DiagnosticToolName,
	source: string,
	service: DiagnosticServiceInfo,
	message: string,
): AgentToolResult<DiagnosticToolDetails> {
	const lines = [
		`${tool} failed (${serviceText(service)}).`,
		message,
	];
	if (service.uncertain) {
		lines.push(
			"The diagnostic result is uncertain; do not treat this call as confirmed evidence and re-check before relying on it.",
		);
	}
	return {
		content: [{ type: "text", text: lines.join("\n") }],
		details: {
			schemaVersion: 1,
			tool,
			source,
			found: false,
			evidenceRefs: [],
			service,
		},
		isError: true,
	};
}

const TOOL_DEFINITIONS: ReadonlyArray<{
	tool: DiagnosticToolName;
	endpoint: DiagnosticEndpoint;
	label: string;
	description: string;
}> = [
	{
		tool: "log_parse",
		endpoint: "/parse",
		label: "Log Parse",
		description:
			"Parse a case input file (app.log, metrics.jsonl, changes.jsonl) through the local read-only diagnostic service and return anomalies with verified evidence references.",
	},
	{
		tool: "log_anomaly",
		endpoint: "/anomaly",
		label: "Log Anomaly",
		description:
			"Scan a case input file for anomalies through the local read-only diagnostic service and return anomaly clusters with evidence references.",
	},
];

/** Register log_parse and log_anomaly; execute reads runtime config lazily after session_start. */
export function registerDiagnosticTools(pi: ExtensionAPI, options: DiagnosticToolsOptions): void {
	for (const definition of TOOL_DEFINITIONS) {
		pi.registerTool({
			name: definition.tool,
			label: definition.label,
			description: definition.description,
			parameters: PATH_PARAMETERS,
			async execute(toolCallId, params, signal, _onUpdate, _ctx) {
				const runtime = options.getRuntime();
				if (runtime === undefined) {
					return failureResult(
						definition.tool,
						params.path,
						INVALID_RUNTIME_SERVICE,
						"diagnostic tool cannot run because the runtime config is invalid",
					);
				}
				const body: DiagnosticRequestBody = {
					caseToken: runtime.caseToken,
					path: params.path,
					runId: runtime.runId,
					idempotencyKey: `${runtime.runId}:${toolCallId}`,
				};
				const outcome = await runtime.client.send(
					definition.endpoint,
					body,
					signal ? { signal } : undefined,
				);
				if (outcome.kind === "ok") {
					return successResult(definition.tool, outcome.payload, outcome.service);
				}
				if (outcome.service.status === "circuit_open") {
					setMarker(runtime.runId, toolCallId, "circuit_open");
				}
				return failureResult(definition.tool, params.path, outcome.service, outcome.message);
			},
		});
	}
}