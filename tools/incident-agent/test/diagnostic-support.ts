// Mock HTTP server and diagnostic contract fixtures for P3b tests.

import { createServer, type IncomingHttpHeaders, type ServerResponse } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import type { DiagnosticPayload, EvidenceRef } from "../src/types.ts";

export interface CapturedRequest {
	method: string;
	path: string;
	headers: IncomingHttpHeaders;
	rawBody: string;
	json: unknown;
}

export interface MockServerContext {
	requestIndex: number;
	/** Schedule a response action; timers are cleared when the server closes. */
	after(delayMs: number, action: () => void): void;
}

export type MockHandler = (
	request: CapturedRequest,
	response: ServerResponse,
	context: MockServerContext,
) => void | Promise<void>;

export interface MockServer {
	url: string;
	requests: CapturedRequest[];
	close(): Promise<void>;
}

export function sendJson(response: ServerResponse, status: number, payload: unknown): void {
	if (response.destroyed) return;
	response.statusCode = status;
	response.setHeader("content-type", "application/json");
	response.end(JSON.stringify(payload));
}

export async function startMockServer(handler: MockHandler): Promise<MockServer> {
	const requests: CapturedRequest[] = [];
	const sockets = new Set<Socket>();
	const timers = new Set<NodeJS.Timeout>();
	const server = createServer(async (request, response) => {
		const chunks: Buffer[] = [];
		for await (const chunk of request) {
			chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
		}
		const rawBody = Buffer.concat(chunks).toString("utf8");
		let json: unknown;
		try {
			json = JSON.parse(rawBody);
		} catch {
			json = undefined;
		}
		const captured: CapturedRequest = {
			method: request.method ?? "",
			path: request.url ?? "",
			headers: request.headers,
			rawBody,
			json,
		};
		requests.push(captured);
		const context: MockServerContext = {
			requestIndex: requests.length,
			after(delayMs, action) {
				const timer = setTimeout(() => {
					timers.delete(timer);
					action();
				}, delayMs);
				timers.add(timer);
			},
		};
		try {
			await handler(captured, response, context);
		} catch {
			// Test handlers surface failures through assertions; keep the server alive.
		}
	});
	server.on("connection", (socket) => {
		sockets.add(socket);
		socket.on("close", () => sockets.delete(socket));
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address() as AddressInfo;
	return {
		url: `http://127.0.0.1:${address.port}`,
		requests,
		async close() {
			for (const timer of timers) clearTimeout(timer);
			timers.clear();
			for (const socket of sockets) socket.destroy();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}

/** Bind an ephemeral loopback port, close it, and return its base URL (connection refused). */
export async function findClosedPortBaseUrl(): Promise<string> {
	const server = createServer();
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address() as AddressInfo;
	await new Promise<void>((resolve) => server.close(() => resolve()));
	return `http://127.0.0.1:${address.port}`;
}

export function makeLogEvidenceRef(overrides: { line?: number; source?: string; excerpt?: string } = {}): EvidenceRef {
	return {
		kind: "log",
		source: overrides.source ?? "app.log",
		locator: { line: overrides.line ?? 1 },
		snippetHash: "a".repeat(64),
		excerpt: overrides.excerpt ?? "2026-12-20T14:00:00.000Z ERROR [payment-svc] pool exhausted",
	};
}

export function makeParsePayload(): DiagnosticPayload {
	const evidenceRefs = [makeLogEvidenceRef()];
	return {
		schemaVersion: 1,
		found: true,
		source: "app.log",
		format: "log",
		totalLines: 3,
		recordCount: 3,
		anomalies: [
			{
				kind: "log_error_cluster",
				summary: "ERROR log cluster: 1 lines",
				windowStart: "2026-12-20T14:00:00.000Z",
				windowEnd: "2026-12-20T14:00:00.000Z",
				evidenceRefs,
			},
		],
		evidenceRefs,
	};
}

export function makeAnomalyPayload(): DiagnosticPayload {
	const evidenceRefs = [makeLogEvidenceRef({ line: 2, excerpt: "pool exhausted" })];
	return {
		schemaVersion: 1,
		found: true,
		source: "app.log",
		anomalies: [
			{
				kind: "log_error_cluster",
				summary: "ERROR log cluster: 1 lines",
				windowStart: "2026-12-20T14:00:00.000Z",
				windowEnd: "2026-12-20T14:00:00.000Z",
				evidenceRefs,
			},
		],
		evidenceRefs,
	};
}
