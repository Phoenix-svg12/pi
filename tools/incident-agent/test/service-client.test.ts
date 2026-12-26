import { afterEach, describe, expect, it } from "vitest";
import { createDiagnosticClient, type DiagnosticClientConfig } from "../src/service/client.ts";
import type { DiagnosticRequestBody } from "../src/types.ts";
import {
	findClosedPortBaseUrl,
	makeAnomalyPayload,
	makeParsePayload,
	sendJson,
	startMockServer,
	type MockHandler,
	type MockServer,
} from "./diagnostic-support.ts";

const servers: MockServer[] = [];

async function server(handler: MockHandler): Promise<MockServer> {
	const started = await startMockServer(handler);
	servers.push(started);
	return started;
}

afterEach(async () => {
	for (const started of servers.splice(0)) await started.close();
});

function makeConfig(baseUrl: string, overrides: Partial<DiagnosticClientConfig> = {}): DiagnosticClientConfig {
	return {
		baseUrl,
		timeoutMs: 200,
		maxRetries: 1,
		circuit: { failureThreshold: 3, failureWindowMs: 60000, openMs: 30000 },
		retryEnabled: true,
		circuitBreakerEnabled: true,
		...overrides,
	};
}

const KEYED_BODY: DiagnosticRequestBody = {
	caseToken: "case-token-secret",
	path: "app.log",
	runId: "run-1",
	idempotencyKey: "run-1:call-1",
};

const UNKEYED_BODY: DiagnosticRequestBody = {
	caseToken: "case-token-secret",
	path: "app.log",
	runId: "run-1",
};

function connRefusedError(): TypeError {
	const cause = Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:1"), { code: "ECONNREFUSED" });
	return new TypeError("fetch failed", { cause });
}

function socketResetError(code: "ECONNRESET" | "EPIPE" = "ECONNRESET"): TypeError {
	const cause = Object.assign(new Error(`socket ${code}`), { code });
	return new TypeError("fetch failed", { cause });
}

describe("diagnostic HTTP client", () => {
	it("POSTs the explicit four-field body to /parse and validates the response", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		const client = createDiagnosticClient(makeConfig(srv.url));
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(outcome.kind).toBe("ok");
		if (outcome.kind === "ok") {
			expect(outcome.payload.source).toBe("app.log");
			expect(outcome.payload.found).toBe(true);
			expect(outcome.payload.anomalies).toHaveLength(1);
			expect(outcome.payload.evidenceRefs).toHaveLength(1);
			expect(outcome.service).toEqual({
				status: "ok",
				errorKind: "none",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(1);
		expect(srv.requests[0].method).toBe("POST");
		expect(srv.requests[0].path).toBe("/parse");
		expect(srv.requests[0].json).toEqual(KEYED_BODY);
		expect(Object.keys(srv.requests[0].json as Record<string, unknown>).sort()).toEqual([
			"caseToken",
			"idempotencyKey",
			"path",
			"runId",
		]);
		expect(srv.requests[0].headers["content-type"]).toContain("application/json");
	});

	it("POSTs to /anomaly and validates the anomaly response", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeAnomalyPayload()));
		const client = createDiagnosticClient(makeConfig(srv.url));
		const outcome = await client.send("/anomaly", KEYED_BODY);

		expect(outcome.kind).toBe("ok");
		if (outcome.kind === "ok") {
			expect(outcome.payload.found).toBe(true);
			expect(outcome.payload.evidenceRefs).toHaveLength(1);
		}
		expect(srv.requests).toHaveLength(1);
		expect(srv.requests[0].path).toBe("/anomaly");
	});

	it("never forwards undeclared fields from the request object", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		const client = createDiagnosticClient(makeConfig(srv.url));
		const withExtra = { ...KEYED_BODY, root: "/etc", extra: "x" } as unknown as DiagnosticRequestBody;

		const outcome = await client.send("/parse", withExtra);
		expect(outcome.kind).toBe("ok");
		expect(srv.requests[0].json).toEqual(KEYED_BODY);
		expect(srv.requests[0].rawBody).not.toContain("root");
	});

	it.each([
		[401, 4003, "auth"],
		[400, 4001, "param"],
		[409, 4009, "contract"],
	])("does not retry HTTP %i + %i and maps it to %s", async (status, code, errorKind) => {
		const srv = await server((_request, response) =>
			sendJson(response, status, { error: { code, message: `failure ${KEYED_BODY.caseToken}` } }),
		);
		const client = createDiagnosticClient(makeConfig(srv.url));
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "error",
				errorKind,
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
			expect(outcome.message).toContain(String(status));
			expect(outcome.message).not.toContain(KEYED_BODY.caseToken);
		}
		expect(srv.requests).toHaveLength(1);
	});

	it("retries a timeout once with the same idempotency key and the server stores one result", async () => {
		const payload = makeParsePayload();
		const stored = new Map<string, unknown>();
		let storedCount = 0;
		const srv = await server((request, response, context) => {
			const key = (request.json as { idempotencyKey: string }).idempotencyKey;
			if (!stored.has(key)) {
				stored.set(key, payload);
				storedCount += 1;
			}
			if (context.requestIndex === 1) {
				context.after(300, () => sendJson(response, 200, stored.get(key)));
				return;
			}
			sendJson(response, 200, stored.get(key));
		});
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 80 }));
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(outcome.kind).toBe("ok");
		if (outcome.kind === "ok") {
			expect(outcome.service).toEqual({
				status: "ok",
				errorKind: "none",
				uncertain: false,
				timeoutAttempts: 1,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(2);
		expect((srv.requests[0].json as { idempotencyKey: string }).idempotencyKey).toBe(KEYED_BODY.idempotencyKey);
		expect((srv.requests[1].json as { idempotencyKey: string }).idempotencyKey).toBe(KEYED_BODY.idempotencyKey);
		expect(storedCount).toBe(1);
	});

	it("exhausts the timeout budget after two attempts", async () => {
		const srv = await server(() => {});
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 50 }));
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "timeout",
				errorKind: "timeout",
				uncertain: true,
				timeoutAttempts: 2,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(2);
	});

	it("does not replay a timeout when the body has no idempotency key", async () => {
		const srv = await server(() => {});
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 50 }));
		const outcome = await client.send("/parse", UNKEYED_BODY);

		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "timeout",
				errorKind: "timeout",
				uncertain: true,
				timeoutAttempts: 1,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(1);
		expect(srv.requests[0].json).toEqual(UNKEYED_BODY);
	});

	it("retries HTTP 5xx once with a key and succeeds", async () => {
		const srv = await server((_request, response, context) => {
			if (context.requestIndex === 1) {
				sendJson(response, 503, { error: { code: 5000, message: "unavailable" } });
				return;
			}
			sendJson(response, 200, makeParsePayload());
		});
		const client = createDiagnosticClient(makeConfig(srv.url));
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(outcome.kind).toBe("ok");
		if (outcome.kind === "ok") {
			expect(outcome.service).toEqual({
				status: "ok",
				errorKind: "none",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(2);
	});

	it("does not retry HTTP 5xx without an idempotency key", async () => {
		const srv = await server((_request, response) => sendJson(response, 500, { error: { code: 5000, message: "boom" } }));
		const client = createDiagnosticClient(makeConfig(srv.url));
		const outcome = await client.send("/parse", UNKEYED_BODY);

		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "error",
				errorKind: "contract",
				uncertain: true,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(1);
	});

	it("exhausts the HTTP 5xx budget with a key", async () => {
		const srv = await server((_request, response) => sendJson(response, 502, { error: { code: 5000, message: "bad gateway" } }));
		const client = createDiagnosticClient(makeConfig(srv.url));
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "error",
				errorKind: "contract",
				uncertain: true,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(srv.requests).toHaveLength(2);
	});

	it("retries connection refused once and maps exhaustion to error/conn_refused", async () => {
		const baseUrl = await findClosedPortBaseUrl();
		const calls: string[] = [];
		const fetchImpl: typeof fetch = (input, init) => {
			calls.push(String(input));
			return fetch(input, init);
		};
		const client = createDiagnosticClient(makeConfig(baseUrl, { timeoutMs: 500 }), { fetchImpl });
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(calls).toHaveLength(2);
		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "error",
				errorKind: "conn_refused",
				uncertain: true,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
	});

	it("retries connection refused and succeeds when the second attempt reaches the service", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		let attempts = 0;
		const fetchImpl: typeof fetch = (input, init) => {
			attempts += 1;
			if (attempts === 1) return Promise.reject(connRefusedError());
			return fetch(input, init);
		};
		const client = createDiagnosticClient(makeConfig(srv.url), { fetchImpl });
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(attempts).toBe(2);
		expect(outcome.kind).toBe("ok");
		if (outcome.kind === "ok") {
			expect(outcome.service.timeoutAttempts).toBe(0);
			expect(outcome.service.circuitState).toBe("closed");
		}
	});

	it("does not retry an external abort", async () => {
		let markArrived: () => void = () => {};
		const arrived = new Promise<void>((resolve) => {
			markArrived = resolve;
		});
		const srv = await server(() => {
			markArrived();
		});
		const controller = new AbortController();
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 5000 }));
		const pending = client.send("/parse", KEYED_BODY, { signal: controller.signal });
		await arrived;
		controller.abort();
		const outcome = await pending;

		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service).toEqual({
				status: "error",
				errorKind: "contract",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
			expect(outcome.message.toLowerCase()).toContain("abort");
		}
		expect(srv.requests).toHaveLength(1);
	});

	it("maps invalid JSON to error/invalid_json and schema mismatches to error/contract without retry", async () => {
		const invalidJson = await server((_request, response) => {
			response.statusCode = 200;
			response.setHeader("content-type", "application/json");
			response.end("not-json");
		});
		const clientA = createDiagnosticClient(makeConfig(invalidJson.url));
		const outcomeA = await clientA.send("/parse", KEYED_BODY);
		expect(outcomeA.kind).toBe("failed");
		if (outcomeA.kind === "failed") {
			expect(outcomeA.service).toEqual({
				status: "error",
				errorKind: "invalid_json",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(invalidJson.requests).toHaveLength(1);

		const badShape = await server((_request, response) =>
			sendJson(response, 200, {
				schemaVersion: 1,
				found: true,
				source: "app.log",
				evidenceRefs: [{ kind: "log", source: "app.log", locator: { line: 0 }, snippetHash: "short", excerpt: "x" }],
				anomalies: [],
			}),
		);
		const clientB = createDiagnosticClient(makeConfig(badShape.url));
		const outcomeB = await clientB.send("/parse", KEYED_BODY);
		expect(outcomeB.kind).toBe("failed");
		if (outcomeB.kind === "failed") {
			expect(outcomeB.service).toEqual({
				status: "error",
				errorKind: "contract",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(badShape.requests).toHaveLength(1);
	});

	it("retries connection refused once without an idempotency key", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		let attempts = 0;
		const fetchImpl: typeof fetch = (input, init) => {
			attempts += 1;
			if (attempts === 1) return Promise.reject(connRefusedError());
			return fetch(input, init);
		};
		const client = createDiagnosticClient(makeConfig(srv.url), { fetchImpl });
		const outcome = await client.send("/parse", UNKEYED_BODY);

		expect(attempts).toBe(2);
		expect(outcome.kind).toBe("ok");
	});

	it("does not retry a socket reset without an idempotency key and counts it toward the breaker", async () => {
		let attempts = 0;
		const fetchImpl: typeof fetch = () => {
			attempts += 1;
			return Promise.reject(socketResetError("EPIPE"));
		};
		const client = createDiagnosticClient(
			makeConfig("http://127.0.0.1:1", {
				circuit: { failureThreshold: 2, failureWindowMs: 60000, openMs: 30000 },
			}),
			{ fetchImpl, now: () => 1000 },
		);
		const first = await client.send("/parse", UNKEYED_BODY);
		expect(attempts).toBe(1);
		expect(first.kind).toBe("failed");
		if (first.kind === "failed") {
			expect(first.service).toEqual({
				status: "error",
				errorKind: "conn_refused",
				uncertain: true,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
		expect(client.circuitState()).toBe("closed");
		const second = await client.send("/parse", UNKEYED_BODY);
		expect(attempts).toBe(2);
		expect(second.kind).toBe("failed");
		if (second.kind === "failed") expect(second.service.circuitState).toBe("open");
		expect(client.circuitState()).toBe("open");
	});

	it("retries a socket reset once with an idempotency key and maps exhaustion to error/conn_refused", async () => {
		const srv = await server((_request, response) => sendJson(response, 200, makeParsePayload()));
		let attempts = 0;
		const fetchImpl: typeof fetch = (input, init) => {
			attempts += 1;
			if (attempts === 1) return Promise.reject(socketResetError("ECONNRESET"));
			return fetch(input, init);
		};
		const client = createDiagnosticClient(makeConfig(srv.url), { fetchImpl });
		const outcome = await client.send("/parse", KEYED_BODY);
		expect(attempts).toBe(2);
		expect(outcome.kind).toBe("ok");

		let exhaustedAttempts = 0;
		const exhaustedFetch: typeof fetch = () => {
			exhaustedAttempts += 1;
			return Promise.reject(socketResetError("ECONNRESET"));
		};
		const exhaustedClient = createDiagnosticClient(makeConfig("http://127.0.0.1:1", { timeoutMs: 500 }), {
			fetchImpl: exhaustedFetch,
		});
		const exhausted = await exhaustedClient.send("/parse", KEYED_BODY);
		expect(exhaustedAttempts).toBe(2);
		expect(exhausted.kind).toBe("failed");
		if (exhausted.kind === "failed") {
			expect(exhausted.service).toEqual({
				status: "error",
				errorKind: "conn_refused",
				uncertain: true,
				timeoutAttempts: 0,
				circuitState: "closed",
			});
		}
	});

	it("creates a fresh timeout signal for each attempt", async () => {
		const srv = await server(() => {});
		const observed: Array<{ signal: AbortSignal | undefined; abortedAtCall: boolean }> = [];
		const fetchImpl: typeof fetch = (input, init) => {
			const signal = init?.signal ?? undefined;
			observed.push({ signal, abortedAtCall: signal?.aborted ?? false });
			return fetch(input, init);
		};
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 50 }), { fetchImpl });
		const outcome = await client.send("/parse", KEYED_BODY);

		expect(observed).toHaveLength(2);
		expect(observed[0].signal).toBeDefined();
		expect(observed[1].signal).toBeDefined();
		expect(observed[0].signal).not.toBe(observed[1].signal);
		expect(observed[0].abortedAtCall).toBe(false);
		expect(observed[1].abortedAtCall).toBe(false);
		expect(observed[0].signal?.aborted).toBe(true);
		expect(observed[1].signal?.aborted).toBe(true);
		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service.status).toBe("timeout");
			expect(outcome.service.timeoutAttempts).toBe(2);
		}
	});

	it("disables retries when retryEnabled is false and caps retries at one attempt", async () => {
		const srv = await server(() => {});
		const disabled = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 50, retryEnabled: false }));
		const outcome = await disabled.send("/parse", KEYED_BODY);
		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service.status).toBe("timeout");
			expect(outcome.service.timeoutAttempts).toBe(1);
			expect(outcome.service.uncertain).toBe(true);
		}
		expect(srv.requests).toHaveLength(1);

		const capped = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 50, maxRetries: 5 }));
		const cappedOutcome = await capped.send("/parse", KEYED_BODY);
		expect(cappedOutcome.kind).toBe("failed");
		expect(srv.requests).toHaveLength(3);
	});
});

describe("diagnostic circuit breaker", () => {
	it("opens after threshold consecutive failed calls, rejects locally, and closes after a half-open success", async () => {
		let now = 1000;
		let healthy = false;
		const srv = await server((_request, response) => {
			if (healthy) {
				sendJson(response, 200, makeParsePayload());
				return;
			}
			sendJson(response, 503, { error: { code: 5000, message: "unavailable" } });
		});
		const client = createDiagnosticClient(makeConfig(srv.url), { now: () => now });

		for (let call = 1; call <= 3; call += 1) {
			const outcome = await client.send("/parse", KEYED_BODY);
			expect(outcome.kind, `call ${call}`).toBe("failed");
			if (outcome.kind === "failed") {
				expect(outcome.service.status, `call ${call}`).toBe("error");
				expect(outcome.service.errorKind, `call ${call}`).toBe("contract");
				expect(outcome.service.circuitState, `call ${call}`).toBe(call === 3 ? "open" : "closed");
			}
			expect(client.circuitState(), `call ${call}`).toBe(call === 3 ? "open" : "closed");
		}
		expect(srv.requests).toHaveLength(6);

		const rejected = await client.send("/parse", KEYED_BODY);
		expect(rejected.kind).toBe("failed");
		if (rejected.kind === "failed") {
			expect(rejected.service).toEqual({
				status: "circuit_open",
				errorKind: "none",
				uncertain: false,
				timeoutAttempts: 0,
				circuitState: "open",
			});
		}
		expect(srv.requests).toHaveLength(6);

		now += 30000;
		healthy = true;
		const probe = await client.send("/parse", KEYED_BODY);
		expect(probe.kind).toBe("ok");
		if (probe.kind === "ok") {
			expect(probe.service.circuitState).toBe("closed");
		}
		expect(client.circuitState()).toBe("closed");
		expect(srv.requests).toHaveLength(7);

		const afterClose = await client.send("/parse", KEYED_BODY);
		expect(afterClose.kind).toBe("ok");
		expect(srv.requests).toHaveLength(8);
	});

	it("reopens when the half-open probe fails and rejects subsequent calls locally", async () => {
		let now = 0;
		const srv = await server((_request, response) =>
			sendJson(response, 503, { error: { code: 5000, message: "unavailable" } }),
		);
		const client = createDiagnosticClient(
			makeConfig(srv.url, { circuit: { failureThreshold: 1, failureWindowMs: 60000, openMs: 30000 } }),
			{ now: () => now },
		);

		const first = await client.send("/parse", KEYED_BODY);
		expect(first.kind).toBe("failed");
		if (first.kind === "failed") expect(first.service.circuitState).toBe("open");
		expect(srv.requests).toHaveLength(2);

		const rejected = await client.send("/parse", KEYED_BODY);
		expect(rejected.kind).toBe("failed");
		if (rejected.kind === "failed") expect(rejected.service.status).toBe("circuit_open");
		expect(srv.requests).toHaveLength(2);

		now += 30000;
		const probe = await client.send("/parse", KEYED_BODY);
		expect(probe.kind).toBe("failed");
		if (probe.kind === "failed") {
			expect(probe.service.status).toBe("error");
			expect(probe.service.circuitState).toBe("open");
		}
		expect(client.circuitState()).toBe("open");
		expect(srv.requests).toHaveLength(4);

		const rejectedAgain = await client.send("/parse", KEYED_BODY);
		expect(rejectedAgain.kind).toBe("failed");
		if (rejectedAgain.kind === "failed") expect(rejectedAgain.service.status).toBe("circuit_open");
		expect(srv.requests).toHaveLength(4);
	});

	it("does not count auth or param errors toward the breaker", async () => {
		let mode: "401" | "503" = "401";
		const srv = await server((_request, response) => {
			if (mode === "401") {
				sendJson(response, 401, { error: { code: 4003, message: "invalid caseToken" } });
				return;
			}
			sendJson(response, 503, { error: { code: 5000, message: "unavailable" } });
		});
		const client = createDiagnosticClient(makeConfig(srv.url), { now: () => 1000 });

		for (let call = 0; call < 4; call += 1) {
			const outcome = await client.send("/parse", KEYED_BODY);
			if (outcome.kind === "failed") {
				expect(outcome.service.errorKind).toBe("auth");
				expect(outcome.service.circuitState).toBe("closed");
			}
			expect(client.circuitState()).toBe("closed");
		}
		expect(srv.requests).toHaveLength(4);

		mode = "503";
		for (let call = 1; call <= 3; call += 1) {
			const outcome = await client.send("/parse", KEYED_BODY);
			expect(outcome.kind).toBe("failed");
			if (outcome.kind === "failed") {
				expect(outcome.service.errorKind).toBe("contract");
				expect(outcome.service.circuitState).toBe(call === 3 ? "open" : "closed");
			}
		}
		expect(client.circuitState()).toBe("open");
	});

	it("a single call with two attempts cannot open a threshold-3 breaker", async () => {
		const srv = await server(() => {});
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 50 }));
		const outcome = await client.send("/parse", KEYED_BODY);
		expect(outcome.kind).toBe("failed");
		if (outcome.kind === "failed") {
			expect(outcome.service.status).toBe("timeout");
			expect(outcome.service.circuitState).toBe("closed");
		}
		expect(client.circuitState()).toBe("closed");
		expect(srv.requests).toHaveLength(2);
	});

	it("keeps failure counts across neutral HTTP/auth errors in the closed state", async () => {
		let now = 0;
		let mode: "hang" | "401" = "hang";
		const srv = await server((_request, response) => {
			if (mode === "401") sendJson(response, 401, { error: { code: 4003, message: "invalid caseToken" } });
		});
		const client = createDiagnosticClient(makeConfig(srv.url, { timeoutMs: 30 }), { now: () => now });

		const first = await client.send("/parse", KEYED_BODY);
		expect(first.kind).toBe("failed");
		if (first.kind === "failed") {
			expect(first.service.status).toBe("timeout");
			expect(first.service.circuitState).toBe("closed");
		}
		mode = "401";
		const neutral = await client.send("/parse", KEYED_BODY);
		expect(neutral.kind).toBe("failed");
		if (neutral.kind === "failed") {
			expect(neutral.service.errorKind).toBe("auth");
			expect(neutral.service.circuitState).toBe("closed");
		}
		expect(client.circuitState()).toBe("closed");
		mode = "hang";
		const secondTimeout = await client.send("/parse", KEYED_BODY);
		expect(secondTimeout.kind).toBe("failed");
		if (secondTimeout.kind === "failed") expect(secondTimeout.service.circuitState).toBe("closed");
		const thirdTimeout = await client.send("/parse", KEYED_BODY);
		expect(thirdTimeout.kind).toBe("failed");
		if (thirdTimeout.kind === "failed") {
			expect(thirdTimeout.service.status).toBe("timeout");
			expect(thirdTimeout.service.circuitState).toBe("open");
		}
		expect(client.circuitState()).toBe("open");
	});

	it("keeps the breaker half-open after neutral probe results and closes on a later successful probe", async () => {
		let now = 0;
		let mode: "503" | "401" | "bad_shape" | "ok" = "503";
		const srv = await server((_request, response) => {
			if (mode === "503") {
				sendJson(response, 503, { error: { code: 5000, message: "unavailable" } });
				return;
			}
			if (mode === "401") {
				sendJson(response, 401, { error: { code: 4003, message: "invalid caseToken" } });
				return;
			}
			if (mode === "bad_shape") {
				sendJson(response, 200, { schemaVersion: 1, found: true, source: "app.log", anomalies: [], evidenceRefs: [] });
				return;
			}
			sendJson(response, 200, makeParsePayload());
		});
		const client = createDiagnosticClient(
			makeConfig(srv.url, { circuit: { failureThreshold: 1, failureWindowMs: 60000, openMs: 30000 } }),
			{ now: () => now },
		);

		const trip = await client.send("/parse", KEYED_BODY);
		expect(trip.kind).toBe("failed");
		if (trip.kind === "failed") expect(trip.service.circuitState).toBe("open");

		now += 30000;
		mode = "401";
		const authProbe = await client.send("/parse", KEYED_BODY);
		expect(authProbe.kind).toBe("failed");
		if (authProbe.kind === "failed") {
			expect(authProbe.service.errorKind).toBe("auth");
			expect(authProbe.service.circuitState).toBe("half_open");
		}
		expect(client.circuitState()).toBe("half_open");

		mode = "bad_shape";
		const schemaProbe = await client.send("/parse", KEYED_BODY);
		expect(schemaProbe.kind).toBe("failed");
		if (schemaProbe.kind === "failed") {
			expect(schemaProbe.service.errorKind).toBe("contract");
			expect(schemaProbe.service.circuitState).toBe("half_open");
		}
		expect(client.circuitState()).toBe("half_open");

		mode = "ok";
		const successProbe = await client.send("/parse", KEYED_BODY);
		expect(successProbe.kind).toBe("ok");
		if (successProbe.kind === "ok") expect(successProbe.service.circuitState).toBe("closed");
		expect(client.circuitState()).toBe("closed");
		expect(srv.requests).toHaveLength(5);
	});

	it("does not count invalid JSON or schema mismatches toward the breaker", async () => {
		let mode: "invalid_json" | "bad_shape" = "invalid_json";
		const srv = await server((_request, response) => {
			if (mode === "invalid_json") {
				response.statusCode = 200;
				response.setHeader("content-type", "application/json");
				response.end("not-json");
				return;
			}
			sendJson(response, 200, { schemaVersion: 1, found: true, source: "app.log", anomalies: [], evidenceRefs: [] });
		});
		const client = createDiagnosticClient(
			makeConfig(srv.url, { circuit: { failureThreshold: 2, failureWindowMs: 60000, openMs: 30000 } }),
			{ now: () => 1000 },
		);
		for (const nextMode of ["invalid_json", "bad_shape", "invalid_json", "bad_shape"] as const) {
			mode = nextMode;
			const outcome = await client.send("/parse", KEYED_BODY);
			expect(outcome.kind).toBe("failed");
			if (outcome.kind === "failed") expect(outcome.service.circuitState).toBe("closed");
		}
		expect(client.circuitState()).toBe("closed");
		expect(srv.requests).toHaveLength(4);
	});

	it("drops failures older than failureWindowMs", async () => {
		let now = 0;
		const srv = await server((_request, response) =>
			sendJson(response, 503, { error: { code: 5000, message: "unavailable" } }),
		);
		const client = createDiagnosticClient(
			makeConfig(srv.url, {
				circuit: { failureThreshold: 3, failureWindowMs: 1000, openMs: 30000 },
			}),
			{ now: () => now },
		);

		const states: string[] = [];
		for (const timestamp of [0, 2000, 2500, 3000]) {
			now = timestamp;
			const outcome = await client.send("/parse", KEYED_BODY);
			if (outcome.kind === "failed") states.push(outcome.service.circuitState);
		}
		expect(states).toEqual(["closed", "closed", "closed", "open"]);
	});

	it("stays closed and sends HTTP when the breaker is disabled", async () => {
		const srv = await server((_request, response) =>
			sendJson(response, 503, { error: { code: 5000, message: "unavailable" } }),
		);
		const client = createDiagnosticClient(
			makeConfig(srv.url, {
				circuitBreakerEnabled: false,
				circuit: { failureThreshold: 1, failureWindowMs: 60000, openMs: 30000 },
			}),
		);

		for (let call = 0; call < 3; call += 1) {
			const outcome = await client.send("/parse", KEYED_BODY);
			expect(outcome.kind).toBe("failed");
			if (outcome.kind === "failed") {
				expect(outcome.service.status).toBe("error");
				expect(outcome.service.circuitState).toBe("closed");
			}
		}
		expect(client.circuitState()).toBe("closed");
		expect(srv.requests).toHaveLength(6);
	});
});
