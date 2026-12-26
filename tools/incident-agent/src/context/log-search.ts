/** P7 log_search tool: streaming root-checked line search with 100-hit cap, total hits, and offset pagination; plus grep limit clamping. */

import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { relative } from "node:path";
import { createInterface } from "node:readline";
import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { createRootPolicy } from "../policy/paths.ts";
import type { EvidenceRef, IncidentConfig } from "../types.ts";

export interface LogSearchHit {
	line: number;
	text: string;
}

export interface LogSearchDetails {
	schemaVersion: 1;
	source: string;
	pattern: string;
	totalHits: number;
	offset: number;
	hits: LogSearchHit[];
	nextOffset: number | null;
	truncated: boolean;
	evidenceRefs: EvidenceRef[];
}

export interface LogSearchRuntime {
	config: IncidentConfig;
}

export interface LogSearchOptions {
	getRuntime: () => LogSearchRuntime | undefined;
}

export type GrepLimitOutcome = "unset" | "kept" | "clamped" | "invalid";

export interface GrepLimitClampResult {
	changed: boolean;
	limit: number;
	outcome: GrepLimitOutcome;
}

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 100;
const MAX_HIT_TEXT_CHARS = 500;
const MAX_CONTENT_TEXT_CHARS = 120;
const MAX_EXCERPT_CHARS = 80;
const MAX_PATTERN_CHARS = 128;
const MAX_REGEX_INPUT_CHARS = 2000;
const BASELINE_MAX_COLLECTED_HITS = 5000;

const LOG_SEARCH_PARAMETERS = Type.Object(
	{
		path: Type.String({
			description: "Relative path of a case input file inside allowedReadRoot, for example app.log",
			minLength: 1,
		}),
		pattern: Type.String({
			description: "Search pattern (regular expression unless literal is true; max 128 characters)",
			minLength: 1,
		}),
		limit: Type.Optional(
			Type.Integer({
				minimum: 1,
				description: "Maximum hits per page; P7 clamps to at most 100 (default 100)",
			}),
		),
		offset: Type.Optional(
			Type.Integer({ minimum: 0, description: "Zero-based index of the first hit to return (default 0)" }),
		),
		ignoreCase: Type.Optional(Type.Boolean({ description: "Case-insensitive matching (default false)" })),
		literal: Type.Optional(
			Type.Boolean({ description: "Treat pattern as a literal substring instead of a regular expression" }),
		),
	},
	{ additionalProperties: false },
);

function utf8Sha256(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function truncateChars(text: string, maxChars: number): string {
	const chars = Array.from(text);
	if (chars.length <= maxChars) return text;
	if (maxChars <= 1) return chars.slice(0, maxChars).join("");
	return `${chars.slice(0, maxChars - 1).join("")}\u2026`;
}

function normalizeErrorSource(rawPath: string): string {
	return rawPath.replace(/\\/g, "/");
}

function emptyDetails(source: string, pattern: string): LogSearchDetails {
	return {
		schemaVersion: 1,
		source,
		pattern,
		totalHits: 0,
		offset: 0,
		hits: [],
		nextOffset: null,
		truncated: false,
		evidenceRefs: [],
	};
}

function failureResult(
	source: string,
	pattern: string,
	message: string,
): AgentToolResult<LogSearchDetails> {
	return {
		content: [{ type: "text", text: message }],
		details: emptyDetails(source, pattern),
		isError: true,
	};
}

/**
 * Clamp a built-in grep call's limit in place (P7-2). Only `input.limit` is touched.
 * Unset or out-of-range limits become `maxHits`; a positive integer at or below the cap is kept.
 */
export function clampGrepLimit(input: { limit?: unknown }, maxHits: number): GrepLimitClampResult {
	const raw = input.limit;
	if (raw === undefined) {
		input.limit = maxHits;
		return { changed: true, limit: maxHits, outcome: "unset" };
	}
	if (typeof raw === "number" && Number.isInteger(raw) && raw >= 1) {
		if (raw <= maxHits) return { changed: false, limit: raw, outcome: "kept" };
		input.limit = maxHits;
		return { changed: true, limit: maxHits, outcome: "clamped" };
	}
	// Schema-checked args can still carry a non-positive or fractional limit; replace it with the cap
	// so malformed input cannot lift the grep hit limit.
	input.limit = maxHits;
	return { changed: true, limit: maxHits, outcome: "invalid" };
}

/** Register the `log_search` tool; it stays registered and root-checked even when P7_ENABLED=false. */
export function registerLogSearchTool(pi: ExtensionAPI, options: LogSearchOptions): void {
	pi.registerTool({
		name: "log_search",
		label: "Log Search",
		description:
			"Search a case file line by line inside allowedReadRoot with a regex or literal pattern and paginated hits (default and maximum 100 hits when P7 is enabled). Returns matching lines with full lowercase sha256 hashes, total hits, next offset, and verifiable evidence references.",
		parameters: LOG_SEARCH_PARAMETERS,
		async execute(_toolCallId, params, signal) {
			const runtime = options.getRuntime();
			if (runtime === undefined) {
				return failureResult(
					normalizeErrorSource(params.path),
					params.pattern,
					"log_search cannot run because the runtime config is invalid",
				);
			}
			const config = runtime.config;
			const p7Enabled = config.features.P7_ENABLED;
			const errorSource = normalizeErrorSource(params.path);
			if (params.pattern.length > MAX_PATTERN_CHARS) {
				return failureResult(
					errorSource,
					params.pattern,
					`log_search failed: pattern is too long (max ${MAX_PATTERN_CHARS} characters)`,
				);
			}
			const policy = createRootPolicy({
				allowedReadRoot: config.allowedReadRoot,
				allowedWriteScratchRoot: config.allowedWriteScratchRoot,
			});
			const check = policy.checkReadPath(params.path, config.allowedReadRoot);
			if (!check.ok) {
				return failureResult(errorSource, params.pattern, `log_search failed: ${check.reason}`);
			}
			if (!check.resolution.exists || !check.resolution.isFile) {
				return failureResult(errorSource, params.pattern, "log_search failed: file not found or not a regular file");
			}
			const source = relative(config.allowedReadRoot, check.resolution.realPath).replace(/\\/g, "/");
			if (source.length === 0 || source.startsWith("../") || source === "..") {
				return failureResult(errorSource, params.pattern, "log_search failed: path is outside allowedReadRoot");
			}

			let matchesLine: (line: string) => boolean;
			if (params.literal === true) {
				if (params.ignoreCase === true) {
					const needle = params.pattern.toLowerCase();
					matchesLine = (line) => line.toLowerCase().includes(needle);
				} else {
					const needle = params.pattern;
					matchesLine = (line) => line.includes(needle);
				}
			} else {
				let regex: RegExp;
				try {
					regex = new RegExp(params.pattern, params.ignoreCase === true ? "i" : "");
				} catch {
					return failureResult(
						source,
						params.pattern,
						"log_search failed: invalid regular expression; pass literal: true to search as a plain string",
					);
				}
				// Bound regex work per line so a pathological pattern cannot scan unbounded text.
				matchesLine = (line) =>
					regex.test(line.length > MAX_REGEX_INPUT_CHARS ? line.slice(0, MAX_REGEX_INPUT_CHARS) : line);
			}

			// Schema-checked numeric params: non-integer or negative offsets start at 0; invalid limits
			// are clamped into [1, 100] under P7.
			const requestedLimit =
				typeof params.limit === "number" && Number.isInteger(params.limit) ? params.limit : undefined;
			const requestedOffset =
				typeof params.offset === "number" && Number.isInteger(params.offset) ? params.offset : undefined;
			const offset = requestedOffset !== undefined && requestedOffset > 0 ? requestedOffset : 0;
			let limit: number;
			if (p7Enabled) {
				const base = requestedLimit === undefined ? DEFAULT_LIMIT : requestedLimit;
				limit = Math.min(Math.max(base, 1), MAX_LIMIT);
			} else {
				// Baseline (P7_ENABLED=false): no 100-hit cap or pagination metadata requirement. Omitted
				// limits collect up to the safe baseline cap; totalHits still counts the whole file.
				const base = requestedLimit !== undefined && requestedLimit >= 1 ? requestedLimit : BASELINE_MAX_COLLECTED_HITS;
				limit = Math.min(base, BASELINE_MAX_COLLECTED_HITS);
			}

			if (signal?.aborted) {
				return failureResult(source, params.pattern, "log_search cancelled: aborted");
			}
			const page: Array<{ line: number; text: string }> = [];
			let totalHits = 0;
			const stream = createReadStream(check.resolution.realPath, { encoding: "utf8" });
			const reader = createInterface({ input: stream, crlfDelay: Infinity });
			const onAbort = () => {
				reader.close();
				stream.destroy();
			};
			if (signal) signal.addEventListener("abort", onAbort, { once: true });
			try {
				let sourceLine = 0;
				let hitIndex = 0;
				for await (const line of reader) {
					if (signal?.aborted) {
						return failureResult(source, params.pattern, "log_search cancelled: aborted");
					}
					sourceLine += 1;
					if (!matchesLine(line)) continue;
					const currentHitIndex = hitIndex;
					hitIndex += 1;
					totalHits += 1;
					if (currentHitIndex >= offset && page.length < limit) {
						page.push({ line: sourceLine, text: line });
					}
				}
			} catch {
				if (signal?.aborted) {
					return failureResult(source, params.pattern, "log_search cancelled: aborted");
				}
				return failureResult(source, params.pattern, "log_search failed: cannot read source file");
			} finally {
				if (signal) signal.removeEventListener("abort", onAbort);
				reader.close();
				stream.destroy();
			}

			const nextOffset = p7Enabled && offset + limit < totalHits ? offset + limit : null;
			const truncated = nextOffset !== null;

			const hits: LogSearchHit[] = page.map((hit) => ({
				line: hit.line,
				text: truncateChars(hit.text, MAX_HIT_TEXT_CHARS),
			}));
			const evidenceRefs: EvidenceRef[] = page.map((hit) => ({
				kind: "log",
				source,
				locator: { line: hit.line },
				snippetHash: utf8Sha256(hit.text),
				excerpt: truncateChars(hit.text, MAX_EXCERPT_CHARS),
			}));
			const details: LogSearchDetails = {
				schemaVersion: 1,
				source,
				pattern: params.pattern,
				totalHits,
				offset,
				hits,
				nextOffset,
				truncated,
				evidenceRefs,
			};
			const range = page.length === 0 ? "0" : `${offset + 1}-${offset + page.length}`;
			const header = `Found ${totalHits} hits (showing ${range}, offset=${offset}, limit=${limit}, nextOffset=${nextOffset === null ? "null" : nextOffset}, truncated=${truncated}):`;
			const contentLines = [
				header,
				...(p7Enabled
					? []
					: [`note: P7 disabled; baseline collects at most ${BASELINE_MAX_COLLECTED_HITS} hits (totalHits counts all hits)`]),
				...page.map(
					(hit, index) =>
						`L${hit.line} sha256=${evidenceRefs[index].snippetHash} ${truncateChars(hit.text, MAX_CONTENT_TEXT_CHARS)}`,
				),
			];
			return {
				content: [{ type: "text", text: contentLines.join("\n") }],
				details,
				isError: false,
			};
		},
	});
}
