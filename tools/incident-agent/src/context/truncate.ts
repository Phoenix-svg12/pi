/** P7 tool-output truncation: structured JSON element truncation plus line/byte caps with head, hit, tail retention. */

import type { ImageContent, JsonValue, TextContent } from "@earendil-works/pi-ai";

export interface TruncationLimits {
	maxLines: number;
	maxBytes: number;
}

export interface TruncationStats {
	originalLines: number;
	shownLines: number;
	originalBytes: number;
	shownBytes: number;
}

export interface TextTruncationResult {
	text: string;
	truncated: boolean;
	stats: TruncationStats;
}

export type ToolResultContentBlock = TextContent | ImageContent;

export interface ToolResultTruncationInput {
	content: readonly ToolResultContentBlock[];
	structuredContent?: JsonValue;
}

export type ToolResultTruncationOutcome =
	| { kind: "unchanged" }
	| {
			kind: "truncated";
			result: { content: ToolResultContentBlock[]; structuredContent?: JsonValue };
			stats: TruncationStats;
	  };

const ANOMALY_HIT_PATTERN = /ERROR|FATAL|Exception|OutOfMemory|OOM|POOL_EXHAUSTED|DOWNSTREAM_TIMEOUT|PANIC/i;
const MAX_HIT_LINES = 10;
const ELLIPSIS = "\u2026";

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cloneJson(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(cloneJson);
	if (isRecord(value)) {
		const copy: Record<string, unknown> = {};
		for (const [key, entry] of Object.entries(value)) copy[key] = cloneJson(entry);
		return copy;
	}
	return value;
}

function utf8ByteLength(text: string): number {
	return Buffer.byteLength(text, "utf8");
}

// Lines split on normalized newlines; a terminating newline does not create a trailing empty line.
function splitLines(text: string): string[] {
	if (text.length === 0) return [];
	const lines = text.split(/\r\n|\n|\r/);
	if (lines[lines.length - 1] === "") lines.pop();
	return lines;
}

/** Cut text to at most maxBytes UTF-8 bytes without splitting a code point; appends an ellipsis when trimmed. */
export function truncateUtf8(text: string, maxBytes: number): string {
	if (maxBytes <= 0) return "";
	if (utf8ByteLength(text) <= maxBytes) return text;
	const ellipsisBytes = utf8ByteLength(ELLIPSIS);
	const target = maxBytes > ellipsisBytes ? maxBytes - ellipsisBytes : maxBytes;
	let output = "";
	let used = 0;
	for (const codePoint of text) {
		const bytes = utf8ByteLength(codePoint);
		if (used + bytes > target) break;
		output += codePoint;
		used += bytes;
	}
	return maxBytes > ellipsisBytes ? output + ELLIPSIS : output;
}

function buildMarker(originalLines: number, shownLines: number): string {
	return `[truncated: original ${originalLines} lines, shown ${shownLines} lines]`;
}

function selectLines(lines: readonly string[], contentBudget: number): string[] {
	if (contentBudget <= 0) return [];
	if (lines.length <= contentBudget) return lines.slice();
	if (contentBudget < 3) {
		const headQuota = Math.ceil(contentBudget / 2);
		const tailQuota = contentBudget - headQuota;
		return [...lines.slice(0, headQuota), ...lines.slice(lines.length - tailQuota)];
	}
	const hitBudget = Math.min(MAX_HIT_LINES, Math.floor(contentBudget / 3));
	const remaining = contentBudget - hitBudget;
	const headQuota = Math.ceil(remaining / 2);
	const tailQuota = remaining - headQuota;
	const head = lines.slice(0, headQuota);
	const tail = tailQuota > 0 ? lines.slice(lines.length - tailQuota) : [];
	const middleStart = headQuota;
	const middleEnd = lines.length - tailQuota;
	const selectedMiddle = new Set<number>();
	for (let index = middleStart; index < middleEnd && selectedMiddle.size < hitBudget; index += 1) {
		if (ANOMALY_HIT_PATTERN.test(lines[index])) selectedMiddle.add(index);
	}
	// Fill unused hit quota with ordinary middle lines so the line budget is actually used.
	for (let index = middleStart; index < middleEnd && selectedMiddle.size < hitBudget; index += 1) {
		if (!selectedMiddle.has(index)) selectedMiddle.add(index);
	}
	const middle = [...selectedMiddle].sort((a, b) => a - b).map((index) => lines[index]);
	return [...head, ...middle, ...tail];
}

function fitLinesToBytes(lines: readonly string[], budget: number): string[] {
	if (budget <= 0) return [];
	let kept = lines.slice();
	// Each remaining line needs at least one byte in the budget unless it is empty; drop tail lines first.
	while (kept.length > 0 && budget < kept.length) {
		kept = kept.slice(0, kept.length - 1);
	}
	if (kept.length === 0) return [];
	const bytes = kept.map(utf8ByteLength);
	let low = 1;
	let high = Math.max(...bytes);
	let best = 1;
	while (low <= high) {
		const mid = Math.floor((low + high) / 2);
		let sum = 0;
		for (const size of bytes) sum += Math.min(size, mid);
		if (sum <= budget) {
			best = mid;
			low = mid + 1;
		} else {
			high = mid - 1;
		}
	}
	return kept.map((line, index) => (bytes[index] <= best ? line : truncateUtf8(line, best)));
}

function buildTruncatedText(lines: readonly string[], limits: TruncationLimits): string {
	const originalLines = lines.length;
	const contentBudget = Math.max(0, limits.maxLines - 1);
	let selected = selectLines(lines, contentBudget);
	for (let attempt = 0; attempt < 4; attempt += 1) {
		const shownLines = selected.length + 1;
		const marker = buildMarker(originalLines, shownLines);
		// Joining selected lines and the marker uses one newline per selected content line.
		const byteBudget = limits.maxBytes - utf8ByteLength(marker) - selected.length;
		const fitted = fitLinesToBytes(selected, byteBudget);
		if (fitted.length !== selected.length) {
			selected = fitted;
			continue;
		}
		const text = [...fitted, marker].join("\n");
		if (utf8ByteLength(text) <= limits.maxBytes) return text;
		// Degenerate fallback (tiny byte limits): the cap search guarantees the bound for sane limits.
		return marker;
	}
	return buildMarker(originalLines, 1);
}

interface StructuredSummary {
	object: Record<string, unknown>;
	prefixLines: string[];
	originalLines: number;
}

interface StructuredLayout {
	header: string;
	marker: string;
	json: string;
	text: string;
	lines: number;
	bytes: number;
}

function isStructuredSummary(value: unknown): value is Record<string, unknown> {
	if (!isRecord(value)) return false;
	return Array.isArray(value.anomalies) || Array.isArray(value.evidenceRefs);
}

function detectStructuredSummary(text: string): StructuredSummary | undefined {
	const trimmed = text.trim();
	if (trimmed.startsWith("{")) {
		try {
			const parsed: unknown = JSON.parse(trimmed);
			if (isStructuredSummary(parsed)) {
				return { object: parsed, prefixLines: [], originalLines: splitLines(text).length };
			}
		} catch {
			// Not a whole-document JSON object; fall through to line detection.
		}
	}
	const lines = splitLines(text);
	for (let index = lines.length - 1; index >= 0; index -= 1) {
		const candidate = lines[index].trim();
		if (!candidate.startsWith("{") || !candidate.endsWith("}")) continue;
		try {
			const parsed: unknown = JSON.parse(candidate);
			if (isStructuredSummary(parsed)) {
				return { object: parsed, prefixLines: lines.slice(0, index), originalLines: lines.length };
			}
		} catch {
			// Skip non-JSON lines and continue scanning upward.
		}
	}
	return undefined;
}

function fitHeader(prefix: string, note: string, budget: number): string | undefined {
	const noteText = `(${note})`;
	const noteBytes = utf8ByteLength(noteText);
	if (budget < noteBytes) return undefined;
	if (prefix.length === 0) {
		const defaultHeader = `Structured output ${noteText}`;
		return utf8ByteLength(defaultHeader) <= budget ? defaultHeader : noteText;
	}
	const full = `${prefix} ${noteText}`;
	if (utf8ByteLength(full) <= budget) return full;
	const prefixBudget = budget - noteBytes - 1;
	if (prefixBudget >= 1) return `${truncateUtf8(prefix, prefixBudget)} ${noteText}`;
	return noteText;
}

function structuredTextBytes(header: string, marker: string, json: string, lineCount: number): number {
	const lines = lineCount === 3 ? [header, marker, json] : [`${header} ${marker}`, json];
	return utf8ByteLength(lines.join("\n"));
}

/**
 * Truncate a structured diagnostic summary at complete array-element boundaries. Top-level
 * `evidenceRefs` are kept first, then complete `anomalies`; every kept element is serialized intact
 * and the JSON line remains parseable. Returns undefined when the text is not a structured summary.
 */
function truncateStructuredText(text: string, limits: TruncationLimits): TextTruncationResult | undefined {
	const summary = detectStructuredSummary(text);
	if (summary === undefined) return undefined;
	const originalBytes = utf8ByteLength(text);
	const totalRefs = Array.isArray(summary.object.evidenceRefs) ? summary.object.evidenceRefs.length : 0;
	const totalAnomalies = Array.isArray(summary.object.anomalies) ? summary.object.anomalies.length : 0;
	const prefix = summary.prefixLines
		.map((line) => line.replace(/\s+/g, " ").trim())
		.filter((line) => line.length > 0)
		.join(" ");
	const originalLines = summary.originalLines;

	const render = (keptRefs: number, keptAnomalies: number, lineCount: 2 | 3, base?: Record<string, unknown>) => {
		const object = base !== undefined ? cloneJson(base) : cloneJson(summary.object);
		if (!isRecord(object)) return undefined;
		if (Array.isArray(object.evidenceRefs)) object.evidenceRefs = object.evidenceRefs.slice(0, keptRefs);
		if (Array.isArray(object.anomalies)) object.anomalies = object.anomalies.slice(0, keptAnomalies);
		const json = JSON.stringify(object);
		const shownLines = lineCount;
		const marker = buildMarker(originalLines, shownLines);
		const note = `truncated: showing ${keptRefs}/${totalRefs} evidenceRefs, ${keptAnomalies}/${totalAnomalies} anomalies`;
		const newlineCount = lineCount - 1;
		const separatorCount = lineCount === 2 ? 1 : 0;
		const markerBytes = utf8ByteLength(marker);
		const headerBudget = limits.maxBytes - markerBytes - utf8ByteLength(json) - newlineCount - separatorCount;
		const header = fitHeader(prefix, note, headerBudget);
		if (header === undefined) return undefined;
		const layout: StructuredLayout = {
			header,
			marker,
			json,
			text: lineCount === 3 ? [header, marker, json].join("\n") : [`${header} ${marker}`, json].join("\n"),
			lines: lineCount,
			bytes: structuredTextBytes(header, marker, json, lineCount),
		};
		if (layout.bytes > limits.maxBytes || layout.lines > limits.maxLines) return undefined;
		return layout;
	};

	let lineCount: 2 | 3;
	if (limits.maxLines >= 3) lineCount = 3;
	else if (limits.maxLines === 2) lineCount = 2;
	else return undefined;
	const fits = (keptRefs: number, keptAnomalies: number): boolean =>
		render(keptRefs, keptAnomalies, lineCount) !== undefined;

	let keptRefs: number;
	let keptAnomalies: number;
	if (fits(totalRefs, totalAnomalies)) {
		keptRefs = totalRefs;
		keptAnomalies = totalAnomalies;
	} else if (fits(totalRefs, 0)) {
		keptRefs = totalRefs;
		let low = 0;
		let high = totalAnomalies;
		while (low < high) {
			const mid = Math.ceil((low + high) / 2);
			if (fits(keptRefs, mid)) low = mid;
			else high = mid - 1;
		}
		keptAnomalies = low;
	} else if (fits(0, 0)) {
		let low = 0;
		let high = totalRefs;
		while (low < high) {
			const mid = Math.ceil((low + high) / 2);
			if (fits(mid, 0)) low = mid;
			else high = mid - 1;
		}
		keptRefs = low;
		keptAnomalies = 0;
		if (totalAnomalies > 0 && fits(keptRefs, 1)) {
			let anomalyLow = 1;
			let anomalyHigh = totalAnomalies;
			while (anomalyLow < anomalyHigh) {
				const mid = Math.ceil((anomalyLow + anomalyHigh) / 2);
				if (fits(keptRefs, mid)) anomalyLow = mid;
				else anomalyHigh = mid - 1;
			}
			keptAnomalies = anomalyLow;
		}
	} else {
		// Extreme byte limits: keep a minimal parseable summary with empty arrays.
		const minimal = {
			schemaVersion: 1,
			truncated: true,
			anomalies: [],
			evidenceRefs: [],
		};
		const fallback = render(0, 0, lineCount, minimal);
		if (fallback === undefined) return undefined;
		return {
			text: fallback.text,
			truncated: true,
			stats: {
				originalLines,
				shownLines: fallback.lines,
				originalBytes,
				shownBytes: fallback.bytes,
			},
		};
	}

	const layout = render(keptRefs, keptAnomalies, lineCount);
	if (layout === undefined) return undefined;
	return {
		text: layout.text,
		truncated: true,
		stats: {
			originalLines,
			shownLines: layout.lines,
			originalBytes,
			shownBytes: layout.bytes,
		},
	};
}

/**
 * Truncate model-visible text when it exceeds maxLines or maxBytes.
 * Structured diagnostic summaries shrink complete array elements and keep parseable JSON; other
 * text keeps head, hit, tail lines with a marker. `shownLines` is the total returned line count.
 */
export function truncateText(text: string, limits: TruncationLimits): TextTruncationResult {
	const lines = splitLines(text);
	const originalLines = lines.length;
	const originalBytes = utf8ByteLength(text);
	if (originalLines <= limits.maxLines && originalBytes <= limits.maxBytes) {
		return {
			text,
			truncated: false,
			stats: { originalLines, shownLines: originalLines, originalBytes, shownBytes: originalBytes },
		};
	}
	const structured = truncateStructuredText(text, limits);
	if (structured !== undefined) return structured;
	const truncated = buildTruncatedText(lines, limits);
	return {
		text: truncated,
		truncated: true,
		stats: {
			originalLines,
			shownLines: splitLines(truncated).length,
			originalBytes,
			shownBytes: utf8ByteLength(truncated),
		},
	};
}

/**
 * Truncate the text blocks of a tool result. Non-text blocks (images) are preserved in order; all text
 * blocks collapse into one truncated text block at the position of the first text block. When the
 * result has structuredContent it is returned unchanged so pi does not drop it with the replacement
 * content. Below thresholds the result is unchanged (callers omit fields so pi keeps the original).
 */
export function truncateToolResult(
	input: ToolResultTruncationInput,
	limits: TruncationLimits,
): ToolResultTruncationOutcome {
	const textBlocks = input.content.filter((block): block is TextContent => block.type === "text");
	if (textBlocks.length === 0) return { kind: "unchanged" };
	const combined = textBlocks.map((block) => block.text).join("\n");
	const truncated = truncateText(combined, limits);
	if (!truncated.truncated) return { kind: "unchanged" };
	const content: ToolResultContentBlock[] = [];
	let inserted = false;
	for (const block of input.content) {
		if (block.type === "text") {
			if (!inserted) {
				content.push({ type: "text", text: truncated.text });
				inserted = true;
			}
			continue;
		}
		content.push(block);
	}
	const result: { content: ToolResultContentBlock[]; structuredContent?: JsonValue } = { content };
	if (input.structuredContent !== undefined) result.structuredContent = input.structuredContent;
	return { kind: "truncated", result, stats: truncated.stats };
}
