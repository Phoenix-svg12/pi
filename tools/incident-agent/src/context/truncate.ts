/** P7 tool-output truncation: line/byte caps with head, hit, tail retention and an explicit marker. */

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
	const hits: string[] = [];
	const middleEnd = lines.length - tailQuota;
	for (let index = headQuota; index < middleEnd && hits.length < hitBudget; index += 1) {
		if (ANOMALY_HIT_PATTERN.test(lines[index])) hits.push(lines[index]);
	}
	return [...head, ...hits, ...tail];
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

/**
 * Truncate model-visible text when it exceeds maxLines or maxBytes.
 * `shownLines` in the marker is the total returned line count including the marker line itself.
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
