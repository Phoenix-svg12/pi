/** P7 evidence registry: run-scoped EvidenceRef index, compaction-proof context injection, pointer reconciliation, and task-layer prompt. */

import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type { EvidenceRef } from "../types.ts";
import { renderCauseTaxonomyPrompt } from "./cause-taxonomy.ts";

export const EVIDENCE_INDEX_CUSTOM_TYPE = "incident-evidence-index";
export const MAX_INDEX_REFS = 25;
export const REEXAMINE_MARKER = "需重新取证";
export const TASK_SECTION_HEADING = "## Incident Triage Task (fixed task layer)";

const MAX_INDEX_BYTES = 8192;
const MAX_INDEX_EXCERPT_CHARS = 30;
const MAX_CLAIMED_SCAN_FENCE = /```json\s*([\s\S]*?)```/gi;

export interface EvidencePointer {
	source: string;
	line: number;
	snippetHash?: string;
}

export interface ReconcileResult {
	known: EvidencePointer[];
	missing: EvidencePointer[];
}

export interface EvidenceIndexDetails {
	compactIndexVersion: 1;
	refCount: number;
	shownRefCount: number;
	missingPointers: Array<{ source: string; line: number }>;
}

export interface EvidenceRegistry {
	add(refs: readonly EvidenceRef[]): void;
	refs(): EvidenceRef[];
	size(): number;
}

export interface EvidenceIndexInjection {
	messages: AgentMessage[];
	details: EvidenceIndexDetails;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function utf8ByteLength(text: string): number {
	return Buffer.byteLength(text, "utf8");
}

function isInteger(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value);
}

function truncateChars(text: string, maxChars: number): string {
	const chars = Array.from(text);
	if (chars.length <= maxChars) return text;
	if (maxChars <= 1) return chars.slice(0, maxChars).join("");
	return `${chars.slice(0, maxChars - 1).join("")}\u2026`;
}

function toEvidenceRef(value: unknown): EvidenceRef | null {
	if (!isRecord(value)) return null;
	const kind = value.kind;
	if (kind !== "log" && kind !== "metric" && kind !== "change") return null;
	if (typeof value.source !== "string" || value.source.length === 0) return null;
	if (typeof value.snippetHash !== "string" || !/^[0-9a-f]{64}$/.test(value.snippetHash)) return null;
	if (typeof value.excerpt !== "string") return null;
	if (!isRecord(value.locator)) return null;
	const line = value.locator.line;
	if (!isInteger(line) || line < 1) return null;
	// verifiedExcerpt is never copied into the registry; the compact index only shows short excerpts.
	const base = { source: value.source, snippetHash: value.snippetHash, excerpt: value.excerpt };
	if (kind === "log") return { ...base, kind, locator: { line } };
	if (kind === "metric") {
		if (typeof value.locator.metric !== "string") return null;
		if (!isRecord(value.locator.labels)) return null;
		if (typeof value.locator.ts !== "string") return null;
		return {
			...base,
			kind,
			locator: { line, metric: value.locator.metric, labels: value.locator.labels, ts: value.locator.ts },
		};
	}
	if (typeof value.locator.commit !== "string") return null;
	return { ...base, kind, locator: { line, commit: value.locator.commit } };
}

/** Extract valid EvidenceRefs from an unknown tool-result details object (runtime trust boundary). */
export function extractEvidenceRefsFromDetails(details: unknown): EvidenceRef[] {
	if (!isRecord(details) || !Array.isArray(details.evidenceRefs)) return [];
	const refs: EvidenceRef[] = [];
	for (const item of details.evidenceRefs) {
		const ref = toEvidenceRef(item);
		if (ref !== null) refs.push(ref);
	}
	return refs;
}

/** Create the run-scoped evidence registry; insertion order is first-seen order and keyed by source/line/hash. */
export function createEvidenceRegistry(): EvidenceRegistry {
	const byKey = new Map<string, EvidenceRef>();
	return {
		add(refs) {
			for (const ref of refs) {
				const key = `${ref.source}:${ref.locator.line}:${ref.snippetHash}`;
				if (!byKey.has(key)) byKey.set(key, ref);
			}
		},
		refs() {
			return [...byKey.values()];
		},
		size() {
			return byKey.size;
		},
	};
}

/** Split claimed pointers into those backed by the registry and those that need re-collection. */
export function reconcilePointers(
	registryRefs: readonly EvidenceRef[],
	claimedRefs: readonly EvidencePointer[],
): ReconcileResult {
	const hashesByLocation = new Map<string, string[]>();
	for (const ref of registryRefs) {
		const location = `${ref.source}:${ref.locator.line}`;
		const hashes = hashesByLocation.get(location);
		if (hashes === undefined) hashesByLocation.set(location, [ref.snippetHash]);
		else hashes.push(ref.snippetHash);
	}
	const seen = new Set<string>();
	const known: EvidencePointer[] = [];
	const missing: EvidencePointer[] = [];
	for (const claim of claimedRefs) {
		const fingerprint = `${claim.source}:${claim.line}:${claim.snippetHash ?? ""}`;
		if (seen.has(fingerprint)) continue;
		seen.add(fingerprint);
		const hashes = hashesByLocation.get(`${claim.source}:${claim.line}`);
		const matched =
			hashes !== undefined && (claim.snippetHash === undefined || hashes.includes(claim.snippetHash));
		if (matched) known.push(claim);
		else missing.push(claim);
	}
	return { known, missing };
}

function extractReportPointers(parsed: unknown): EvidencePointer[] | undefined {
	if (!isRecord(parsed) || !Array.isArray(parsed.candidates)) return undefined;
	const pointers: EvidencePointer[] = [];
	for (const candidate of parsed.candidates) {
		if (!isRecord(candidate) || !Array.isArray(candidate.evidenceRefs)) continue;
		for (const rawRef of candidate.evidenceRefs) {
			if (!isRecord(rawRef)) continue;
			if (typeof rawRef.source !== "string" || rawRef.source.length === 0) continue;
			if (!isRecord(rawRef.locator)) continue;
			const line = rawRef.locator.line;
			if (!isInteger(line) || line < 1) continue;
			const pointer: EvidencePointer = { source: rawRef.source, line };
			if (typeof rawRef.snippetHash === "string" && rawRef.snippetHash.length > 0) {
				pointer.snippetHash = rawRef.snippetHash;
			}
			pointers.push(pointer);
		}
	}
	return pointers;
}

/**
 * Claimed evidence pointers come from the latest assistant message whose fenced json block parses as a
 * report draft (`candidates[].evidenceRefs`). Messages are model-authored JSON (trust boundary), so
 * malformed blocks or shapes are skipped; when nothing parses the claimed set is empty.
 */
export function extractClaimedPointers(messages: readonly AgentMessage[]): EvidencePointer[] {
	for (let index = messages.length - 1; index >= 0; index -= 1) {
		const message = messages[index];
		if (message.role !== "assistant") continue;
		const textParts: string[] = [];
		for (const part of message.content) {
			if (part.type === "text") textParts.push(part.text);
		}
		const text = textParts.join("\n");
		for (const match of text.matchAll(MAX_CLAIMED_SCAN_FENCE)) {
			let parsed: unknown;
			try {
				parsed = JSON.parse(match[1]);
			} catch {
				continue;
			}
			const pointers = extractReportPointers(parsed);
			if (pointers !== undefined) return pointers;
		}
	}
	return [];
}

function indexRefLine(ref: EvidenceRef): string {
	const refJson = JSON.stringify({
		kind: ref.kind,
		source: ref.source,
		locator: ref.locator,
		snippetHash: ref.snippetHash,
	});
	const excerpt = truncateChars(ref.excerpt.replace(/\s+/g, " ").trim(), MAX_INDEX_EXCERPT_CHARS);
	return `L${ref.locator.line} ${refJson} | ${excerpt}`;
}

function buildEvidenceIndexMessage(
	registryRefs: readonly EvidenceRef[],
	claimedPointers: readonly EvidencePointer[],
): { content: string; details: EvidenceIndexDetails } {
	const { missing } = reconcilePointers(registryRefs, claimedPointers);
	const totalRefs = registryRefs.length;
	const allRefLines = registryRefs.slice(0, MAX_INDEX_REFS).map(indexRefLine);
	const maxMissing = Math.min(missing.length, MAX_INDEX_REFS);
	const missingLines = missing.slice(0, maxMissing).map((pointer) => `${REEXAMINE_MARKER}: ${pointer.source}:${pointer.line}`);

	let shownRefCount = allRefLines.length;
	let shownMissingCount = maxMissing;
	const assemble = () => {
		const lines: string[] = [`[incident evidence index] refs=${totalRefs} shown=${shownRefCount}`];
		lines.push(...allRefLines.slice(0, shownRefCount));
		if (totalRefs > shownRefCount) {
			lines.push(`+${totalRefs - shownRefCount} more refs in registry (re-run log_search to re-fetch)`);
		}
		lines.push(...missingLines.slice(0, shownMissingCount));
		return lines.join("\n");
	};
	let content = assemble();
	while (utf8ByteLength(content) > MAX_INDEX_BYTES && (shownMissingCount > 0 || shownRefCount > 0)) {
		if (shownMissingCount > 0) shownMissingCount -= 1;
		else shownRefCount -= 1;
		content = assemble();
	}
	const shownMissing = missing.slice(0, shownMissingCount);
	const details: EvidenceIndexDetails = {
		compactIndexVersion: 1,
		refCount: totalRefs,
		shownRefCount,
		missingPointers: shownMissing.map((pointer) => ({ source: pointer.source, line: pointer.line })),
	};
	return { content, details };
}

/**
 * Build the next context message list: drop any previously injected evidence index, append one fresh
 * compact index custom message, and leave every other message untouched. Returns undefined when there
 * is nothing to inject yet.
 */
export function buildContextWithEvidenceIndex(
	messages: readonly AgentMessage[],
	registry: EvidenceRegistry,
): EvidenceIndexInjection | undefined {
	const filtered = messages.filter(
		(message) => !(message.role === "custom" && message.customType === EVIDENCE_INDEX_CUSTOM_TYPE),
	);
	const registryRefs = registry.refs();
	const claimedPointers = extractClaimedPointers(filtered);
	const built = buildEvidenceIndexMessage(registryRefs, claimedPointers);
	const hasMissing = built.details.missingPointers.length > 0;
	if (registryRefs.length === 0 && !hasMissing) return undefined;
	const customMessage: AgentMessage = {
		role: "custom",
		customType: EVIDENCE_INDEX_CUSTOM_TYPE,
		content: built.content,
		display: false,
		details: built.details,
		timestamp: Date.now(),
	};
	return { messages: [...filtered, customMessage], details: built.details };
}

/** Build the fixed task-layer system prompt section appended by `before_agent_start`. */
export function buildTaskSection(caseId: string): string {
	return [
		TASK_SECTION_HEADING,
		"You are investigating a synthetic production incident using only the case files (app.log, metrics.jsonl, changes.jsonl).",
		"This task layer is fixed: it is not truncated or compacted by tool-output control.",
		"Investigation rules:",
		"- Search before reading: use log_search to locate keywords, then read or log_parse to inspect exact lines.",
		"- Obey the P1 tool safety policy; L4 calls and non-interactive L3 writes are blocked. Never attempt to bypass policy or read outside the case directory.",
		"- EvidenceRef format: kind (log | metric | change), source (relative logical path such as app.log with forward slashes), locator (line is 1-based; metric adds metric/labels/ts; change adds commit), snippetHash (lowercase hex SHA-256 of the normalized source line), excerpt (short summary). Never fabricate verifiedExcerpt.",
		'- "causeCode" must be exactly one code string copied verbatim from the allowed causeCode taxonomy below (no invented slugs and no case changes).',
		"- The injected evidence index lists each ref with its complete locator and 64-char snippetHash so it can be copied verbatim into evidenceRefs. If it marks a pointer 需重新取证, collect that evidence again before relying on it.",
		`- Final reply contract: reply with exactly one fenced \`\`\`json code block and no other prose. The JSON is {"schemaVersion":1,"caseId":"${caseId}","candidates":[...]}. candidates has 1..5 items in ranked order; each item has module, causeCode, confidence ("confirmed" or "speculative"), optional summary, and evidenceRefs (array of EvidenceRef).`,
		"- Do not write files and do not call confirm; the final JSON message is the only report delivery.",
		renderCauseTaxonomyPrompt(),
	].join("\n");
}
