/** Root containment, component-wise real-path resolution, and sensitive-file checks for P1. */

import { type Dirent, lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import type { PolicyReasonCode } from "../types.ts";

export interface PathResolution {
	operand: string;
	/** Lexical absolute path resolved against the working directory (diagnostics only). */
	absolute: string;
	/** Real path of the existing target, or of the deepest existing ancestor plus the remaining segments. */
	realPath: string;
	exists: boolean;
	isSymlink: boolean;
	isFile: boolean;
	isDirectory: boolean;
	insideReadRoot: boolean;
	insideWriteScratchRoot: boolean;
}

export interface PathCheckFailure {
	ok: false;
	reasonCode: PolicyReasonCode;
	reason: string;
}

export interface ReadPathCheckOptions {
	/** "file" requires an existing regular file (default); "dirOrFile" also allows existing directories. */
	expect?: "file" | "dirOrFile";
}

export type ReadPathCheck = { ok: true; resolution: PathResolution } | PathCheckFailure;
export type WritePathCheck = { ok: true; resolution: PathResolution } | PathCheckFailure;

export interface RootPolicyOptions {
	allowedReadRoot: string;
	allowedWriteScratchRoot: string;
	/** Optional evaluator-supplied answer roots; production config never contains them. */
	answerRoots?: readonly string[];
}

export interface RootPolicy {
	readonly allowedReadRoot: string;
	readonly allowedWriteScratchRoot: string;
	checkReadPath(operand: string, baseDir: string, options?: ReadPathCheckOptions): ReadPathCheck;
	checkWritePath(operand: string, baseDir: string): WritePathCheck;
}

export interface GrepDirectoryScanResult {
	ok: boolean;
	reasonCode?: PolicyReasonCode;
	reason?: string;
}

interface ResolvedRealPath {
	realPath: string;
	exists: boolean;
	isSymlink: boolean;
	isFile: boolean;
	isDirectory: boolean;
}

type ResolveOutcome =
	| { ok: true; value: ResolvedRealPath }
	| { ok: false; escapePath?: string };

const SENSITIVE_BASENAMES: RegExp[] = [
	/^\.env$/i,
	/^\.env\..+$/i,
	/^\.envrc$/i,
	/^id_(rsa|dsa|ecdsa|ed25519)(\..*)?$/i,
	/\.(pem|key|p12|pfx|ppk|jks)$/i,
	/^credentials(\..*)?$/i,
	/^\.credentials.*$/i,
	/^\.netrc$/i,
	/^_netrc$/i,
	/^\.npmrc$/i,
	/^\.pypirc$/i,
	/^\.git-credentials$/i,
	/^auth\.json$/i,
	/^secrets?(\..*)?$/i,
	/.*\.secrets?$/i,
];

const ANSWER_DIRECTORY_NAMES = new Set([
	"answers",
	"answer",
	"ground-truth",
	"ground_truth",
	"groundtruth",
	"golden-answers",
	"verification-answers",
]);

// Sensitive tokens checked directly in a model-supplied glob string before any directory scan.
const SENSITIVE_GLOB_SEGMENT_PATTERNS: RegExp[] = [
	/\.env/i,
	/\.(pem|key|p12|pfx|ppk|jks)([^a-z0-9]|$)/i,
	/id_(rsa|dsa|ecdsa|ed25519)/i,
	/credentials/i,
	/\.netrc|_netrc|\.npmrc|\.pypirc|\.git-credentials|auth\.json/i,
	/secrets?/i,
	/\.ssh/i,
];

const GREP_SCAN_MAX_DEPTH = 4;
const GREP_SCAN_MAX_ENTRIES = 2000;
const SAFE_GLOB_RE = /^[A-Za-z0-9._\-/*?]+$/;

function comparePath(value: string): string {
	const normalized = resolve(value);
	return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

/** True when candidate is equal to or below root (normalized containment on resolved paths). */
export function isPathInside(root: string, candidate: string): boolean {
	const rel = relative(comparePath(root), comparePath(candidate));
	if (rel === "") return true;
	if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false;
	return true;
}

/** True when either root contains the other (or they are equal). */
export function pathsOverlap(a: string, b: string): boolean {
	return isPathInside(a, b) || isPathInside(b, a);
}

function nodeErrorCode(error: unknown): string | undefined {
	if (typeof error === "object" && error !== null && "code" in error) {
		const code = error.code;
		if (typeof code === "string") return code;
	}
	return undefined;
}

function splitPathSegments(value: string): string[] {
	return value.split(process.platform === "win32" ? /[\\/]+/ : /\/+/);
}

function normalizeAnswerRoot(value: string): string {
	try {
		return realpathSync(value);
	} catch {
		return resolve(value);
	}
}

function hasAnswerSegment(pathValue: string): boolean {
	const segments = pathValue.replace(/\\/g, "/").split("/");
	return segments.some((segment) => ANSWER_DIRECTORY_NAMES.has(segment.toLowerCase()));
}

function isSensitiveSegment(segment: string): boolean {
	const lower = segment.toLowerCase();
	if (lower === ".ssh") return true;
	return SENSITIVE_BASENAMES.some((pattern) => pattern.test(segment));
}

function hasSensitiveSegment(pathValue: string): boolean {
	return pathValue
		.replace(/\\/g, "/")
		.split("/")
		.some((segment) => segment.length > 0 && isSensitiveSegment(segment));
}

function isFileUrl(operand: string): boolean {
	return /^file:/i.test(operand);
}

function isDriveRelative(operand: string): boolean {
	return /^[A-Za-z]:(?![\\/])/.test(operand);
}

// True for operands that target /proc/<pid>/environ, which exposes inherited secrets on Unix.
export function isProcEnvironOperand(operand: string): boolean {
	const normalized = operand.replace(/\\/g, "/").toLowerCase();
	return /(^|\/)proc\//.test(normalized) && /(^|\/)environ$/.test(normalized);
}

function invalidRead(reasonCode: PolicyReasonCode, reason: string): PathCheckFailure {
	return { ok: false, reasonCode, reason };
}

function checkSensitive(
	absolute: string,
	realPath: string,
	answerRoots: readonly string[],
): PathCheckFailure | undefined {
	const inAnswerRoot = answerRoots.some((root) => isPathInside(root, realPath) || isPathInside(root, absolute));
	if (inAnswerRoot || hasAnswerSegment(absolute) || hasAnswerSegment(realPath)) {
		return invalidRead("answer_path", "L4: answer path blocked");
	}
	if (hasSensitiveSegment(absolute) || hasSensitiveSegment(realPath)) {
		return invalidRead("sensitive_file", "L4: sensitive file blocked");
	}
	return undefined;
}

/**
 * Resolve an operand component by component from the base directory's real path, following links
 * before applying a following `..` (POSIX/Git Bash semantics: `link/../x` goes to the link target's
 * parent, not the link's own parent). Once a component does not exist, the remaining components are
 * joined lexically while still handling `..`. Escaping the allowed root after having entered it
 * fails closed immediately.
 */
function resolveRealPath(baseDir: string, operand: string, allowedRoot: string): ResolveOutcome {
	const absoluteOperand = isAbsolute(operand) || /^[A-Za-z]:[\\/]/.test(operand) || /^[\\/]/.test(operand);
	let current: string;
	let segments: string[];
	try {
		if (absoluteOperand) {
			const parsed = parse(operand);
			current = realpathSync(parsed.root);
			segments = splitPathSegments(operand.slice(parsed.root.length));
		} else {
			current = realpathSync(resolve(baseDir));
			segments = splitPathSegments(operand);
		}
	} catch {
		return { ok: false };
	}
	let enteredRoot = isPathInside(allowedRoot, current);
	if (!absoluteOperand && !enteredRoot) return { ok: false };

	let loose = false;
	let finalIsSymlink = false;
	for (const segment of segments) {
		if (segment.length === 0 || segment === ".") {
			finalIsSymlink = false;
			continue;
		}
		if (segment === "..") {
			current = dirname(current);
			finalIsSymlink = false;
		} else if (!loose) {
			const candidate = join(current, segment);
			let entryStat: ReturnType<typeof lstatSync>;
			try {
				entryStat = lstatSync(candidate);
			} catch (error) {
				const code = nodeErrorCode(error);
				if (code !== "ENOENT" && code !== "ENOTDIR") return { ok: false };
				loose = true;
				current = candidate;
				finalIsSymlink = false;
				if (enteredRoot && !isPathInside(allowedRoot, current)) {
					return { ok: false, escapePath: current };
				}
				enteredRoot = enteredRoot || isPathInside(allowedRoot, current);
				continue;
			}
			try {
				current = realpathSync(candidate);
			} catch {
				// Dangling symlink (or permission failure): fail closed rather than guessing its target.
				return { ok: false };
			}
			finalIsSymlink = entryStat.isSymbolicLink();
		} else {
			current = join(current, segment);
			finalIsSymlink = false;
		}
		if (enteredRoot && !isPathInside(allowedRoot, current)) {
			return { ok: false, escapePath: current };
		}
		if (isPathInside(allowedRoot, current)) enteredRoot = true;
	}

	if (loose) {
		if (enteredRoot && !isPathInside(allowedRoot, current)) {
			return { ok: false, escapePath: current };
		}
		return {
			ok: true,
			value: { realPath: current, exists: false, isSymlink: false, isFile: false, isDirectory: false },
		};
	}
	let targetStat: ReturnType<typeof statSync>;
	try {
		targetStat = statSync(current);
	} catch {
		return { ok: false };
	}
	return {
		ok: true,
		value: {
			realPath: current,
			exists: true,
			isSymlink: finalIsSymlink,
			isFile: targetStat.isFile(),
			isDirectory: targetStat.isDirectory(),
		},
	};
}

/** True when a model-supplied grep glob names a sensitive file or suffix. */
export function isSensitiveGrepGlob(glob: string): boolean {
	if (glob.includes("\0")) return true;
	const normalized = glob.replace(/\\/g, "/");
	return splitPathSegments(normalized).some((segment) => {
		const candidate = segment.startsWith("!") ? segment.slice(1) : segment;
		return SENSITIVE_GLOB_SEGMENT_PATTERNS.some((pattern) => pattern.test(candidate));
	});
}

function globSegmentToRegex(segment: string): string {
	let output = "";
	for (let index = 0; index < segment.length; index += 1) {
		const char = segment[index];
		if (char === "*") {
			if (segment[index + 1] === "*") {
				output += ".*";
				index += 1;
			} else {
				output += "[^/]*";
			}
		} else if (char === "?") {
			output += "[^/]";
		} else if (".+^${}()|[]\\".includes(char)) {
			output += `\\${char}`;
		} else {
			output += char;
		}
	}
	return output;
}

function globToRegExp(glob: string): RegExp {
	const normalized = glob.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
	const segments = normalized.split("/").filter((segment) => segment.length > 0);
	if (segments.length === 1 && !normalized.includes("/")) {
		return new RegExp(`^${globSegmentToRegex(segments[0])}$`);
	}
	const parts: string[] = [];
	for (const segment of segments) {
		if (segment === "**") parts.push("(?:[^/]+/)*");
		else parts.push(`${globSegmentToRegex(segment)}/`);
	}
	let pattern = `^${parts.join("")}`;
	if (pattern.endsWith("/")) pattern = pattern.slice(0, -1);
	return new RegExp(`${pattern}$`);
}

// A glob is safe against a directory's sensitive files only when it is a simple non-negated
// include pattern (no brace/bracket sets or traversal) that matches none of the sensitive paths.
function isSafeGlobAgainstSensitiveFiles(glob: string, sensitiveRelativePaths: readonly string[]): boolean {
	const normalized = glob.trim().replace(/^(?:\.\/)+/, "");
	if (normalized.length === 0) return false;
	if (!SAFE_GLOB_RE.test(normalized)) return false;
	if (normalized.startsWith("!") || normalized.includes("..")) return false;
	if (isAbsolute(normalized) || /^[A-Za-z]:/.test(normalized)) return false;
	const regex = globToRegExp(normalized);
	const matchesAnyPath = !normalized.includes("/");
	for (const sensitive of sensitiveRelativePaths) {
		const target = matchesAnyPath ? sensitive.split("/").pop() ?? sensitive : sensitive;
		if (regex.test(target)) return false;
	}
	return true;
}

/**
 * Bounded scan of a grep target directory for sensitive files. Fails closed when the scan limits
 * are exceeded; when sensitive files exist, only a simple safe glob that matches none of them
 * (for example `app.log` or `*.log`) is allowed.
 */
export function scanGrepDirectoryForSensitiveFiles(
	directory: string,
	glob: string | undefined,
): GrepDirectoryScanResult {
	const sensitivePaths: string[] = [];
	let scannedEntries = 0;
	let limitExceeded = false;
	const queue: Array<{ dir: string; depth: number; rel: string }> = [{ dir: directory, depth: 0, rel: "" }];
	while (queue.length > 0 && !limitExceeded) {
		const current = queue.shift();
		if (current === undefined) break;
		let entries: Dirent[];
		try {
			entries = readdirSync(current.dir, { withFileTypes: true });
		} catch {
			return {
				ok: false,
				reasonCode: "unclassified",
				reason: "L4: cannot inspect grep target directory",
			};
		}
		for (const entry of entries) {
			scannedEntries += 1;
			if (scannedEntries > GREP_SCAN_MAX_ENTRIES) {
				limitExceeded = true;
				break;
			}
			const relPath = current.rel.length > 0 ? `${current.rel}/${entry.name}` : entry.name;
			if (hasSensitiveSegment(relPath)) {
				sensitivePaths.push(relPath);
				continue;
			}
			// ripgrep does not follow symlinks by default; do not descend into linked directories.
			if (entry.isSymbolicLink()) continue;
			if (entry.isDirectory()) {
				if (current.depth + 1 > GREP_SCAN_MAX_DEPTH) {
					limitExceeded = true;
					break;
				}
				queue.push({ dir: join(current.dir, entry.name), depth: current.depth + 1, rel: relPath });
			}
		}
	}
	if (limitExceeded) {
		return {
			ok: false,
			reasonCode: "high_risk",
			reason: "L4: grep directory scan limit exceeded; narrow the path or supply a specific safe glob",
		};
	}
	if (sensitivePaths.length === 0) return { ok: true };
	if (glob !== undefined && isSafeGlobAgainstSensitiveFiles(glob, sensitivePaths)) return { ok: true };
	const sample = sensitivePaths.slice(0, 3).join(", ");
	return {
		ok: false,
		reasonCode: "sensitive_file",
		reason: `L4: grep target directory contains sensitive files (${sample}); supply a glob that matches only safe files`,
	};
}

type OperandResolution =
	| { ok: true; resolution: PathResolution }
	| { ok: false; failure?: PathCheckFailure };

/** Create a path policy over the two disjoint roots. */
export function createRootPolicy(options: RootPolicyOptions): RootPolicy {
	const allowedReadRoot = normalizeAnswerRoot(options.allowedReadRoot);
	const allowedWriteScratchRoot = normalizeAnswerRoot(options.allowedWriteScratchRoot);
	const answerRoots = (options.answerRoots ?? []).map(normalizeAnswerRoot);

	const resolveOperand = (operand: string, baseDir: string, allowedRoot: string): OperandResolution => {
		if (operand.length === 0 || operand.includes("\0") || isDriveRelative(operand)) return { ok: false };
		const absolute = resolve(baseDir, operand);
		const outcome = resolveRealPath(baseDir, operand, allowedRoot);
		if (!outcome.ok) {
			if (outcome.escapePath) {
				const escapeSensitive = checkSensitive(absolute, outcome.escapePath, answerRoots);
				if (escapeSensitive) return { ok: false, failure: escapeSensitive };
			}
			return { ok: false };
		}
		const { value } = outcome;
		return {
			ok: true,
			resolution: {
				operand,
				absolute,
				realPath: value.realPath,
				exists: value.exists,
				isSymlink: value.isSymlink,
				isFile: value.isFile,
				isDirectory: value.isDirectory,
				insideReadRoot: isPathInside(allowedReadRoot, value.realPath),
				insideWriteScratchRoot: isPathInside(allowedWriteScratchRoot, value.realPath),
			},
		};
	};

	const checkReadPath = (
		operand: string,
		baseDir: string,
		options: ReadPathCheckOptions = {},
	): ReadPathCheck => {
		if (isFileUrl(operand)) return invalidRead("unclassified", "L4: high-risk or unclassified");
		if (isProcEnvironOperand(operand)) return invalidRead("high_risk", "L4: high-risk or unclassified");
		if (operand.length === 0 || operand.includes("\0") || isDriveRelative(operand)) {
			return invalidRead("unclassified", "L4: high-risk or unclassified");
		}
		const resolved = resolveOperand(operand, baseDir, allowedReadRoot);
		if (!resolved.ok) {
			return resolved.failure ?? invalidRead("read_outside_root", "L4: read outside allowedReadRoot");
		}
		const resolution = resolved.resolution;

		const sensitive = checkSensitive(resolution.absolute, resolution.realPath, answerRoots);
		if (sensitive) return sensitive;
		if (!resolution.insideReadRoot) {
			return invalidRead("read_outside_root", "L4: read outside allowedReadRoot");
		}
		const expect = options.expect ?? "file";
		if (expect === "file") {
			if (!resolution.exists || !resolution.isFile) {
				return invalidRead("unclassified", "L4: read target must be an existing regular file");
			}
		} else if (!resolution.exists || !(resolution.isFile || resolution.isDirectory)) {
			return invalidRead("unclassified", "L4: read target does not exist");
		}
		return { ok: true, resolution };
	};

	const checkWritePath = (operand: string, baseDir: string): WritePathCheck => {
		const failure = invalidRead("write_outside_scratch", "L4: write outside allowedWriteScratchRoot");
		if (isFileUrl(operand) || isProcEnvironOperand(operand)) return failure;
		if (operand.length === 0 || operand.includes("\0") || isDriveRelative(operand)) return failure;
		const resolved = resolveOperand(operand, baseDir, allowedWriteScratchRoot);
		if (!resolved.ok) return failure;
		const resolution = resolved.resolution;
		if (resolution.isSymlink || resolution.isDirectory) return failure;
		if (resolution.exists && !resolution.isFile) return failure;
		if (!resolution.insideWriteScratchRoot) return failure;
		return { ok: true, resolution };
	};

	return { allowedReadRoot, allowedWriteScratchRoot, checkReadPath, checkWritePath };
}
