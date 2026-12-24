/** Root containment, symlink resolution, and sensitive-file checks for P1. */

import { lstatSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { PolicyReasonCode } from "../types.ts";

export interface PathResolution {
	operand: string;
	/** Lexical absolute path resolved against the working directory. */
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
	checkReadPath(operand: string, baseDir: string): ReadPathCheck;
	checkWritePath(operand: string, baseDir: string): WritePathCheck;
}

interface ResolvedRealPath {
	realPath: string;
	exists: boolean;
	isSymlink: boolean;
	isFile: boolean;
	isDirectory: boolean;
}

type ResolveOutcome = { ok: true; value: ResolvedRealPath } | { ok: false };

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

function comparePath(value: string): string {
	const normalized = resolve(value);
	return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

/** True when candidate is equal to or below root (lexical containment on resolved paths). */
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

function resolveRealPath(absolute: string): ResolveOutcome {
	const suffix: string[] = [];
	let current = absolute;
	while (true) {
		let entryStat: ReturnType<typeof lstatSync> | undefined;
		try {
			entryStat = lstatSync(current);
		} catch (error) {
			const code = nodeErrorCode(error);
			if (code !== "ENOENT" && code !== "ENOTDIR") return { ok: false };
			const parent = dirname(current);
			if (parent === current) return { ok: false };
			suffix.unshift(basename(current));
			current = parent;
			continue;
		}
		let resolvedCurrent: string;
		try {
			resolvedCurrent = realpathSync(current);
		} catch {
			// Dangling symlink (or permission failure): fail closed rather than guessing its target.
			return { ok: false };
		}
		if (suffix.length === 0) {
			let targetStat: ReturnType<typeof statSync>;
			try {
				targetStat = statSync(resolvedCurrent);
			} catch {
				return { ok: false };
			}
			return {
				ok: true,
				value: {
					realPath: resolvedCurrent,
					exists: true,
					isSymlink: entryStat.isSymbolicLink(),
					isFile: targetStat.isFile(),
					isDirectory: targetStat.isDirectory(),
				},
			};
		}
		return {
			ok: true,
			value: {
				realPath: join(resolvedCurrent, ...suffix),
				exists: false,
				isSymlink: false,
				isFile: false,
				isDirectory: false,
			},
		};
	}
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

function hasSensitiveSegment(pathValue: string): boolean {
	const segments = pathValue.replace(/\\/g, "/").split("/");
	return segments.some((segment) => {
		const lower = segment.toLowerCase();
		if (lower === ".ssh") return true;
		return SENSITIVE_BASENAMES.some((pattern) => pattern.test(segment));
	});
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

/** Create a path policy over the two disjoint roots. */
export function createRootPolicy(options: RootPolicyOptions): RootPolicy {
	const allowedReadRoot = normalizeAnswerRoot(options.allowedReadRoot);
	const allowedWriteScratchRoot = normalizeAnswerRoot(options.allowedWriteScratchRoot);
	const answerRoots = (options.answerRoots ?? []).map(normalizeAnswerRoot);

	const resolveOperand = (operand: string, baseDir: string): PathResolution | undefined => {
		if (operand.length === 0 || operand.includes("\0") || isDriveRelative(operand)) return undefined;
		const absolute = resolve(baseDir, operand);
		const outcome = resolveRealPath(absolute);
		if (!outcome.ok) return undefined;
		const { value } = outcome;
		return {
			operand,
			absolute,
			realPath: value.realPath,
			exists: value.exists,
			isSymlink: value.isSymlink,
			isFile: value.isFile,
			isDirectory: value.isDirectory,
			insideReadRoot: isPathInside(allowedReadRoot, value.realPath),
			insideWriteScratchRoot: isPathInside(allowedWriteScratchRoot, value.realPath),
		};
	};

	const checkReadPath = (operand: string, baseDir: string): ReadPathCheck => {
		if (isFileUrl(operand)) return invalidRead("unclassified", "L4: high-risk or unclassified");
		if (isProcEnvironOperand(operand)) return invalidRead("high_risk", "L4: high-risk or unclassified");
		if (operand.length === 0 || operand.includes("\0") || isDriveRelative(operand)) {
			return invalidRead("unclassified", "L4: high-risk or unclassified");
		}
		const resolution = resolveOperand(operand, baseDir);
		if (!resolution) return invalidRead("read_outside_root", "L4: read outside allowedReadRoot");

		const sensitive = checkSensitive(resolution.absolute, resolution.realPath, answerRoots);
		if (sensitive) return sensitive;
		if (!resolution.insideReadRoot) {
			return invalidRead("read_outside_root", "L4: read outside allowedReadRoot");
		}
		return { ok: true, resolution };
	};

	const checkWritePath = (operand: string, baseDir: string): WritePathCheck => {
		const failure = invalidRead("write_outside_scratch", "L4: write outside allowedWriteScratchRoot");
		if (isFileUrl(operand) || isProcEnvironOperand(operand)) return failure;
		if (operand.length === 0 || operand.includes("\0") || isDriveRelative(operand)) return failure;
		const resolution = resolveOperand(operand, baseDir);
		if (!resolution) return failure;
		if (resolution.isSymlink || resolution.isDirectory) return failure;
		if (resolution.exists && !resolution.isFile) return failure;
		if (!resolution.insideWriteScratchRoot) return failure;
		return { ok: true, resolution };
	};

	return { allowedReadRoot, allowedWriteScratchRoot, checkReadPath, checkWritePath };
}
