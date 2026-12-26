/** Git Bash tokenizer/parser and L2 command whitelist for P1. */

import type { PolicyClassification, PolicyReasonCode } from "../types.ts";
import { isProcEnvironOperand, type RootPolicy } from "./paths.ts";

export interface ShellPolicyContext {
	roots: RootPolicy;
	cwd: string;
	shellDialect: string;
	shellVerified: boolean;
}

interface ShellToken {
	value: string;
	quoted: boolean;
	hasUnquotedGlob: boolean;
	hasUnquotedTilde: boolean;
}

interface ShellParseSuccess {
	ok: true;
	segments: ShellToken[][];
}

interface ShellParseFailure {
	ok: false;
	reasonCode: PolicyReasonCode;
	reason: string;
}

type ShellParseResult = ShellParseSuccess | ShellParseFailure;
type SegmentDecision = PolicyClassification | undefined;

const HIGH_RISK_REASON = "L4: high-risk or unclassified";
const UNPARSEABLE_REASON = "L4: unparseable shell command";

const HIGH_RISK_COMMANDS = new Set([
	"awk",
	"gawk",
	"mawk",
	"nawk",
	"bash",
	"chgrp",
	"chmod",
	"chown",
	"cmd",
	"confirm",
	"cp",
	"curl",
	"dd",
	"del",
	"deno",
	"env",
	"export",
	"find",
	"fish",
	"git",
	"kill",
	"ln",
	"mkdir",
	"mv",
	"nc",
	"ncat",
	"netcat",
	"node",
	"perl",
	"php",
	"pkill",
	"powershell",
	"printenv",
	"pwsh",
	"python",
	"python3",
	"rm",
	"rmdir",
	"rsync",
	"ruby",
	"scp",
	"set",
	"sh",
	"ssh",
	"su",
	"sudo",
	"tar",
	"taskkill",
	"tee",
	"touch",
	"truncate",
	"unset",
	"unzip",
	"wget",
	"xargs",
	"zip",
	"zsh",
]);

function fail(reasonCode: PolicyReasonCode, reason: string): PolicyClassification {
	return { level: "L4", reasonCode, reason };
}

function parseFailure(reasonCode: PolicyReasonCode, reason: string): ShellParseFailure {
	return { ok: false, reasonCode, reason };
}

function isBoundary(char: string | undefined): boolean {
	return char === undefined || /[\s;|&<>()]/.test(char);
}

function parseShellCommand(command: string): ShellParseResult {
	const source = command.trim();
	if (source.length === 0) return parseFailure("unclassified", UNPARSEABLE_REASON);

	const segments: ShellToken[][] = [];
	let tokens: ShellToken[] = [];
	let value = "";
	let started = false;
	let quoted = false;
	let hasUnquotedGlob = false;
	let hasUnquotedTilde = false;
	let pendingSeparator = false;

	const resetToken = () => {
		value = "";
		started = false;
		quoted = false;
		hasUnquotedGlob = false;
		hasUnquotedTilde = false;
	};
	const pushToken = () => {
		if (!started) return;
		tokens.push({ value, quoted, hasUnquotedGlob, hasUnquotedTilde });
		resetToken();
	};
	const markContent = () => {
		started = true;
		pendingSeparator = false;
	};
	const endSegment = (): ShellParseFailure | undefined => {
		pushToken();
		if (tokens.length === 0) return parseFailure("unclassified", UNPARSEABLE_REASON);
		segments.push(tokens);
		tokens = [];
		pendingSeparator = true;
		return undefined;
	};

	let i = 0;
	while (i < source.length) {
		const ch = source[i];
		if (ch === "'") {
			markContent();
			quoted = true;
			const end = source.indexOf("'", i + 1);
			if (end === -1) return parseFailure("unclassified", UNPARSEABLE_REASON);
			value += source.slice(i + 1, end);
			i = end + 1;
			continue;
		}
		if (ch === '"') {
			markContent();
			quoted = true;
			i += 1;
			let closed = false;
			while (i < source.length) {
				const inner = source[i];
				if (inner === '"') {
					closed = true;
					i += 1;
					break;
				}
				if (inner === "\\") {
					if (i + 1 >= source.length) return parseFailure("unclassified", UNPARSEABLE_REASON);
					const next = source[i + 1];
					if (next === "\n" || next === "\r") {
						i += 2;
						continue;
					}
					if (next === '"' || next === "\\" || next === "$" || next === "`") {
						value += next;
						i += 2;
						continue;
					}
					value += inner;
					i += 1;
					continue;
				}
				if (inner === "$" || inner === "`") {
					return parseFailure("high_risk", "L4: shell substitution/expansion is not allowed");
				}
				value += inner;
				i += 1;
			}
			if (!closed) return parseFailure("unclassified", UNPARSEABLE_REASON);
			continue;
		}
		if (ch === "\\") {
			if (i + 1 >= source.length) return parseFailure("unclassified", UNPARSEABLE_REASON);
			const next = source[i + 1];
			if (next === "\n" || next === "\r") {
				i += 2;
				continue;
			}
			markContent();
			value += next;
			i += 2;
			continue;
		}
		if (ch === "$" || ch === "`") {
			return parseFailure("high_risk", "L4: shell substitution/expansion is not allowed");
		}
		if (ch === " " || ch === "\t" || ch === "\r") {
			pushToken();
			i += 1;
			continue;
		}
		if (ch === "\n") {
			const error = endSegment();
			if (error) return error;
			i += 1;
			continue;
		}
		if (ch === "#" && !started) {
			while (i < source.length && source[i] !== "\n") i += 1;
			continue;
		}
		if (ch === ";") {
			if (source[i + 1] === ";" || source[i + 1] === "&") {
				return parseFailure("unclassified", UNPARSEABLE_REASON);
			}
			const error = endSegment();
			if (error) return error;
			i += 1;
			continue;
		}
		if (ch === "&") {
			if (source[i + 1] === "&") {
				const error = endSegment();
				if (error) return error;
				i += 2;
				continue;
			}
			if (source[i + 1] === ">") {
				return parseFailure("high_risk", "L4: shell redirection is not allowed");
			}
			return parseFailure("high_risk", "L4: background shell commands are not allowed");
		}
		if (ch === "|") {
			if (source[i + 1] === "|") {
				const error = endSegment();
				if (error) return error;
				i += 2;
				continue;
			}
			if (source[i + 1] === "&") {
				return parseFailure("high_risk", "L4: shell redirection is not allowed");
			}
			const error = endSegment();
			if (error) return error;
			i += 1;
			continue;
		}
		if (ch === "(" || ch === ")") {
			return parseFailure("unclassified", UNPARSEABLE_REASON);
		}
		if (ch === "<") {
			return parseFailure("high_risk", "L4: shell redirection is not allowed");
		}
		if (ch === ">") {
			let fileDescriptor: string | undefined;
			if (started && /^[0-9]+$/.test(value)) {
				fileDescriptor = value;
				resetToken();
			} else if (started) {
				pushToken();
			}
			if (fileDescriptor === "2") {
				if (source.startsWith(">&1", i) && isBoundary(source[i + 3])) {
					i += 3;
					continue;
				}
				if (source.startsWith(">/dev/null", i) && isBoundary(source[i + 10])) {
					i += 10;
					continue;
				}
			}
			return parseFailure("high_risk", "L4: shell redirection is not allowed");
		}
		if (ch === "*" || ch === "?" || ch === "[" || ch === "]" || ch === "{" || ch === "}") {
			hasUnquotedGlob = true;
		}
		if (ch === "~" && !started) hasUnquotedTilde = true;
		markContent();
		value += ch;
		i += 1;
	}

	if (started) pushToken();
	if (pendingSeparator || tokens.length > 0) {
		if (pendingSeparator && tokens.length === 0) return parseFailure("unclassified", UNPARSEABLE_REASON);
		if (tokens.length > 0) segments.push(tokens);
	}
	if (segments.length === 0) return parseFailure("unclassified", UNPARSEABLE_REASON);
	return { ok: true, segments };
}

function validateReadOperand(token: ShellToken, context: ShellPolicyContext): SegmentDecision {
	if (token.hasUnquotedGlob || token.hasUnquotedTilde) {
		return fail("high_risk", "L4: shell glob or tilde expansion is not allowed");
	}
	if (token.value.length === 0 || token.value.includes("\0")) {
		return fail("unclassified", HIGH_RISK_REASON);
	}
	if (token.value === "-") {
		return fail("high_risk", "L4: standard input operand is not allowed");
	}
	if (isProcEnvironOperand(token.value)) {
		return fail("high_risk", HIGH_RISK_REASON);
	}
	const check = context.roots.checkReadPath(token.value, context.cwd);
	if (!check.ok) return fail(check.reasonCode, check.reason);
	return undefined;
}

function isOptionToken(token: ShellToken): boolean {
	return token.value.startsWith("-") && token.value !== "-";
}

function disallowedOption(commandName: string): PolicyClassification {
	return fail("high_risk", `L4: option is not allowed for ${commandName}`);
}

function classifyCat(args: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	for (const token of args) {
		if (isOptionToken(token)) {
			if (!/^-[nbsvETAetu]+$/.test(token.value)) return disallowedOption("cat");
			continue;
		}
		const bad = validateReadOperand(token, context);
		if (bad) return bad;
	}
	return undefined;
}

function classifyHeadOrTail(kind: "head" | "tail", args: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	let i = 0;
	while (i < args.length) {
		const token = args[i];
		const value = token.value;
		if (isOptionToken(token)) {
			if (/^-[0-9]+$/.test(value) || /^-[nc][0-9]+$/.test(value) || /^-[qvz]+$/.test(value)) {
				i += 1;
				continue;
			}
			if (value === "-n" || value === "-c") {
				const next = args[i + 1];
				if (!next || !/^[+-]?[0-9]+$/.test(next.value)) return disallowedOption(kind);
				i += 2;
				continue;
			}
			if (/^--(lines|bytes)=[+-]?[0-9]+$/.test(value)) {
				i += 1;
				continue;
			}
			if (value === "--lines" || value === "--bytes") {
				const next = args[i + 1];
				if (!next || !/^[+-]?[0-9]+$/.test(next.value)) return disallowedOption(kind);
				i += 2;
				continue;
			}
			if (value === "--quiet" || value === "--verbose" || value === "--zero-terminated") {
				i += 1;
				continue;
			}
			return disallowedOption(kind);
		}
		const bad = validateReadOperand(token, context);
		if (bad) return bad;
		i += 1;
	}
	return undefined;
}

function classifyWc(args: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	for (const token of args) {
		if (isOptionToken(token)) {
			if (!/^-[clwmL]+$/.test(token.value)) return disallowedOption("wc");
			continue;
		}
		const bad = validateReadOperand(token, context);
		if (bad) return bad;
	}
	return undefined;
}

function isValidCutList(value: string): boolean {
	return /^[0-9]+(-[0-9]*)?(,[0-9]+(-[0-9]*)?)*$/.test(value);
}

function classifyCut(args: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	let i = 0;
	while (i < args.length) {
		const token = args[i];
		const value = token.value;
		if (isOptionToken(token)) {
			if (/^-[bcf]/.test(value)) {
				const attached = value.slice(2);
				if (attached.length > 0) {
					if (!isValidCutList(attached)) return disallowedOption("cut");
					i += 1;
					continue;
				}
				const next = args[i + 1];
				if (!next || !isValidCutList(next.value)) return disallowedOption("cut");
				i += 2;
				continue;
			}
			if (/^-d/.test(value)) {
				const attached = value.slice(2);
				if (attached.length > 0) {
					i += 1;
					continue;
				}
				const next = args[i + 1];
				if (!next || next.value.length === 0) return disallowedOption("cut");
				i += 2;
				continue;
			}
			if (value === "-s" || value === "--complement") {
				i += 1;
				continue;
			}
			if (value.startsWith("--output-delimiter=")) {
				if (value.length <= "--output-delimiter=".length) return disallowedOption("cut");
				i += 1;
				continue;
			}
			if (value === "--output-delimiter") {
				const next = args[i + 1];
				if (!next) return disallowedOption("cut");
				i += 2;
				continue;
			}
			return disallowedOption("cut");
		}
		const bad = validateReadOperand(token, context);
		if (bad) return bad;
		i += 1;
	}
	return undefined;
}

function isAbsoluteOperand(value: string): boolean {
	return /^([A-Za-z]:[\\/]|[\\/])/.test(value);
}

function classifySed(args: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	const grammarError = fail("high_risk", "L4: sed only supports exact grammar sed -n '<N>,<M>p' <relative-path>");
	if (args.length !== 3) return grammarError;
	const [flag, script, pathToken] = args;
	if (flag.value !== "-n" || flag.hasUnquotedGlob || flag.hasUnquotedTilde) return grammarError;
	if (!script.quoted || !/^\d+,\d+p$/.test(script.value)) return grammarError;
	if (pathToken.hasUnquotedGlob || pathToken.hasUnquotedTilde) return grammarError;
	if (pathToken.value.length === 0 || pathToken.value === "-" || pathToken.value.startsWith("-")) {
		return grammarError;
	}
	if (isAbsoluteOperand(pathToken.value)) return grammarError;
	if (isProcEnvironOperand(pathToken.value)) return fail("high_risk", HIGH_RISK_REASON);
	const check = context.roots.checkReadPath(pathToken.value, context.cwd);
	if (!check.ok) return fail(check.reasonCode, check.reason);
	return undefined;
}

function isDangerousJqFilter(filter: string): boolean {
	if (/(^|[^A-Za-z0-9_.])(env|ENV)(?=[^A-Za-z0-9_]|$)/.test(filter)) return true;
	if (/\$ENV\b/.test(filter)) return true;
	if (/(^|[^A-Za-z0-9_])(include|import|module)(?=[^A-Za-z0-9_]|$)/.test(filter)) return true;
	return false;
}

function jqOptionError(): PolicyClassification {
	return fail("high_risk", "L4: jq option or filter is not allowed");
}

function parseJqOption(args: ShellToken[], index: number): { ok: true; nextIndex: number } | { ok: false } {
	const value = args[index].value;
	if (value.startsWith("--")) {
		const equalIndex = value.indexOf("=");
		const name = equalIndex === -1 ? value : value.slice(0, equalIndex);
		const attached = equalIndex === -1 ? undefined : value.slice(equalIndex + 1);
		if (
			name === "--rawfile" ||
			name === "--slurpfile" ||
			name === "--argfile" ||
			name === "--from-file" ||
			name === "--library-path" ||
			name === "--run-tests" ||
			name === "--args" ||
			name === "--jsonargs"
		) {
			return { ok: false };
		}
		if (
			name === "--raw-output" ||
			name === "--compact-output" ||
			name === "--exit-status" ||
			name === "--sort-keys" ||
			name === "--monochrome-output" ||
			name === "--color-output" ||
			name === "--ascii-output" ||
			name === "--join-output" ||
			name === "--null-input" ||
			name === "--raw-input" ||
			name === "--slurp" ||
			name === "--tab" ||
			name === "--unbuffered"
		) {
			if (attached !== undefined) return { ok: false };
			return { ok: true, nextIndex: index + 1 };
		}
		if (name === "--indent") {
			if (attached !== undefined) {
				return /^[0-9]+$/.test(attached) ? { ok: true, nextIndex: index + 1 } : { ok: false };
			}
			const next = args[index + 1];
			if (!next || !/^[0-9]+$/.test(next.value)) return { ok: false };
			return { ok: true, nextIndex: index + 2 };
		}
		if (name === "--arg" || name === "--argjson") {
			if (attached !== undefined) return { ok: false };
			const nameToken = args[index + 1];
			const valueToken = args[index + 2];
			if (!nameToken || !valueToken || nameToken.value.length === 0) return { ok: false };
			if (name === "--argjson") {
				try {
					JSON.parse(valueToken.value);
				} catch {
					return { ok: false };
				}
			}
			return { ok: true, nextIndex: index + 3 };
		}
		return { ok: false };
	}
	const cluster = value.slice(1);
	if (!/^[rceSMCajnsR]+$/.test(cluster)) return { ok: false };
	return { ok: true, nextIndex: index + 1 };
}

function classifyJq(args: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	let i = 0;
	let filterSeen = false;
	while (i < args.length) {
		const token = args[i];
		if (!filterSeen) {
			if (isOptionToken(token)) {
				const parsed = parseJqOption(args, i);
				if (!parsed.ok) return jqOptionError();
				i = parsed.nextIndex;
				continue;
			}
			if (token.hasUnquotedGlob || token.hasUnquotedTilde) return jqOptionError();
			if (isDangerousJqFilter(token.value)) return jqOptionError();
			filterSeen = true;
			i += 1;
			continue;
		}
		if (token.value.startsWith("-")) return jqOptionError();
		const bad = validateReadOperand(token, context);
		if (bad) return bad;
		i += 1;
	}
	if (!filterSeen) return jqOptionError();
	return undefined;
}

function classifySegment(tokens: ShellToken[], context: ShellPolicyContext): SegmentDecision {
	const commandToken = tokens[0];
	if (commandToken.hasUnquotedGlob || commandToken.hasUnquotedTilde) {
		return fail("high_risk", "L4: shell glob or tilde expansion is not allowed");
	}
	const commandName = commandToken.value;
	if (commandName.length === 0 || commandName.includes("/") || commandName.includes("\\")) {
		return fail("unclassified", HIGH_RISK_REASON);
	}
	const args = tokens.slice(1);
	if (commandName === "cat") return classifyCat(args, context);
	if (commandName === "head") return classifyHeadOrTail("head", args, context);
	if (commandName === "tail") return classifyHeadOrTail("tail", args, context);
	if (commandName === "wc") return classifyWc(args, context);
	if (commandName === "cut") return classifyCut(args, context);
	if (commandName === "sed") return classifySed(args, context);
	if (commandName === "jq") return classifyJq(args, context);
	if (HIGH_RISK_COMMANDS.has(commandName)) return fail("high_risk", HIGH_RISK_REASON);
	return fail("unclassified", HIGH_RISK_REASON);
}

/** Classify a bash command against the L2 whitelist; any unclassified stage makes the whole command L4. */
export function classifyBashCommand(command: string, context: ShellPolicyContext): PolicyClassification {
	if (context.shellDialect !== "git-bash" || context.shellVerified !== true) {
		return fail("unclassified", "L4: shell backend is not verified Git Bash");
	}
	const parsed = parseShellCommand(command);
	if (!parsed.ok) return fail(parsed.reasonCode, parsed.reason);
	for (const segment of parsed.segments) {
		const decision = classifySegment(segment, context);
		if (decision) return decision;
	}
	return { level: "L2", reasonCode: "allowed" };
}
