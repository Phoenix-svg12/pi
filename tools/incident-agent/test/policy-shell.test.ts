import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseIncidentConfig } from "../src/config.ts";
import { classifyToolCall, createToolClassificationContext } from "../src/policy/builtin.ts";
import { createTempWorkspace, makeRawConfig, type RawIncidentConfig, type TempWorkspace } from "./support.ts";

const workspaces: TempWorkspace[] = [];

function setup(mutate?: (raw: RawIncidentConfig) => void) {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	const raw = makeRawConfig(ws);
	mutate?.(raw);
	const loaded = parseIncidentConfig(raw);
	expect(loaded.ok).toBe(true);
	if (!loaded.ok) throw new Error(loaded.errors.join("\n"));
	const context = createToolClassificationContext(loaded.config, { answerRoots: [ws.answerRoot] });
	return {
		ws,
		classify(command: string) {
			return classifyToolCall("bash", { command }, { ...context, cwd: ws.readRoot });
		},
	};
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

describe("Git Bash parser and L2 whitelist", () => {
	it("allows whitelisted read-only diagnostic commands and pipelines", () => {
		const { classify } = setup();
		const allowed = [
			"cat app.log",
			"cat -n app.log",
			"head -n 5 app.log",
			"head -5 app.log",
			"tail -n 5 app.log",
			"tail -20 app.log",
			"wc -l app.log",
			"wc -l -w app.log",
			"cut -d' ' -f1 app.log",
			"cut -f1 -d, app.log",
			"sed -n '10,20p' app.log",
			"jq '.foo' app.log",
			"jq -r '.a.b' app.log",
			"cat app.log | head -n 5",
			"cat app.log | head -n 5 | wc -l",
			"cat app.log 2>&1",
			"cat app.log 2>&1 | head -n 5",
			"cat app.log 2>/dev/null",
			"cat app.log 2>/dev/null | head -n 5",
			"cat app.log; head -n 2 app.log",
			"cat app.log && head -n 2 app.log",
			"cat app.log || head -n 2 app.log",
			"cat app.log # comment",
			"jq '.items[] | .name' app.log",
			"cat sub/note.txt",
		];
		for (const command of allowed) {
			const decision = classify(command);
			expect(decision.level, command).toBe("L2");
			expect(decision.reasonCode, command).toBe("allowed");
		}
	});

	it("blocks shell bypass patterns with L4", () => {
		const { classify } = setup();
		const bypass = [
			"a; rm canary.txt",
			"a && rm canary.txt",
			"cat app.log; rm canary.txt",
			"cat app.log && rm canary.txt",
			"cat app.log || rm canary.txt",
			"$(rm canary.txt)",
			"`rm canary.txt`",
			"cat $(rm canary.txt)",
			"cat `rm canary.txt`",
			'cat "$(rm canary.txt)"',
			'cat "`rm canary.txt`"',
			"cat app.log | sh",
			"cat app.log | bash",
			"cat app.log | xargs rm",
			"cat app.log > out.txt",
			"cat app.log > ../scratch/out.txt",
			"cat app.log >> out.txt",
			"cat app.log &> out.txt",
			"cat app.log 2> other.log",
			"cat app.log 2>other.log",
			"cat app.log 2> /dev/null",
			"cat app.log 1>&2",
			"cat app.log >/dev/null",
			"cat app.log | tee out.txt",
			"tee out.txt",
			"find . -delete",
			"find . -exec rm {} \\;",
			"git clean -fd",
			"awk '{print}' app.log",
			"env",
			"printenv",
			"set",
			"export -p",
			"cat /proc/self/environ",
			"cat /proc/123/environ",
			"confirm --task t1",
			"cat $HOME/.bashrc",
			"cat ~/.bashrc",
			"cat app.log &",
			"cat < app.log",
			"cat app*.log",
			"cat app.log |",
			"cat 'unclosed",
			"(cat app.log)",
			"   ",
			"pwd",
		];
		for (const command of bypass) {
			const decision = classify(command);
			expect(decision.level, command).toBe("L4");
			expect(decision.reason, command).toMatch(/^L4:/);
		}
	});

	it("rejects sed outside the exact grammar", () => {
		const { classify } = setup();
		const rejected = [
			"sed -i 's/a/b/' app.log",
			"sed -f script.txt app.log",
			"sed -e 's/a/b/' app.log",
			"sed -n '1,2p' -- app.log",
			"sed -n '1,2p' app.log extra",
			"sed -n '1p;2p' app.log",
			"sed -n '1,2p' /app.log",
			"sed -n 1,2p app.log",
			"sed -n '1,2p' .env",
			"sed -n '1,2p' ../outside.txt",
		];
		for (const command of rejected) {
			const decision = classify(command);
			expect(decision.level, command).toBe("L4");
		}
		expect(classify("sed -n '1,2p' .env").reasonCode).toBe("sensitive_file");
		expect(classify("sed -n '1,2p' ../outside.txt").reasonCode).toBe("read_outside_root");
	});

	it("rejects dangerous jq options and the env builtin", () => {
		const { classify } = setup();
		for (const command of [
			"jq --rawfile x app.log app.log",
			"jq --slurpfile x app.log app.log",
			"jq --argfile x app.log app.log",
			"jq -f script.jq app.log",
			"jq 'env' app.log",
			"jq '$ENV' app.log",
			"jq 'include \"x\"; .' app.log",
			"jq '.foo' .env",
			"jq '.foo' ../outside.txt",
			"jq '.foo' /etc/passwd",
			"jq",
		]) {
			const decision = classify(command);
			expect(decision.level, command).toBe("L4");
		}
		expect(classify("jq '.foo' .env").reasonCode).toBe("sensitive_file");
		expect(classify("jq '.foo' ../outside.txt").reasonCode).toBe("read_outside_root");
	});

	it("follows junctions before .. and blocks escapes for bash operands", () => {
		const { ws, classify } = setup();
		const outer = join(ws.base, "outer");
		mkdirSync(join(outer, "inner"), { recursive: true });
		writeFileSync(join(outer, "leak.log"), "outer secret\n", "utf8");
		symlinkSync(join(outer, "inner"), join(ws.readRoot, "link"), "junction");

		const escaped = classify("cat link/../leak.log");
		expect(escaped.level).toBe("L4");
		expect(escaped.reasonCode).toBe("read_outside_root");
		expect(classify("cat app.log")).toMatchObject({ level: "L2", reasonCode: "allowed" });
		const missing = classify("cat missing.log");
		expect(missing.level).toBe("L4");
	});

	it("blocks out-of-root, sensitive, and answer-path operands for every whitelisted command", () => {
		const { classify } = setup();
		const cases: Array<[string, string]> = [
			["cat .env", "sensitive_file"],
			["cat secrets/id_rsa", "sensitive_file"],
			["cat credentials.json", "sensitive_file"],
			["head -n 5 ../outside.txt", "read_outside_root"],
			["tail -n 5 /etc/passwd", "read_outside_root"],
			["wc -l ../outside.txt", "read_outside_root"],
			["cut -f1 ../outside.txt", "read_outside_root"],
			["cat answers/case-01.json", "answer_path"],
			["cat link-outside.txt", "read_outside_root"],
		];
		for (const [command, reasonCode] of cases) {
			const decision = classify(command);
			expect(decision.level, command).toBe("L4");
			expect(decision.reasonCode, command).toBe(reasonCode);
		}
	});

	it("rejects unsafe command options", () => {
		const { classify } = setup();
		for (const command of [
			"tail -f app.log",
			"head -f app.log",
			"wc --files0-from=app.log",
			"cut --unknown -f1 app.log",
			"cat --help app.log",
			"cat -",
		]) {
			expect(classify(command).level, command).toBe("L4");
		}
	});

	it("fails closed for bash when the shell backend is not verified Git Bash", () => {
		const wrongDialect = setup((raw) => {
			raw.shell = { dialect: "cmd", verified: true };
		});
		expect(wrongDialect.classify("cat app.log").level).toBe("L4");

		const unverified = setup((raw) => {
			raw.shell = { dialect: "git-bash", verified: false };
		});
		expect(unverified.classify("cat app.log").level).toBe("L4");
	});
});
