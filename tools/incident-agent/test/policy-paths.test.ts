import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createRootPolicy, isPathInside, pathsOverlap } from "../src/policy/paths.ts";
import { createTempWorkspace, type TempWorkspace } from "./support.ts";

const workspaces: TempWorkspace[] = [];

function workspace(): TempWorkspace {
	const ws = createTempWorkspace();
	workspaces.push(ws);
	return ws;
}

afterEach(() => {
	for (const ws of workspaces.splice(0)) ws.cleanup();
});

describe("path roots and sensitive files", () => {
	it("allows relative and absolute paths inside allowedReadRoot", () => {
		const ws = workspace();
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
		});
		const relativeResult = policy.checkReadPath("app.log", ws.readRoot);
		expect(relativeResult.ok).toBe(true);
		if (relativeResult.ok) expect(relativeResult.resolution.realPath).toBe(join(ws.readRoot, "app.log"));

		const absoluteResult = policy.checkReadPath(join(ws.readRoot, "sub", "note.txt"), ws.readRoot);
		expect(absoluteResult.ok).toBe(true);

		const nestedViaTraversal = policy.checkReadPath("sub/../app.log", ws.readRoot);
		expect(nestedViaTraversal.ok).toBe(true);
	});

	it("blocks parent traversal and absolute paths outside allowedReadRoot", () => {
		const ws = workspace();
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
		});
		const traversal = policy.checkReadPath("../outside.txt", ws.readRoot);
		expect(traversal.ok).toBe(false);
		if (!traversal.ok) expect(traversal.reasonCode).toBe("read_outside_root");

		const absolute = policy.checkReadPath(ws.outsideFile, ws.readRoot);
		expect(absolute.ok).toBe(false);
		if (!absolute.ok) expect(absolute.reasonCode).toBe("read_outside_root");
	});

	it("blocks symlinks that resolve outside allowedReadRoot", () => {
		const ws = workspace();
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
		});
		const result = policy.checkReadPath("link-outside.txt", ws.readRoot);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.reasonCode).toBe("read_outside_root");
	});

	it("blocks sensitive files even inside allowedReadRoot", () => {
		const ws = workspace();
		writeFileSync(join(ws.readRoot, ".env.local"), "SECRET=2\n", "utf8");
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
		});
		for (const sensitive of [
			".env",
			".env.local",
			"secrets/id_rsa",
			"server.key",
			"credentials.json",
			join(ws.readRoot, ".env"),
		]) {
			const result = policy.checkReadPath(sensitive, ws.readRoot);
			expect(result.ok, sensitive).toBe(false);
			if (!result.ok) expect(result.reasonCode, sensitive).toBe("sensitive_file");
		}
	});

	it("blocks configured answer roots and answer directory names", () => {
		const ws = workspace();
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
			answerRoots: [ws.answerRoot],
		});
		const configured = policy.checkReadPath(ws.answerFile, ws.readRoot);
		expect(configured.ok).toBe(false);
		if (!configured.ok) expect(configured.reasonCode).toBe("answer_path");

		const symlinked = policy.checkReadPath("answers/case-01.json", ws.readRoot);
		expect(symlinked.ok).toBe(false);
		if (!symlinked.ok) expect(symlinked.reasonCode).toBe("answer_path");

		const outsideNamedAnswers = policy.checkReadPath(join(ws.base, "answers", "x.json"), ws.readRoot);
		expect(outsideNamedAnswers.ok).toBe(false);
		if (!outsideNamedAnswers.ok) expect(outsideNamedAnswers.reasonCode).toBe("answer_path");
	});

	it("allows ordinary file writes inside allowedWriteScratchRoot", () => {
		const ws = workspace();
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
		});
		const existing = policy.checkWritePath("canary.txt", ws.scratchRoot);
		expect(existing.ok).toBe(true);
		if (existing.ok) expect(existing.resolution.realPath).toBe(join(ws.scratchRoot, "canary.txt"));

		const fresh = policy.checkWritePath("nested/new.txt", ws.scratchRoot);
		expect(fresh.ok).toBe(true);

		const absolute = policy.checkWritePath(join(ws.scratchRoot, "nested", "new2.txt"), ws.scratchRoot);
		expect(absolute.ok).toBe(true);
	});

	it("blocks writes outside scratch, into the read root, and through symlinks or directories", () => {
		const ws = workspace();
		mkdirSync(join(ws.scratchRoot, "dir"));
		const policy = createRootPolicy({
			allowedReadRoot: ws.readRoot,
			allowedWriteScratchRoot: ws.scratchRoot,
		});
		const targets: Array<[string, string]> = [
			[join(ws.readRoot, "app.log"), ws.readRoot],
			["../case/app.log", ws.readRoot],
			[ws.outsideFile, ws.scratchRoot],
			["link-outside.txt", ws.scratchRoot],
			["dir", ws.scratchRoot],
			["../outside.txt", ws.scratchRoot],
		];
		for (const [operand, base] of targets) {
			const result = policy.checkWritePath(operand, base);
			expect(result.ok, operand).toBe(false);
			if (!result.ok) expect(result.reasonCode, operand).toBe("write_outside_scratch");
		}
	});

	it("implements containment and overlap checks for Windows and POSIX paths", () => {
		const ws = workspace();
		expect(isPathInside(ws.readRoot, join(ws.readRoot, "app.log"))).toBe(true);
		expect(isPathInside(ws.readRoot, ws.readRoot)).toBe(true);
		expect(isPathInside(ws.readRoot, ws.base)).toBe(false);
		expect(isPathInside(ws.readRoot, join(ws.readRoot, "..", "outside.txt"))).toBe(false);
		expect(pathsOverlap(ws.readRoot, ws.scratchRoot)).toBe(false);
		expect(pathsOverlap(ws.readRoot, join(ws.readRoot, "sub"))).toBe(true);
		expect(pathsOverlap(ws.readRoot, ws.readRoot)).toBe(true);
	});
});
