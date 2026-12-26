/**
 * Offline-deterministic model data hydration for fork CI and fresh checkouts.
 * Downloads the matching official @earendil-works/pi-ai npm package into a temp directory
 * and copies its prebuilt dist/providers/data files (including dotfiles like .manifest.json,
 * which shell globs like *.json miss) into packages/ai/src/providers/data/.
 */

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const aiPkg = JSON.parse(readFileSync(join(repoRoot, "packages/ai/package.json"), "utf8"));
const spec = `${aiPkg.name}@${aiPkg.version}`;
const work = mkdtempSync(join(tmpdir(), "pi-ai-data-"));

try {
	const npmCli = join(dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
	const args = ["install", "--prefix", work, "--no-save", "--ignore-scripts", "--registry=https://registry.npmjs.org", spec];
	if (existsSync(npmCli)) {
		execFileSync(process.execPath, [npmCli, ...args], { stdio: "inherit" });
	} else {
		execFileSync("npm", args, { stdio: "inherit", shell: process.platform === "win32" });
	}
	const src = join(work, "node_modules", "@earendil-works", "pi-ai", "dist", "providers", "data");
	const dest = join(repoRoot, "packages", "ai", "src", "providers", "data");
	if (!existsSync(src)) {
		throw new Error(`prebuilt provider data missing in package ${spec}: ${src}`);
	}
	cpSync(src, dest, { recursive: true, force: true });
	if (!existsSync(join(dest, ".manifest.json"))) {
		throw new Error(".manifest.json missing after copy");
	}
	process.stdout.write(`Model data prepared from ${spec} into packages/ai/src/providers/data/\n`);
} finally {
	rmSync(work, { recursive: true, force: true });
}
