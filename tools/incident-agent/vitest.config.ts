import { defineConfig } from "vitest/config";

// Run from the repository root:
// node node_modules/vitest/dist/cli.js --run --config tools/incident-agent/vitest.config.ts
export default defineConfig({
	test: {
		include: ["tools/incident-agent/test/**/*.test.ts"],
		environment: "node",
		testTimeout: 15000,
	},
});
