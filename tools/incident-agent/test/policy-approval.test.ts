import { describe, expect, it } from "vitest";
import { isInteractiveMode, requestL3Approval } from "../src/policy/approval.ts";
import { makeConfirmContext } from "./support.ts";

describe("L3 approval", () => {
	it("detects only interactive modes", () => {
		expect(isInteractiveMode("tui")).toBe(true);
		expect(isInteractiveMode("interactive")).toBe(true);
		expect(isInteractiveMode("rpc")).toBe(false);
		expect(isInteractiveMode("json")).toBe(false);
		expect(isInteractiveMode("print")).toBe(false);
	});

	it("blocks immediately in non-interactive modes without calling confirm, even when hasUI is true", async () => {
		for (const mode of ["rpc", "json", "print"]) {
			const ctx = makeConfirmContext(mode, { hasUI: mode === "rpc" });
			const result = await requestL3Approval("call-1", "write", { path: "canary.txt", content: "hello" }, ctx);
			expect(result.approved, mode).toBe(false);
			if (!result.approved) {
				expect(result.reasonCode, mode).toBe("noninteractive_l3");
				expect(result.reason, mode).toBe("L3: confirmation required");
			}
			expect(ctx.confirmCalls.length, mode).toBe(0);
		}
	});

	it("asks with the exact toolCallId and validated arguments in interactive mode", async () => {
		const ctx = makeConfirmContext("tui", { result: true });
		const input = { path: "canary.txt", content: "hello world" };
		const result = await requestL3Approval("call-abc", "write", input, ctx);
		expect(result).toEqual({ approved: true, reasonCode: "allowed" });
		expect(ctx.confirmCalls).toHaveLength(1);
		const [call] = ctx.confirmCalls;
		expect(call.title).toContain("write");
		expect(call.message).toContain("call-abc");
		expect(call.message).toContain("write");
		expect(call.message).toContain(JSON.stringify(input, null, 2));

		const literalInteractive = makeConfirmContext("interactive", { result: true });
		expect((await requestL3Approval("call-2", "write", input, literalInteractive)).approved).toBe(true);
	});

	it("blocks when the user denies or confirm throws", async () => {
		const denied = makeConfirmContext("tui", { result: false });
		const deniedResult = await requestL3Approval("call-1", "write", { path: "canary.txt" }, denied);
		expect(deniedResult).toEqual({
			approved: false,
			reasonCode: "confirmation_required",
			reason: "L3: confirmation required",
		});
		expect(denied.confirmCalls).toHaveLength(1);

		const thrown = makeConfirmContext("tui", { result: new Error("UI failure") });
		const thrownResult = await requestL3Approval("call-1", "write", { path: "canary.txt" }, thrown);
		expect(thrownResult.approved).toBe(false);
		if (!thrownResult.approved) expect(thrownResult.reason).toBe("L3: confirmation required");
		expect(thrown.confirmCalls).toHaveLength(1);
	});

	it("asks again for the same toolCallId and arguments (no approval cache)", async () => {
		const ctx = makeConfirmContext("tui", { result: true });
		const input = { path: "canary.txt", content: "same" };
		const first = await requestL3Approval("call-same", "write", input, ctx);
		const second = await requestL3Approval("call-same", "write", input, ctx);
		expect(first.approved).toBe(true);
		expect(second.approved).toBe(true);
		expect(ctx.confirmCalls).toHaveLength(2);
	});
});
