/** Per-call L3 confirmation handling for P1. */

export interface ApprovalUi {
	confirm(title: string, message: string): Promise<boolean>;
}

export interface ApprovalContext {
	mode: string;
	hasUI: boolean;
	ui: ApprovalUi;
}

export type ApprovalResult =
	| { approved: true; reasonCode: "allowed" }
	| { approved: false; reasonCode: "noninteractive_l3" | "confirmation_required"; reason: string };

// Pi 1.11.0 reports the interactive TUI mode as "tui"; contracts.md currently writes "interactive".
// Accept both literals so the contract wording and the real runtime agree; rpc/json/print never confirm.
const INTERACTIVE_MODES: ReadonlySet<string> = new Set(["tui", "interactive"]);

/** True only for the interactive TUI mode; RPC has a UI and is rejected here. */
export function isInteractiveMode(mode: string): boolean {
	return INTERACTIVE_MODES.has(mode);
}

function formatConfirmation(
	toolCallId: string,
	toolName: string,
	input: unknown,
): { title: string; message: string } {
	return {
		title: `Confirm ${toolName} (L3)`,
		message: [
			`Tool: ${toolName}`,
			`Tool call: ${toolCallId}`,
			"Arguments:",
			JSON.stringify(input, null, 2) ?? String(input),
		].join("\n"),
	};
}

/**
 * Ask for one L3 call's approval. Each invocation calls confirm again; nothing is cached.
 * Non-interactive modes block immediately without touching ctx.ui.
 */
export async function requestL3Approval(
	toolCallId: string,
	toolName: string,
	input: unknown,
	ctx: ApprovalContext,
): Promise<ApprovalResult> {
	if (!isInteractiveMode(ctx.mode)) {
		return { approved: false, reasonCode: "noninteractive_l3", reason: "L3: confirmation required" };
	}
	const { title, message } = formatConfirmation(toolCallId, toolName, input);
	try {
		const approved = await ctx.ui.confirm(title, message);
		if (approved === true) return { approved: true, reasonCode: "allowed" };
	} catch {
		// A failing confirmation UI is treated as denial (fail closed).
	}
	return { approved: false, reasonCode: "confirmation_required", reason: "L3: confirmation required" };
}