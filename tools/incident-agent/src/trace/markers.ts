/** In-memory per-run block markers consumed by the P3b terminal trace exporter. */

export type MarkerKind = "blocked" | "circuit_open";

const markers = new Map<string, Map<string, MarkerKind>>();

/** Remember why a tool call is blocked; the terminal exporter consumes it on tool_execution_end. */
export function setMarker(runId: string, toolCallId: string, kind: MarkerKind): void {
	let runMarkers = markers.get(runId);
	if (!runMarkers) {
		runMarkers = new Map();
		markers.set(runId, runMarkers);
	}
	runMarkers.set(toolCallId, kind);
}

/** Read and delete a marker; returns undefined when the call was not blocked locally. */
export function consumeMarker(runId: string, toolCallId: string): MarkerKind | undefined {
	const runMarkers = markers.get(runId);
	if (!runMarkers) return undefined;
	const kind = runMarkers.get(toolCallId);
	if (kind === undefined) return undefined;
	runMarkers.delete(toolCallId);
	if (runMarkers.size === 0) markers.delete(runId);
	return kind;
}

/** Remove markers for one run, or all runs when runId is omitted (tests and shutdown). */
export function clearMarkers(runId?: string): void {
	if (runId === undefined) {
		markers.clear();
		return;
	}
	markers.delete(runId);
}