/** Public cross-case causeCode taxonomy shared by the task-layer prompt and the offline scorer parity test. */

export interface CauseTaxonomyEntry {
	code: string;
	definition: string;
}

const TAXONOMY_PROMPT_HEADER =
	"Allowed causeCode taxonomy (choose exactly one code string from this list; do not invent slugs or codes not listed here):";

export const CAUSE_TAXONOMY: readonly CauseTaxonomyEntry[] = [
	{
		code: "DB_POOL_EXHAUSTED",
		definition: "database connection pool capacity exhausted or timeouts acquiring a DB connection",
	},
	{
		code: "LOCK_CONTENTION",
		definition: "database row/table lock contention or blocking lock waits blocking transactions",
	},
	{
		code: "DOWNSTREAM_TIMEOUT",
		definition: "calls to a downstream service or API fail after exceeding response timeout",
	},
	{
		code: "RETRY_STORM",
		definition: "failure retries amplify request volume and overload upstream or downstream",
	},
	{
		code: "HEAP_OOM",
		definition: "heap or JVM out-of-memory failure (allocation failure, OOM error, OOM killer)",
	},
	{
		code: "CPU_SATURATION",
		definition: "sustained CPU saturation starving application threads",
	},
	{
		code: "THREAD_POOL_EXHAUSTED",
		definition: "application worker or thread pool saturated (not the DB connection pool)",
	},
	{
		code: "NETWORK_UNREACHABLE",
		definition: "network unreachable or connection refused between hosts (not a slow response timeout)",
	},
	{
		code: "RATE_LIMITED",
		definition: "upstream or external provider returns rate-limit responses (e.g. HTTP 429)",
	},
	{
		code: "QUEUE_BACKLOG",
		definition: "message queue backlog or consumer lag accumulating faster than processing",
	},
	{
		code: "DISK_FULL",
		definition: "filesystem or disk space exhaustion preventing writes",
	},
	{
		code: "CACHE_STAMPEDE",
		definition: "cache miss storm or stampede overwhelming the backing store",
	},
	{
		code: "TLS_CERT_ERROR",
		definition: "TLS certificate expiry, trust or handshake certificate failure",
	},
	{
		code: "DNS_FAILURE",
		definition: "DNS name resolution failure for a service endpoint",
	},
	{
		code: "DEPLOY_CRASHLOOP",
		definition: "process crash loop or repeated crashes after a deployment/version change",
	},
	{
		code: "SLOW_QUERY",
		definition: "slow database query or query plan regression increasing query latency",
	},
];

/** Render the fixed public causeCode taxonomy block appended to the task layer. */
export function renderCauseTaxonomyPrompt(): string {
	const lines = [TAXONOMY_PROMPT_HEADER];
	for (const entry of CAUSE_TAXONOMY) {
		lines.push(`- ${entry.code}: ${entry.definition}`);
	}
	return lines.join("\n");
}
