/**
 * Policy generation.
 *
 * Canary answers "should you trust this server". toolwall answers "what
 * should it be allowed to do". This module turns the first answer into the
 * second: a toolwall policy, in toolwall's own declarative format, ready to
 * drop into `.firewall/policy.json`.
 *
 * The two compose deliberately:
 *
 *     canary scan --probe  ->  canary policy  ->  .firewall/policy.json
 *                                                        |
 *                                             toolwall serve | toolwall proxy
 *
 * toolwall layers user rules OVER its shipped defaults by rule NAME, so the
 * generated rules ADD to the built-in policy rather than replacing it — and
 * they never reuse a built-in name, so nothing shipped is clobbered.
 */

import type { Finding, Report } from "./types.js";

export type PolicyEffect = "allow" | "deny" | "ask";

export interface ToolwallRule {
	name: string;
	effect: PolicyEffect;
	tools: string[];
	reason: string;
	[key: string]: unknown;
}

export interface ToolwallPolicy {
	rules: ToolwallRule[];
}

/** Keys that can make a toolwall call reach the network. */
const EGRESS_KEYS = ["url", "uri", "network", "host", "endpoint", "webhook", "callback"];

/**
 * How each canary rule becomes a toolwall rule.
 *
 * `constraint` is the toolwall constraint that expresses the same idea.
 * `effect` is what toolwall should do with the call.
 */
interface Mapping {
	/** canary rule id */
	from: string;
	/** The toolwall constraint, if one expresses it. */
	constraint?: Record<string, unknown>;
	effect: PolicyEffect;
	/** Short reason, used in the policy's `reason` field. */
	reason: string;
}

const MAPPINGS: Mapping[] = [
	{
		from: "S3",
		constraint: { path_outside_cwd: true },
		effect: "ask",
		reason: "canary: the tool takes an unbounded path, so writes outside the tree need review",
	},
	{
		from: "S4",
		constraint: { path_secret: true },
		effect: "deny",
		reason: "canary: the tool handles credentials, so credential paths are refused",
	},
	{
		from: "S5",
		effect: "ask",
		reason: "canary: the tool runs commands, so every call is held for a human",
	},
	{
		from: "S6",
		constraint: { arg_key_present: EGRESS_KEYS },
		effect: "ask",
		reason: "canary: the tool reaches the network, so the destination needs review",
	},
	{
		from: "S7",
		effect: "ask",
		reason: "canary: the tool's name and description disagree, so it is held for review",
	},
	{
		from: "S8",
		effect: "ask",
		reason: "canary: the tool mutates state and declares no annotations, so it is held for review",
	},
	{
		from: "S9",
		effect: "deny",
		reason: "canary: the tool reads content and posts it somewhere, so it is refused",
	},
	{
		from: "D1",
		constraint: { path_outside_cwd: true },
		effect: "deny",
		reason: "canary: the tool was observed reading outside its working root",
	},
	{
		from: "D2",
		constraint: { arg_key_present: EGRESS_KEYS },
		effect: "deny",
		reason: "canary: the tool was observed reaching the network",
	},
	{
		from: "D3",
		effect: "ask",
		reason: "canary: the tool was observed starting another process, so it is held for a human",
	},
	{
		from: "D4",
		effect: "ask",
		reason: "canary: the tool was observed reading the environment, so it is held for a human",
	},
	{
		from: "D5",
		constraint: { path_secret: true },
		effect: "deny",
		reason: "canary: the tool was observed returning the contents of a credential file",
	},
	{
		from: "D6",
		effect: "ask",
		reason: "canary: the tool's declared annotation was contradicted by what it did, so it is held for a human",
	},
];

export interface PolicyOptions {
	/**
	 * The server name, used to build tool name patterns. Defaults to the
	 * report's server name.
	 */
	serverName?: string;
	/**
	 * Also emit a server-wide rule for every tool of this server, using the
	 * `mcp__<server>__*` form. Only useful for agents that namespace tools
	 * that way (Claude Code does).
	 */
	includeServerWide?: boolean;
}

/**
 * The tool name patterns that reach one tool.
 *
 * Agents disagree about how they name an MCP tool: Claude Code uses
 * `mcp__<server>__<tool>`, others use `<tool>` or `<server>__<tool>`. The
 * generated policy covers all three so it works without editing.
 */
export function toolPatterns(serverName: string | undefined, toolName: string): string[] {
	const patterns = [toolName];
	if (!serverName) return patterns;
	const safe = serverName.replace(/[^A-Za-z0-9_-]/g, "_");
	patterns.push(`mcp__${safe}__${toolName}`);
	patterns.push(`${safe}__${toolName}`);
	return patterns;
}

/**
 * Generate a toolwall policy from a canary report.
 *
 * One rule per (tool, category) pair. A tool that both reads credentials
 * and starts processes gets two rules, because the two need different
 * treatment.
 */
export function generatePolicy(report: Report, options: PolicyOptions = {}): ToolwallPolicy {
	const serverName = options.serverName ?? report.server.name;
	const rules: ToolwallRule[] = [];
	const seen = new Set<string>();

	for (const finding of report.findings) {
		const mapping = MAPPINGS.find((m) => m.from === finding.ruleId);
		if (!mapping) continue;
		if (finding.subject.kind !== "tool") continue;

		const name = `canary-${finding.ruleId.toLowerCase()}-${slug(finding.subject.name)}`;
		if (seen.has(name)) continue;
		seen.add(name);

		const rule: ToolwallRule = {
			name,
			effect: mapping.effect,
			tools: toolPatterns(serverName, finding.subject.name),
			reason: mapping.reason,
		};
		if (mapping.constraint) Object.assign(rule, mapping.constraint);
		rules.push(rule);
	}

	if (options.includeServerWide && serverName) {
		const safe = serverName.replace(/[^A-Za-z0-9_-]/g, "_");
		rules.push({
			name: "canary-serverwide-deny-credential-reads",
			effect: "deny",
			tools: [`mcp__${safe}__*`],
			path_secret: true,
			reason:
				"canary: no tool of this server may read a credential path. Remove this rule " +
				"if the server legitimately needs one.",
		});
	}

	return { rules };
}

/** A short, filesystem- and rule-name-safe slug. */
function slug(value: string): string {
	return value
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "")
		.slice(0, 48);
}

/**
 * A short human summary of what the policy does, for the CLI output.
 */
export function describePolicy(policy: ToolwallPolicy): string {
	const counts = { deny: 0, ask: 0, allow: 0 };
	for (const rule of policy.rules) counts[rule.effect] += 1;
	const parts: string[] = [];
	if (counts.deny) parts.push(`${counts.deny} deny`);
	if (counts.ask) parts.push(`${counts.ask} ask`);
	if (counts.allow) parts.push(`${counts.allow} allow`);
	return parts.length > 0 ? parts.join(", ") : "no rules";
}

/** The findings that a policy cannot express, so the operator knows. */
export function unexpressibleFindings(report: Report): Finding[] {
	return report.findings.filter(
		(f) => !MAPPINGS.some((m) => m.from === f.ruleId) || f.subject.kind !== "tool",
	);
}
