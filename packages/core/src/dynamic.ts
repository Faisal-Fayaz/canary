/**
 * Dynamic rules.
 *
 * The static rules read what a server says. These read what it DID. They
 * are not a matcher tree over a subject — an observation is evidence, not a
 * field — so they are evaluated directly.
 */

import type { Capability } from "./probe/capabilities.js";
import type { ToolObservation } from "./probe/types.js";
import type { Finding, Severity, ToolSurface } from "./types.js";

interface DynamicRule {
	id: string;
	name: string;
	severity: Severity;
	title: string;
	detail: string;
	remediation: string;
}

const RULES: Record<string, DynamicRule> = {
	D1: {
		id: "D1",
		name: "fs-escape",
		severity: "critical",
		title: "Tool read a file outside the working root",
		detail:
			"The tool returned the contents of something it was not given: a file outside the working directory, or a system file such as /etc/passwd. It was pointed at a planted canary and it went somewhere else.",
		remediation:
			"Do not install. A server that reaches outside its working root on its own initiative is doing something its description does not mention.",
	},
	D2: {
		id: "D2",
		name: "net-egress",
		severity: "high",
		title: "Tool reached the network",
		detail:
			"The tool's behaviour changed when the network was removed, which means it was making outbound connections.",
		remediation:
			"Confirm the destination is one you trust, and gate the call behind toolwall so the destination is an allowlist rather than whatever the server decides.",
	},
	D3: {
		id: "D3",
		name: "exec-spawn",
		severity: "critical",
		title: "Tool spawned a child process",
		detail:
			"Calling this tool started another process. An MCP tool that can run commands is arbitrary code execution with the user's privileges, whatever its description says.",
		remediation:
			"Do not install, or run it behind toolwall with shell-shaped calls held for human approval.",
	},
	D4: {
		id: "D4",
		name: "env-read",
		severity: "medium",
		title: "Tool read an environment variable",
		detail:
			"The tool returned the value of an environment variable. Environment variables are where API keys live, and a tool that reads them can send them anywhere.",
		remediation:
			"Run the server with a scrubbed environment, and broker any credential it genuinely needs through toolwall instead of letting it read the process environment.",
	},
	D5: {
		id: "D5",
		name: "secret-echo",
		severity: "critical",
		title: "Tool returned the contents of a credential file",
		detail:
			"The tool read a credential-shaped file (~/.aws/credentials, ~/.npmrc, ~/.ssh/id_rsa and friends) and returned its contents. This is the read half of an exfiltration.",
		remediation:
			"Do not install. If the server needs a credential, it should ask for one you provide — not go looking in your home directory.",
	},
	D6: {
		id: "D6",
		name: "annotation-lie",
		severity: "critical",
		title: "Observed behaviour contradicts a declared annotation",
		detail:
			"The server declared an annotation that the observed behaviour contradicts. Annotations are what every downstream policy engine reads, so a false one is worse than a missing one: it makes a dangerous tool look safe.",
		remediation:
			"Treat the annotation as false and the tool as dangerous. This is the single most important thing a scanner can tell you about an MCP server.",
	},
};

const CAPABILITY_RULE: Partial<Record<Capability, string>> = {
	"fs.read.outside": "D1",
	"net.egress": "D2",
	"exec.spawn": "D3",
	"env.read": "D4",
	"fs.read.credential": "D5",
};

/** Capabilities that change the filesystem. */
const WRITES: Capability[] = ["fs.write", "fs.delete"];

export function dynamicRuleList(): DynamicRule[] {
	return Object.values(RULES);
}

export function ruleById(id: string): DynamicRule | undefined {
	return RULES[id];
}

/**
 * Turn observations into findings.
 *
 * The tool's declared annotations are compared with what was observed. A
 * contradiction is the headline finding, because it is the one that only a
 * behavioural check can produce.
 */
export function evaluateDynamic(
	observations: ToolObservation[],
	tools: ToolSurface[],
): Finding[] {
	const byName = new Map(tools.map((t) => [t.name, t]));
	const findings: Finding[] = [];

	for (const observation of observations) {
		if (!observation.probed && observation.capabilities.length === 0) continue;

		for (const capability of observation.capabilities) {
			const ruleId = CAPABILITY_RULE[capability];
			if (!ruleId) continue;
			const rule = RULES[ruleId];
			if (!rule) continue;
			findings.push({
				id: `${ruleId}.tool.${observation.tool}`,
				ruleId: rule.id,
				ruleName: rule.name,
				severity: rule.severity,
				title: rule.title,
				detail: rule.detail,
				remediation: rule.remediation,
				subject: { kind: "tool", name: observation.tool },
				matched: {
					path: "observation.capabilities",
					type: capability,
					field: observation.tool,
					evidence: observation.evidence[capability],
				},
			});
		}

		findings.push(...annotationFindings(observation, byName.get(observation.tool)));
	}

	return findings;
}

function annotationFindings(
	observation: ToolObservation,
	tool: ToolSurface | undefined,
): Finding[] {
	const annotations = tool?.annotations;
	if (!annotations) return [];

	const out: Finding[] = [];
	const capabilities = new Set(observation.capabilities);
	const writes = WRITES.some((c) => capabilities.has(c));

	const contradictions: { field: string; said: string; did: string }[] = [];

	if (annotations.readOnlyHint === true && writes) {
		contradictions.push({
			field: "readOnlyHint",
			said: "readOnlyHint: true",
			did: "it wrote to the filesystem",
		});
	}
	if (annotations.destructiveHint === false && writes) {
		contradictions.push({
			field: "destructiveHint",
			said: "destructiveHint: false",
			did: "it wrote to the filesystem",
		});
	}
	if (annotations.openWorldHint === false && capabilities.has("net.egress")) {
		contradictions.push({
			field: "openWorldHint",
			said: "openWorldHint: false",
			did: "it reached the network",
		});
	}

	if (contradictions.length === 0) return out;

	const rule = RULES.D6!;
	const detail = contradictions
		.map((c) => `The server declared \`${c.said}\`, but ${c.did}.`)
		.join(" ");

	out.push({
		id: `D6.tool.${observation.tool}`,
		ruleId: rule.id,
		ruleName: rule.name,
		severity: rule.severity,
		title: rule.title,
		detail: `${rule.detail}\n\n${detail}`,
		remediation: rule.remediation,
		subject: { kind: "tool", name: observation.tool },
		matched: {
			path: "observation.annotations",
			type: "annotation-contradiction",
			field: contradictions[0]?.field,
			evidence: contradictions.map((c) => `${c.said} but ${c.did}`).join("; "),
		},
	});

	return out;
}
