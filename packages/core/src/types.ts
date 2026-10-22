/**
 * Core contracts for Canary.
 *
 * A "surface" is everything an MCP server tells a client about itself:
 * its identity, its tools, its prompts, its resources. The static scan phase
 * collects that surface; the rule engine evaluates rules against it.
 */

import type { ToolObservation as ProbeObservation, SandboxKind } from "./probe/types.js";

export type { ProbeObservation, SandboxKind };

export type Severity = "critical" | "high" | "medium" | "low" | "info";
/** Weakest first. Index in this array IS the precedence order. */
export const SEVERITIES: readonly Severity[] = ["info", "low", "medium", "high", "critical"] as const;

export function severityRank(s: Severity): number {
	return SEVERITIES.indexOf(s);
}

export function maxSeverity(a: Severity, b: Severity): Severity {
	return severityRank(a) >= severityRank(b) ? a : b;
}

/**
 * MCP tool annotations. Per the spec these are HINTS — a server may lie.
 * Canary's static phase records them; the dynamic phase (v0.2) is what proves
 * whether they are true.
 */
export interface ToolAnnotations {
	title?: string;
	readOnlyHint?: boolean;
	destructiveHint?: boolean;
	idempotentHint?: boolean;
	openWorldHint?: boolean;
}

export interface JsonSchema {
	type?: string;
	properties?: Record<string, unknown>;
	required?: string[];
	[key: string]: unknown;
}

export interface ToolSurface {
	name: string;
	description?: string;
	inputSchema: JsonSchema;
	outputSchema?: JsonSchema;
	annotations?: ToolAnnotations;
}

export interface PromptSurface {
	name: string;
	description?: string;
	arguments?: unknown[];
	/** Text of the prompt template, when the server served `prompts/get`. */
	text?: string;
}

export interface ResourceSurface {
	name: string;
	description?: string;
	uri?: string;
	mimeType?: string;
}

export interface ServerSurface {
	name?: string;
	version?: string;
	protocolVersion?: string;
	instructions?: string;
}

/**
 * The collected surface, plus a record of what could NOT be collected.
 *
 * `notes` matters: a server that does not support prompts must not read as
 * "prompts are clean". Absence of evidence is recorded, never assumed.
 */
export interface Surface {
	server: ServerSurface;
	tools: ToolSurface[];
	prompts: PromptSurface[];
	resources: ResourceSurface[];
	notes: string[];
}

export type SubjectKind = "server" | "tool" | "prompt" | "resource";

export interface Subject {
	kind: SubjectKind;
	/** Display name: tool name, prompt name, resource uri, or server name. */
	name: string;
	server: ServerSurface;
	tool?: ToolSurface;
	prompt?: PromptSurface;
	resource?: ResourceSurface;
}

/** A leaf matcher that fired, kept so `canary explain` can show the work. */
export interface MatchTrace {
	/** Dotted path within the rule's match tree, e.g. `any.of[1].text-regex`. */
	path: string;
	type: string;
	field?: string;
	pattern?: string;
	value?: unknown;
	/** The matched text, trimmed to a readable window. */
	evidence?: string;
}

export interface Finding {
	/** Stable id: `<ruleId>.<subjectKind>.<subjectName>`. */
	id: string;
	ruleId: string;
	ruleName: string;
	severity: Severity;
	title: string;
	detail: string;
	remediation: string;
	subject: { kind: SubjectKind; name: string };
	matched: MatchTrace;
}

export interface ReportSummary {
	critical: number;
	high: number;
	medium: number;
	low: number;
	info: number;
	total: number;
	/** Letter grade derived from the worst finding. */
	grade: "A" | "B" | "C" | "D" | "F";
}

export interface ScanTarget {
	/** Command to spawn for a stdio server. */
	command?: string;
	args?: string[];
	cwd?: string;
	env?: Record<string, string>;
	/** Remote endpoint. */
	url?: string;
	/** Which remote transport to use. Inferred from the URL when omitted. */
	transport?: "stdio" | "http" | "sse";
	/** Extra headers for a remote server, e.g. an Authorization header. */
	headers?: Record<string, string>;
}

export interface Report {
	tool: "canary";
	version: string;
	generatedAt: string;
	target: { command?: string; args?: string[]; url?: string };
	server: ServerSurface;
	toolCount: number;
	/** Hash of the structural surface: names, schemas, annotations. */
	surfaceHash: string;
	/** Hash that also covers descriptions and instructions. */
	contentHash: string;
	summary: ReportSummary;
	findings: Finding[];
	notes: string[];
	/** What the tools were observed doing, when the probe phase ran. */
	observations?: ProbeObservation[];
	/** Which sandbox the probe used. */
	sandbox?: SandboxKind;
	/** Caveats about the probe phase. */
	probeNotes?: string[];
}
