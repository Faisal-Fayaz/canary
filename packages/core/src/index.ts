/**
 * Canary — an MCP server risk scanner.
 *
 * v0.1 is the static phase: collect what a server advertises, evaluate the
 * rule set against it, and report. The dynamic phase (v0.2) exercises the
 * tools in a sandbox and reports what the server actually did.
 */

import { evaluateRules } from "./engine.js";
import { collectSurface } from "./manifest.js";
import { evaluateDynamic } from "./dynamic.js";
import { probeTools } from "./probe/index.js";
import type { SandboxKind, ToolObservation } from "./probe/types.js";
import { buildReport, renderMarkdown, summarize } from "./report.js";
import { hashSurface } from "./lock.js";
import type { LoadedRule } from "./rules.js";
import type { Finding, Report, ScanTarget, Subject, Surface } from "./types.js";

export * from "./types.js";
export * from "./rules.js";
export { loadRuleSet, loadRuleDirectory } from "./loader.js";
export { evaluateMatcher, evaluateRules } from "./engine.js";
export { collectSurface, inferTransport } from "./manifest.js";
export { buildReport, renderMarkdown, summarize, CANARY_VERSION } from "./report.js";
export {
	buildLock,
	canonicalJson,
	contentView,
	hashSurface,
	sha256,
	structuralView,
} from "./lock.js";
export { resolveField, PATH_PARAM_NAMES } from "./fields.js";
export { bundledRuleDir } from "./rules-path.js";
export { toSarif } from "./sarif.js";
export { generatePolicy, describePolicy, unexpressibleFindings, toolPatterns } from "./policy.js";
export type { ToolwallPolicy, ToolwallRule, PolicyEffect } from "./policy.js";
export { evaluateDynamic, dynamicRuleList } from "./dynamic.js";
export { probeTools } from "./probe/index.js";
export { detectSandbox, planSandbox } from "./probe/sandbox.js";
export { capabilityLabel, CAPABILITIES } from "./probe/capabilities.js";
export type { ToolObservation, SandboxKind, ProbeResult } from "./probe/types.js";

/** Build the subjects a rule set is evaluated against. */
export function subjectsOf(surface: Surface): Subject[] {
	const subjects: Subject[] = [
		{ kind: "server", name: surface.server.name ?? "server", server: surface.server },
	];

	for (const tool of surface.tools) {
		subjects.push({ kind: "tool", name: tool.name, server: surface.server, tool });
	}
	for (const prompt of surface.prompts) {
		subjects.push({ kind: "prompt", name: prompt.name, server: surface.server, prompt });
	}
	for (const resource of surface.resources) {
		subjects.push({ kind: "resource", name: resource.name, server: surface.server, resource });
	}

	return subjects;
}

export interface ScanOptions {
	rules: LoadedRule[];
	fetchPrompts?: boolean;
	timeoutMs?: number;
	/** Run the behavioural probe phase. */
	probe?: boolean;
	/** Let the server reach the network during probes. */
	probeNetwork?: boolean;
	/** Called before each tool is probed. */
	onProbeProgress?: (tool: string, index: number, total: number) => void;
}

export interface ScanResult {
	report: Report;
	markdown: string;
	surface: Surface;
}

/**
 * Scan a server and produce a report.
 *
 * The rule set is passed in rather than loaded here, so the caller decides
 * where rules come from (shipped, user directory, or a file).
 */
export async function scan(target: ScanTarget, options: ScanOptions): Promise<ScanResult> {
	const { surface } = await collectSurface(target, {
		fetchPrompts: options.fetchPrompts,
		timeoutMs: options.timeoutMs,
	});

	const findings = evaluateRules(options.rules, subjectsOf(surface));
	const hashes = hashSurface(surface);

	let observations: ToolObservation[] | undefined;
	let sandbox: SandboxKind | undefined;
	const probeNotes: string[] = [];

	if (options.probe && target.command) {
		const result = await probeTools({
			command: target.command,
			args: target.args ?? [],
			env: target.env,
			tools: surface.tools,
			allowNetwork: options.probeNetwork ?? false,
			onProgress: options.onProbeProgress,
		});
		observations = result.observations;
		sandbox = result.sandbox;
		probeNotes.push(...result.notes);
		findings.push(...evaluateDynamic(result.observations, surface.tools));
	} else if (options.probe && target.url) {
		probeNotes.push(
			"the probe phase runs the server inside a sandbox, so it only works for local " +
				"stdio servers. A remote server was scanned statically only.",
		);
	}

	const report = buildReport({
		surface,
		findings,
		target,
		hashes,
		observations,
		sandbox,
		probeNotes: probeNotes.length > 0 ? probeNotes : undefined,
	});
	return { report, markdown: renderMarkdown(report), surface };
}

export { summarize as summarizeFindings };
export type { Finding };
